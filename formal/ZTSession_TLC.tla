-------------------------- MODULE ZTSession_TLC --------------------------
(* ZT-AEF v2.1.2 session model. Untimed, one session at a time.
   Replay across PEP replicas is specified separately in ZTReplay.tla. *)
EXTENDS Naturals, FiniteSets
CONSTANTS Nonces, Flows
Preds == {"ID","POP","ATT","FRESH","POLICY","AUDIENCE","GATEWAY","RISK_OK"}
Values == {"T","NOT_T"}  \* F and U have identical guard outcomes here.
NoNonce == "none"
VARIABLES phase, nonce, presented, ev, consumed, accepts,
          leaseValid, revoked, pepKnows, partitioned, flows
sess == <<nonce, presented, ev>>
hist == <<consumed, accepts>>
net == <<revoked, pepKnows, partitioned>>
vars == <<phase, sess, hist, leaseValid, net, flows>>
NoEv == [p \in Preds |-> "U"]
AllTrue(S) == \A p \in S : ev[p] = "T"
Init ==
  /\ phase = "OFFLINE" /\ nonce = NoNonce /\ presented = NoNonce /\ ev = NoEv
  /\ consumed = {} /\ accepts = [n \in Nonces |-> 0]
  /\ leaseValid = FALSE /\ revoked = FALSE /\ pepKnows = FALSE
  /\ partitioned = FALSE /\ flows = {}
IssueChallenge(n) ==
  /\ phase = "OFFLINE" /\ n \notin consumed
  /\ nonce' = n /\ phase' = "CHALLENGE"
  /\ UNCHANGED <<presented, ev, hist, leaseValid, net, flows>>
Submit(n, e) ==
  /\ phase = "CHALLENGE"
  /\ presented' = n /\ ev' = e /\ phase' = "EVIDENCE"
  /\ UNCHANGED <<nonce, hist, leaseValid, net, flows>>
Verify ==
  /\ phase = "EVIDENCE"
  /\ IF /\ AllTrue({"ID","POP","ATT","FRESH"})
        /\ presented = nonce /\ presented \notin consumed
     THEN /\ phase' = "VERIFIED"
          /\ accepts' = [accepts EXCEPT ![presented] = @ + 1]
     ELSE /\ phase' = "DENIED" /\ UNCHANGED accepts
  /\ consumed' = consumed \cup {nonce}
  /\ UNCHANGED <<sess, leaseValid, net, flows>>
EvaluatePolicy ==
  /\ phase = "VERIFIED"
  /\ phase' = IF AllTrue({"POLICY","AUDIENCE","RISK_OK"})
              THEN "POLICY" ELSE "DENIED"
  /\ UNCHANGED <<sess, hist, leaseValid, net, flows>>
IssueCapability ==
  /\ phase = "POLICY" /\ ~revoked /\ ~partitioned
  /\ leaseValid' = TRUE /\ phase' = "CAPABILITY"
  /\ UNCHANGED <<sess, hist, net, flows>>
EstablishChannel ==
  /\ phase = "CAPABILITY"
  /\ phase' = IF AllTrue({"GATEWAY"}) /\ leaseValid /\ ~pepKnows
              THEN "ACTIVE" ELSE "DENIED"
  /\ UNCHANGED <<sess, hist, leaseValid, net, flows>>
OpenFlow(f) ==
  /\ phase = "ACTIVE" /\ leaseValid /\ ~pepKnows /\ f \notin flows
  /\ flows' = flows \cup {f}
  /\ UNCHANGED <<phase, sess, hist, leaseValid, net>>
Revoke ==
  /\ ~revoked /\ revoked' = TRUE
  /\ UNCHANGED <<phase, sess, hist, leaseValid, pepKnows, partitioned, flows>>
LearnRevocation ==
  /\ revoked /\ ~partitioned /\ ~pepKnows /\ pepKnows' = TRUE
  /\ UNCHANGED <<phase, sess, hist, leaseValid, revoked, partitioned, flows>>
TogglePartition ==
  /\ partitioned' = ~partitioned
  /\ UNCHANGED <<phase, sess, hist, leaseValid, revoked, pepKnows, flows>>
ExpireLease ==
  /\ leaseValid /\ leaseValid' = FALSE
  /\ UNCHANGED <<phase, sess, hist, net, flows>>
Terminate ==
  /\ phase = "ACTIVE" /\ (~leaseValid \/ pepKnows)
  /\ flows' = {} /\ phase' = "TERMINATED"
  /\ UNCHANGED <<sess, hist, leaseValid, net>>
Reset ==
  /\ phase \in {"DENIED","TERMINATED"}
  /\ phase' = "OFFLINE" /\ nonce' = NoNonce /\ presented' = NoNonce
  /\ ev' = NoEv /\ leaseValid' = FALSE
  /\ UNCHANGED <<consumed, accepts, revoked, pepKnows, partitioned, flows>>
Next ==
  \/ \E n \in Nonces : IssueChallenge(n)
  \/ \E n \in Nonces, e \in [Preds -> Values] : Submit(n, e)
  \/ Verify \/ EvaluatePolicy \/ IssueCapability \/ EstablishChannel
  \/ \E f \in Flows : OpenFlow(f)
  \/ Revoke \/ LearnRevocation \/ TogglePartition
  \/ ExpireLease \/ Terminate \/ Reset
Spec == Init /\ [][Next]_vars /\ WF_vars(ExpireLease) /\ WF_vars(Terminate)
AcceptedMeansAllTrue == phase = "ACTIVE" => AllTrue(Preds)
ChallengeAcceptedAtMostOnce == \A n \in Nonces : accepts[n] <= 1
FlowsOnlyInSession == flows # {} => phase = "ACTIVE"
NoNewFlowWhenBarred ==
  [][ (flows' \ flows # {}) => (leaseValid /\ ~pepKnows) ]_vars
RevokedFlowsEventuallyClose == revoked ~> (flows = {})
NeverAnyFlow == flows = {}
=============================================================================
