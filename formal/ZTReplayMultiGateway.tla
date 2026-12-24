-------------------- MODULE ZTReplayMultiGateway --------------------
(* ZT-AEF v1.2: finite two-gateway replay-protection model.
   One nonce-bearing request may be presented to two gateway replicas.
   This abstracts away cryptography, network timing, and storage implementation. *)
EXTENDS Naturals, FiniteSets
CONSTANTS Gateways, RequestId, Nonce, Mode
ASSUME Gateways # {} /\ RequestId # {} /\ Nonce # {}
VARIABLES checked, sharedUsed, localUsed, accepted
vars == <<checked, sharedUsed, localUsed, accepted>>
Init ==
  /\ checked = {}
  /\ sharedUsed = {}
  /\ localUsed = [g \in Gateways |-> {}]
  /\ accepted = {}
Check(g) ==
  /\ g \in Gateways
  /\ <<g, RequestId>> \notin checked
  /\ IF Mode = "split" THEN Nonce \notin sharedUsed ELSE TRUE
  /\ checked' = checked \cup {<<g, RequestId>>}
  /\ UNCHANGED <<sharedUsed, localUsed, accepted>>
AcceptAtomic(g) ==
  /\ Mode = "atomic"
  /\ g \in Gateways
  /\ Nonce \notin sharedUsed
  /\ sharedUsed' = sharedUsed \cup {Nonce}
  /\ accepted' = accepted \cup {g}
  /\ UNCHANGED <<checked, localUsed>>
CommitSplit(g) ==
  /\ Mode = "split"
  /\ g \in Gateways
  /\ <<g, RequestId>> \in checked
  /\ g \notin accepted
  /\ accepted' = accepted \cup {g}
  /\ sharedUsed' = sharedUsed \cup {Nonce}
  /\ UNCHANGED <<checked, localUsed>>
CommitLocal(g) ==
  /\ Mode = "local"
  /\ g \in Gateways
  /\ <<g, RequestId>> \in checked
  /\ Nonce \notin localUsed[g]
  /\ localUsed' = [localUsed EXCEPT ![g] = @ \cup {Nonce}]
  /\ accepted' = accepted \cup {g}
  /\ UNCHANGED <<checked, sharedUsed>>
Next ==
  \E g \in Gateways :
    (Check(g) \/ AcceptAtomic(g) \/ CommitSplit(g) \/ CommitLocal(g))
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ checked \subseteq (Gateways \X {RequestId})
  /\ sharedUsed \subseteq {Nonce}
  /\ localUsed \in [Gateways -> SUBSET {Nonce}]
  /\ accepted \subseteq Gateways
AtMostOneGatewayAcceptsNonce == Cardinality(accepted) <= 1
=============================================================================
