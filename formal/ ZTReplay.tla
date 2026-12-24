---------------------------- MODULE ZTReplay ----------------------------
(* Request-proof replay across PEP replicas.
   A proof stands for one (key thumbprint, jti, nonce) tuple with a valid
   signature. The adversary may deliver it to any replica, any number of times.
   Not modelled: signatures, cache expiry or eviction, cache failure. *)
EXTENDS Naturals

CONSTANTS Replicas, Proofs, Mode
NoProof == "none"

VARIABLES shared, local, pending, accepts
vars == <<shared, local, pending, accepts>>

Init ==
  /\ shared = {}
  /\ local = [r \in Replicas |-> {}]
  /\ pending = [r \in Replicas |-> NoProof]
  /\ accepts = [p \in Proofs |-> 0]

Count(p) == accepts' = [accepts EXCEPT ![p] = @ + 1]

AtomicAccept(r, p) ==
  /\ Mode = "atomic" /\ p \notin shared
  /\ shared' = shared \cup {p} /\ Count(p)
  /\ UNCHANGED <<local, pending>>

Check(r, p) ==
  /\ Mode = "split" /\ pending[r] = NoProof /\ p \notin shared
  /\ pending' = [pending EXCEPT ![r] = p]
  /\ UNCHANGED <<shared, local, accepts>>

Commit(r) ==
  /\ Mode = "split" /\ pending[r] # NoProof
  /\ shared' = shared \cup {pending[r]} /\ Count(pending[r])
  /\ pending' = [pending EXCEPT ![r] = NoProof]
  /\ UNCHANGED local

LocalAccept(r, p) ==
  /\ Mode = "local" /\ p \notin local[r]
  /\ local' = [local EXCEPT ![r] = @ \cup {p}] /\ Count(p)
  /\ UNCHANGED <<shared, pending>>

Next ==
  \/ \E r \in Replicas : Commit(r)
  \/ \E r \in Replicas, p \in Proofs :
        AtomicAccept(r, p) \/ Check(r, p) \/ LocalAccept(r, p)

Spec == Init /\ [][Next]_vars
ProofAcceptedAtMostOnce == \A p \in Proofs : accepts[p] <= 1
=========================================================================
