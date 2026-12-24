---------------------- MODULE ZTCrashRecovery ----------------------
(* One request, two gateways, crash/failover and external side-effect retry.
   Idempotent mode assumes sink-side atomic deduplication by request key. *)
EXTENDS Naturals, FiniteSets
CONSTANTS Gateways, RequestKey, Mode
ASSUME Gateways # {} /\ RequestKey # {}
VARIABLES owner, crashed, invokedBy, sinkKeys, effectCount, acked
vars == <<owner, crashed, invokedBy, sinkKeys, effectCount, acked>>
Init ==
  /\ owner \in Gateways /\ crashed = {} /\ invokedBy = {}
  /\ sinkKeys = {} /\ effectCount = 0 /\ acked = FALSE
CrashOwner ==
  /\ owner \notin crashed
  /\ crashed' = crashed \cup {owner}
  /\ UNCHANGED <<owner, invokedBy, sinkKeys, effectCount, acked>>
Failover ==
  /\ owner \in crashed
  /\ \E g \in Gateways : /\ g \notin crashed /\ owner' = g
  /\ UNCHANGED <<crashed, invokedBy, sinkKeys, effectCount, acked>>
InvokeExternal ==
  /\ owner \notin crashed /\ owner \notin invokedBy /\ ~acked
  /\ Cardinality(invokedBy) < Cardinality(Gateways)
  /\ invokedBy' = invokedBy \cup {owner}
  /\ IF Mode = "unsafe"
        THEN effectCount' = effectCount + 1
        ELSE IF RequestKey \in sinkKeys
                THEN effectCount' = effectCount
                ELSE effectCount' = effectCount + 1
  /\ IF Mode = "idempotent"
        THEN sinkKeys' = sinkKeys \cup {RequestKey}
        ELSE sinkKeys' = sinkKeys
  /\ UNCHANGED <<owner, crashed, acked>>
Acknowledge ==
  /\ ~acked /\ effectCount > 0 /\ acked' = TRUE
  /\ UNCHANGED <<owner, crashed, invokedBy, sinkKeys, effectCount>>
Next == CrashOwner \/ Failover \/ InvokeExternal \/ Acknowledge
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ owner \in Gateways /\ crashed \subseteq Gateways
  /\ invokedBy \subseteq Gateways /\ sinkKeys \subseteq {RequestKey}
  /\ effectCount \in 0..2 /\ acked \in BOOLEAN
AtMostOnceExternalEffect == effectCount <= 1
AckRequiresEffect == acked => effectCount > 0
=============================================================================
