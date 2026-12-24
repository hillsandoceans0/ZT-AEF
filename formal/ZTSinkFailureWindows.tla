---------------------- MODULE ZTSinkFailureWindows ----------------------
EXTENDS Naturals
CONSTANT Mode
VARIABLES sinkAlive, keyPresent, effectCount, acked, stage
vars == <<sinkAlive, keyPresent, effectCount, acked, stage>>
Init ==
  /\ sinkAlive = TRUE /\ keyPresent = FALSE
  /\ effectCount = 0 /\ acked = FALSE /\ stage = "idle"
AtomicApply ==
  /\ Mode = "atomic" /\ sinkAlive /\ ~acked
  /\ IF keyPresent
        THEN acked' = TRUE /\ UNCHANGED <<keyPresent, effectCount, stage, sinkAlive>>
        ELSE /\ keyPresent' = TRUE /\ effectCount' = effectCount + 1
             /\ acked' = TRUE /\ stage' = "done" /\ UNCHANGED sinkAlive
KeyFirstRecord ==
  /\ Mode = "keyfirst" /\ sinkAlive /\ ~keyPresent /\ effectCount = 0
  /\ keyPresent' = TRUE /\ stage' = "key_recorded"
  /\ UNCHANGED <<sinkAlive, effectCount, acked>>
KeyFirstCrash ==
  /\ Mode = "keyfirst" /\ sinkAlive /\ stage = "key_recorded"
  /\ sinkAlive' = FALSE
  /\ UNCHANGED <<keyPresent, effectCount, acked, stage>>
KeyFirstRecover ==
  /\ Mode = "keyfirst" /\ ~sinkAlive
  /\ sinkAlive' = TRUE
  /\ UNCHANGED <<keyPresent, effectCount, acked, stage>>
KeyFirstRetry ==
  /\ Mode = "keyfirst" /\ sinkAlive /\ keyPresent /\ effectCount = 0 /\ ~acked
  /\ acked' = TRUE /\ stage' = "done"
  /\ UNCHANGED <<sinkAlive, keyPresent, effectCount>>
EffectFirstApply ==
  /\ Mode = "effectfirst" /\ sinkAlive /\ effectCount = 0 /\ ~acked
  /\ effectCount' = 1 /\ stage' = "effect_applied"
  /\ UNCHANGED <<sinkAlive, keyPresent, acked>>
EffectFirstCrash ==
  /\ Mode = "effectfirst" /\ sinkAlive /\ stage = "effect_applied" /\ ~keyPresent
  /\ sinkAlive' = FALSE
  /\ UNCHANGED <<keyPresent, effectCount, acked, stage>>
EffectFirstRecover ==
  /\ Mode = "effectfirst" /\ ~sinkAlive
  /\ sinkAlive' = TRUE
  /\ UNCHANGED <<keyPresent, effectCount, acked, stage>>
EffectFirstRetry ==
  /\ Mode = "effectfirst" /\ sinkAlive /\ ~keyPresent /\ effectCount = 1 /\ ~acked
  /\ effectCount' = 2 /\ keyPresent' = TRUE /\ acked' = TRUE /\ stage' = "done"
  /\ UNCHANGED sinkAlive
ExpiryInitialApply ==
  /\ Mode = "expiry" /\ sinkAlive /\ effectCount = 0 /\ ~acked
  /\ effectCount' = 1 /\ keyPresent' = TRUE /\ stage' = "done"
  /\ UNCHANGED <<sinkAlive, acked>>
ExpireKey ==
  /\ Mode = "expiry" /\ sinkAlive /\ keyPresent /\ effectCount = 1 /\ ~acked
  /\ keyPresent' = FALSE /\ stage' = "expired"
  /\ UNCHANGED <<sinkAlive, effectCount, acked>>
ExpiryRetry ==
  /\ Mode = "expiry" /\ sinkAlive /\ ~keyPresent /\ effectCount = 1 /\ ~acked
  /\ keyPresent' = TRUE /\ effectCount' = 2 /\ acked' = TRUE /\ stage' = "done"
  /\ UNCHANGED sinkAlive
AcknowledgeAtomicRetry ==
  /\ Mode = "atomic" /\ sinkAlive /\ keyPresent /\ ~acked
  /\ acked' = TRUE /\ stage' = "done"
  /\ UNCHANGED <<sinkAlive, keyPresent, effectCount>>
Next ==
  \/ AtomicApply \/ KeyFirstRecord \/ KeyFirstCrash \/ KeyFirstRecover \/ KeyFirstRetry
  \/ EffectFirstApply \/ EffectFirstCrash \/ EffectFirstRecover \/ EffectFirstRetry
  \/ ExpiryInitialApply \/ ExpireKey \/ ExpiryRetry \/ AcknowledgeAtomicRetry
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ sinkAlive \in BOOLEAN /\ keyPresent \in BOOLEAN
  /\ effectCount \in 0..2 /\ acked \in BOOLEAN
  /\ stage \in {"idle", "key_recorded", "effect_applied", "expired", "done"}
AtMostOneEffect == effectCount <= 1
AckMeansEffectApplied == acked => effectCount = 1
=============================================================================
