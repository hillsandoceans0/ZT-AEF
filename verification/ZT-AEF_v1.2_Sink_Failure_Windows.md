# ZT-AEF v1.2 — Downstream sink failure windows

**Verification:** Native TLC model checking; TLC 2026.12.24.010009.

## Question

Can a downstream service safely implement an idempotency key if key persistence and the external effect are separate, or if the key expires before a delayed retry?

## Abstract model

The finite model represents sink availability, presence of a request idempotency key, external effect count, acknowledgement state, and a coarse processing stage. Four configurations explore distinct semantics.

| Configuration | Checked property | TLC result | Generated / distinct states |
|---|---|---|---:|
| Atomic key-plus-effect | TypeOK; AtMostOneEffect; AckMeansEffectApplied | PASS | 2 / 2 |
| Key persisted before effect | AckMeansEffectApplied | COUNTEREXAMPLE | 4 / 4 |
| Effect applied before key persisted | AtMostOneEffect | COUNTEREXAMPLE | 5 / 5 |
| Key expires before delayed retry | AtMostOneEffect | COUNTEREXAMPLE | 4 / 4 |

## Counterexamples

### Key-first crash window

The sink persists the idempotency key, then crashes before applying the effect. After recovery, a retry sees the key and acknowledges the request even though effectCount remains zero. TLC violates AckMeansEffectApplied. This is a lost-operation / false-acknowledgement failure.

### Effect-first crash window

The sink applies the effect, then crashes before persisting the key. After recovery, the retry sees no key and applies the effect again. TLC violates AtMostOneEffect; effectCount reaches two.

### Idempotency-key expiry

The initial effect is applied and the key is present. The key then expires while a delayed retry remains possible. The retry is treated as new and applies a second effect. TLC violates AtMostOneEffect.

## Positive control

The atomic configuration treats durable key registration and effect creation as one abstract indivisible transition. TLC explores two states and finds no violation of the stated invariants. This is a model assumption and positive control, not proof that a real database or external API provides such atomicity.

## Architectural implications

1. A key-first write without atomic effect coupling can produce an acknowledged request whose effect never occurred.
2. An effect-first write without durable deduplication can produce duplicate external effects after a crash.
3. A finite idempotency-key retention window is unsafe for retries that may arrive after expiry unless the protocol defines a bounded retry horizon or another durable reconciliation mechanism.
4. A robust implementation needs a transactional outbox/inbox, sink-native idempotency, a transactional resource boundary, or an explicit reconciliation protocol appropriate to the external system.
5. When the outcome is ambiguous, the gateway should preserve an explicit unknown/pending state rather than falsely report success or blindly create a new operation.

## Limitations

- One logical request and one sink are modelled.
- Crashes are represented at selected transition boundaries; storage durability and recovery are abstract.
- The atomic positive control assumes the key and effect commit together.
- The expiry model abstracts time as a nondeterministic expiry transition; it does not model clock drift or a numeric retention period.
- No liveness or eventual-completion property is established.
- No real external API, database, transaction manager, or gateway implementation was tested.

## Reproduction

    java -jar tla2tools.jar -config formal/ZTSink_atomic.cfg formal/ZTSinkFailureWindows.tla
    java -jar tla2tools.jar -config formal/ZTSink_keyfirst.cfg formal/ZTSinkFailureWindows.tla
    java -jar tla2tools.jar -config formal/ZTSink_effectfirst.cfg formal/ZTSinkFailureWindows.tla
    java -jar tla2tools.jar -config formal/ZTSink_expiry.cfg formal/ZTSinkFailureWindows.tla

All state counts above are from native TLC runs using the checked-in model and configurations.