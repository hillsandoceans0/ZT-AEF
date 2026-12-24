# ZT-AEF v1.2 — Crash recovery, failover and external idempotency

**Status:** Finite abstract TLA+ model checked with TLC 2026.12.24.010009.

## Research question

If a gateway crashes after an external side effect succeeds but before acknowledgement is recorded, can a failover gateway retry without duplicating that side effect?

This model distinguishes gateway authorization/replay reservation from external system side-effect semantics.

## Model

One request with a stable idempotency key is processed by two gateway replicas. State tracks current owner, crashed gateways, gateways that invoked the external operation, keys recorded by the downstream sink, number of external effects, and acknowledgement status.

- **unsafe:** every gateway invocation creates a new external effect.
- **idempotent:** the downstream sink atomically records the request key with the effect; repeated invocations with the same key do not create another effect.

The model allows a gateway to crash before invocation or after the effect but before acknowledgement. A surviving gateway can take over and retry.

## TLC results

| Configuration | Result | States generated | Distinct states | Interpretation |
|---|---|---:|---:|---|
| Sink-side idempotency | PASS | 50 | 40 | No invariant violation in the finite model. |
| Unsafe retry | COUNTEREXAMPLE | 26 | 24 | A second gateway repeats an already-applied external effect after failover. |

The unsafe counterexample reaches effectCount = 2: g1 invokes the operation; the effect is applied; g1 crashes before acknowledgement; g2 takes over and retries; the same logical request creates a second effect.

In idempotent mode, the sink-side key suppresses the second effect. TLC explored 40 distinct reachable states without violating AtMostOnceExternalEffect.

## Reproduction

Run from the repository root after obtaining tla2tools.jar:

    java -jar tla2tools.jar -config formal/ZTCrashRecovery_idempotent.cfg formal/ZTCrashRecovery.tla
    java -jar tla2tools.jar -config formal/ZTCrashRecovery_unsafe.cfg formal/ZTCrashRecovery.tla

The idempotent configuration completed with 50 generated states, 40 distinct states and an empty queue. The unsafe configuration found the expected invariant violation with 26 generated states and 24 distinct states; the counterexample reached two effects at depth 5.

## Interpretation

A gateway-side replay reservation or authorization nonce alone cannot guarantee exactly-once external effects across a crash boundary. The gateway may not know whether the downstream operation committed before the connection or process failed.

A robust design needs a stable idempotency key propagated to the downstream effect boundary, with deduplication atomic with the effect or provided by an equivalent transactional protocol. If the downstream system cannot offer such semantics, the framework must describe the guarantee as at-most-once attempt, at-least-once retry, or an explicitly uncertain outcome—not exactly-once execution.

## Limitations

- Only one request and two gateways are modelled.
- Idempotent mode assumes the downstream sink atomically couples deduplication and effect creation; this is an assumption, not an implementation proof.
- No database transaction, distributed consensus, network partition, crash recovery log, key-retention expiry, or external API behavior is implemented.
- No liveness guarantee is established; the model does not prove every accepted request eventually completes.
- Effects are represented by a counter, not a real payment, message, or other external side effect.

## Next extensions

1. Model idempotency-key retention expiry and delayed retries.
2. Model sink crash between key recording and effect commit, and vice versa.
3. Model ambiguous timeout responses and query/reconciliation.
4. Add multiple concurrent request keys and independent operations.
5. Test a reference gateway against a mock sink implementing durable idempotency.