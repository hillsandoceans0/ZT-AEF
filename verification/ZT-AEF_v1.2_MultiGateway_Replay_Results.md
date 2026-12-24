# ZT-AEF v1.2 — Multi-gateway replay-protection model

**Status:** Finite abstract TLA+ model checked with TLC 2026.12.24.010009.

## Research question

Can two gateway replicas accept the same nonce-bearing request when replay protection is implemented using (a) an atomic shared check-and-record operation, (b) a split check-then-commit protocol, or (c) independent local replay caches?

## Model

Two gateway replicas, `g1` and `g2`, may receive the same request identifier and nonce. The state tracks:

- `checked`: gateways that have completed a preliminary check;
- `sharedUsed`: nonce values recorded in the shared store;
- `localUsed`: nonce values recorded independently by each gateway;
- `accepted`: gateways that accepted the request.

The safety invariant is `AtMostOneGatewayAcceptsNonce`: no more than one gateway accepts this nonce-bearing request.

### Modes

1. **atomic:** the shared nonce check and record are one abstract atomic transition.
2. **split:** each gateway checks the shared store first; the later commit does not re-check or reserve the nonce atomically.
3. **local:** each gateway consults and updates only its own local replay cache.

## TLC results

TLC version: **2026.12.24.010009**.

| Mode | Result | States generated | Distinct states | Meaning |
|---|---|---:|---:|---|
| Atomic shared store | PASS | 21 | 12 | No invariant violation in this finite model. |
| Split check-then-commit | COUNTEREXAMPLE | 10 | 9 | Both gateways check before either commits, then both accept. |
| Independent local caches | COUNTEREXAMPLE | 12 | 9 | Each gateway sees an unused local nonce and accepts. |

The split-mode counterexample includes this ordering:

1. Check(g1)
2. Check(g2)
3. CommitSplit(g1)
4. CommitSplit(g2)

The local-cache counterexample includes:

1. Check(g1)
2. CommitLocal(g1)
3. Check(g2)
4. CommitLocal(g2)

These are expected negative-control failures. They demonstrate that the stated abstract protocols violate the one-acceptance invariant. They do not prove that every real implementation using shared or local storage behaves identically.

## Reproduction

Run from the repository root after obtaining `tla2tools.jar`:

```sh
java -jar tla2tools.jar -config formal/ZTReplayMultiGateway_atomic.cfg formal/ZTReplayMultiGateway.tla
java -jar tla2tools.jar -config formal/ZTReplayMultiGateway_split.cfg formal/ZTReplayMultiGateway.tla
java -jar tla2tools.jar -config formal/ZTReplayMultiGateway_local.cfg formal/ZTReplayMultiGateway.tla
```

## Security interpretation

The model supports a narrow engineering requirement: replay protection across gateway replicas needs a linearizable, atomic check-and-record operation (or an equivalent protocol that guarantees a single winner). A check followed by a later uncoordinated commit is insufficient. Independent local caches do not provide global single-use semantics.

The model does not prescribe a particular database or consensus protocol. It also does not model partitions, leader failover, crash recovery, cache eviction, replication lag, clock-based expiry, request authentication, or cryptographic nonce generation. Those are follow-on model and implementation obligations.

## Limitations

- Only two gateways, one request identifier, and one nonce are modelled.
- No unbounded concurrency or fairness/liveness guarantee is established.
- Atomicity is an abstract transition, not a measurement of a production datastore.
- The model does not establish cryptographic security or end-to-end exactly-once external side effects.
- A real executor may have irreversible effects; a replay store transaction alone cannot guarantee exactly-once behavior across an external side effect without an appropriate transaction, idempotency, or recovery design.

## Next extensions

1. Model gateway crash after reservation and before execution.
2. Model leader failover, partition and stale replicas.
3. Model lease expiry and nonce-retention windows.
4. Couple authorization request identifiers to downstream idempotency keys.
5. Test a concrete shared-store implementation under concurrent load and injected failures.
