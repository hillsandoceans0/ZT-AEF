# ZT-AEF v2.1.2 — Verification scope and limitations

## What was checked

Native TLC model checking was run against the supplied finite TLA+ specifications and configurations.

| Model/configuration | Recorded outcome | Interpretation |
|---|---|---|
| `ZTReplay.tla` + `ZTReplay_atomic.cfg` | PASS | Atomic shared insert-if-absent replay control preserved the specified at-most-once property in this finite abstract model. |
| `ZTReplay.tla` + `ZTReplay_split.cfg` | Expected invariant violation | TLC found a check-then-commit race allowing duplicate proof acceptance across replicas. |
| `ZTReplay.tla` + `ZTReplay_local.cfg` | Expected invariant violation | TLC found duplicate acceptance when replicas use independent local replay caches. |
| `ZTSession.tla` + `ZTSession_small.cfg` | PASS | Original three-valued evidence model completed in the smaller one-nonce/one-flow configuration. |
| `ZTSession_TLC.tla` + `ZTSession_TLC.cfg` | PASS | Two-nonce/two-flow quotient model completed; F and U are grouped because the model's authorization guards treat them identically. |
| Original full three-valued, two-nonce/two-flow session configuration | INCOMPLETE | State-space growth prevented completion; this configuration is not claimed as passing. |

For the exact state counts, traces, tool version, and artifact hashes, consult the native TLC logs and verification manifest in the v2.1.2 release package.

## What these results support

The results support limited claims about the behavior of the specified abstract models under the checked finite configurations. In particular, they illustrate why atomic shared replay-state semantics matter and show counterexamples for the modeled non-atomic and replica-local alternatives.

## What these results do not establish

The results do not establish that a deployed ZT-AEF implementation is secure, correct, or production-ready. The checked models do not fully verify:

- Cryptographic algorithms, signature schemes, or protocol composition.
- Key generation, storage, rotation, recovery, and compromise handling.
- Hardware attestation implementations or trust-root governance.
- Distributed cache linearizability under real network partitions, failover, eviction, or recovery.
- Physical clock accuracy or numeric freshness/revocation bounds.
- Resistance to gateway bypass in a deployed architecture.
- Correctness, fairness, or completeness of real-world policies and risk scoring.
- Privacy, insider threats, operational processes, or all possible adversarial behaviors.

A production design would require implementation-level testing, adversarial review, security analysis of assumptions, and independent assessment.

## Reporting language

Recommended wording:

> Native TLC model checking completed for the documented finite configurations. The atomic shared-cache replay model and two finite session configurations completed without invariant violations. The split-commit and local-cache replay models produced counterexamples as expected. The full original three-valued two-nonce/two-flow session configuration remained incomplete because of state-space growth. These are abstract-model results, not proof of deployed-system security.

Avoid describing the framework as formally proven secure, certified, or production validated.
