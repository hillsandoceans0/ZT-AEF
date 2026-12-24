# ZT-AEF Veto Calibration — Integration & Formal Test Report

**Run date:** 25 December 2026  
**Python:** 30/30 tests passed; bytecode compilation passed.  
**TLC:** 17 configurations completed using TLC 2026.12.24.010009.

## Executive result

Seven secure/positive TLC configurations completed without invariant violations. Ten deliberately unsafe negative controls produced the expected counterexamples. No configuration was incomplete or errored.

A negative-control counterexample is an intended result, not a failure of the verification suite.

## Python coverage

### Calibration and evidence layer (17 tests)
- Beta lower-quantile reference values.
- High reliability and all request predicates true.
- Exhaustive evaluation of all 256 Boolean combinations of the eight request predicates; only all-true passes.
- Independent degradation of each of the eight controls.
- Low LCB, missing/stale/future evidence, and freshness boundary.
- Duplicate event IDs and dependence-group handling.
- Non-Boolean outcomes, naive timestamps, invalid priors, and non-finite parameters.

### Integrated gateway layer (13 tests)
- Valid request traverses both gates.
- Each predicate independently vetoes when false.
- Nine request fields bound: principal, action, resource, recipient, parameters, context, nonce, expiry, policy version.
- Mutation of each bound field denied.
- Low, missing, or stale reliability vetoes.
- Reused nonce denied.
- Old successes do not inflate the fresh posterior.
- Audit includes predicates, evidence events, and effective posterior parameters.
- Unknown mutation fields rejected.

## Native TLC configurations

| Configuration | Result | Generated | Distinct | Depth |
|---|---:|---:|---:|---:|
| Request binding — secure | PASS | 34 | 22 | 7 |
| Request binding — bypass | Expected counterexample | 11 | 10 | 4 |
| Multi-gateway replay — atomic | PASS | 21 | 12 | 4 |
| Multi-gateway replay — split | Expected counterexample | 10 | 9 | 5 |
| Multi-gateway replay — local caches | Expected counterexample | 12 | 9 | 5 |
| Crash recovery — idempotent sink | PASS | 50 | 40 | 7 |
| Crash recovery — unsafe retry | Expected counterexample | 26 | 24 | 5 |
| Sink failure — atomic key/effect | PASS | 2 | 2 | 2 |
| Sink failure — key-first | Expected counterexample | 4 | 4 | 3 |
| Sink failure — effect-first | Expected counterexample | 5 | 5 | 3 |
| Sink failure — expiry | Expected counterexample | 4 | 4 | 4 |
| Integrated — secure | PASS | 9 | 8 | 5 |
| Integrated — low reliability | PASS | 2 | 2 | 2 |
| Integrated — failed predicate | PASS | 2 | 2 | 2 |
| Integrated — PEP bypass | Expected counterexample | 11 | 7 | 5 |
| Integrated — replay disabled | Expected counterexample | 11 | 9 | 6 |
| Integrated — post-PEP TOCTOU | Expected counterexample | 10 | 8 | 5 |

## Interpretation

The tested Python reference implementation fails closed for the enumerated evidence and request-gate cases. The finite TLA+ models preserve their stated safety invariants in secure configurations and find counterexamples in deliberately weakened replay, request-binding, retry, sink, PEP, and TOCTOU abstractions.

## Abstraction and limitations

The unified TLA+ model does **not** calculate Beta posterior parameters or a numerical lower credible bound. It abstracts reliability as a finite pass/fail input; Python tests exercise the numerical implementation separately. These are complementary checks, not a formal proof of the Python calculation.

The prototype does not establish:
- Empirical calibration of Beta priors, credibility, LCB threshold, or evidence age.
- Robust treatment of arbitrary dependence, compromised sources, poisoning, selective reporting, or concept drift.
- Distributed nonce-store linearizability, failover, partitions, eviction, or crash recovery.
- Standardized canonical request encoding or cryptographic capability signatures.
- Real identity, PoP, attestation, policy, gateway, database, or external sink enforcement.
- Liveness, availability, fairness, numeric clock bounds, certification, or production security.

The Python nonce set is single-process. Sink atomicity is an assumption in the abstract positive-control model. No end-to-end proof or production-readiness claim is made.

## Reproduction

The complete companion ZIP contains Python source, tests, TLC configurations/logs, prior formal models, a reproduction script, and SHA-256 manifest. Python commands:

```bash
python -m unittest -v test_veto_calibration.py test_integrated_gateway.py
python -m compileall -q veto_calibration.py integrated_gateway.py test_veto_calibration.py test_integrated_gateway.py
```

Run TLC with the included configurations and the TLA+ tools JAR. The JAR is not committed to this repository branch.
