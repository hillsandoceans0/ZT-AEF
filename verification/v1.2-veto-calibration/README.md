# ZT-AEF v1.2 — Veto Calibration Integration Milestone

**Status:** Research prototype / finite abstract verification  
**Date:** 25 December 2026  
**Author:** Anirban Chowdhury

This branch records the integrated veto-calibration milestone separately from the v1.1 manuscript and existing v1.2 replay/request-binding work.

## Recorded results

- Python unit/integration tests: **30/30 passed**.
- Python bytecode compilation: passed.
- Native TLC: **17 configurations completed**; 7 secure/positive configurations completed without invariant violations and 10 deliberately unsafe negative controls produced expected counterexamples.
- TLC version: 2026.12.24.010009.

A counterexample in a negative-control configuration is an intended finding: it shows that a deliberately weakened design violates a stated invariant.

## Scope

The Python prototype tests Beta-posterior lower credible bounds, evidence freshness and dependence handling, all eight request predicates, request-field binding, PEP checks, final request validation, and nonce replay rejection.

The unified TLA+ model in this directory composes abstract reliability and request gates with capability issuance, request binding, PEP validation, final pre-execution binding, and single-use nonce enforcement.

## Critical limits

The TLA+ model abstracts the numerical reliability calculation as a finite pass/fail input; it does not prove the Python Beta/LCB implementation. The Python nonce store is single-process and does not establish distributed linearizability. The request digest is prototype JSON serialization, not a standardized canonical encoding or cryptographic signature. No real identity provider, PoP verifier, attestation service, policy engine, PEP, database, or external side-effect sink is integrated.

The numerical parameters are illustrative and have not been empirically calibrated. This package is not a production authorization service, certification, or end-to-end proof.

## Reproduction

The full downloadable test package includes the Python source/tests, all 17 TLC logs, the unified and related formal models, a reproduction script, and SHA-256 manifest. It is distributed separately as the local archive supplied with this milestone. TLC can be run with the TLA+ tools JAR supplied by the user; the JAR is intentionally not committed here.

See [the detailed test report](INTEGRATION_TEST_REPORT.md) and [the unified model](../../formal/ZTVetoIntegrated.tla).
