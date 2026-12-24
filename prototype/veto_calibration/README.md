# ZT-AEF veto-calibration Python prototype

Research-only reference implementation for the v1.2 veto-calibration milestone.

## Components

- `veto_calibration.py`: Beta posterior lower-quantile calculation, fresh-evidence filtering, dependence-group deduplication, and fail-closed reliability/request gates.
- `integrated_gateway.py`: prototype request digest, simulated policy-enforcement point (PEP), single-process nonce replay set, and structured audit record.
- `test_veto_calibration.py` and `test_integrated_gateway.py`: standard-library unit and integration tests.

## Run tests

From this directory, using Python 3.10 or later:

```bash
python -m unittest -v test_veto_calibration.py test_integrated_gateway.py
python -m compileall -q veto_calibration.py integrated_gateway.py test_veto_calibration.py test_integrated_gateway.py
```

No third-party Python package is required.

## Scope and limitations

This is not a production authorization gateway. The prior, credibility level, LCB threshold, and evidence-age window are illustrative rather than empirically calibrated. Dependence-group deduplication is a simple guard, not a general statistical dependence model. The request digest uses deterministic JSON serialization, not a standardized canonical encoding or signed capability. The nonce set is single-process and does not establish distributed linearizability. Identity, proof-of-possession, attestation, policy, and gateway predicates are supplied as Boolean evidence; the prototype does not independently verify them.

The numerical Python checks and finite TLA+ model checks are complementary. The TLA+ model abstracts reliability outcomes and does not prove the Python Beta/LCB implementation. See `verification/v1.2-veto-calibration/INTEGRATION_TEST_REPORT.md` for the full test matrix and formal-model boundaries.
