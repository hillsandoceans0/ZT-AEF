# ZT-AEF v2.2 — Unified Security Architecture milestone

This branch consolidates the ZT-AEF design direction around **unrestricted intelligence and accountable execution**.

## Included

- `docs/ZT-AEF_v2.2_Unified_Architecture.md`: working architecture and protocol specification.
- `docs/decisions/ADR-001-logical-pep.md`: decision to use one logical Policy Enforcement Point with distributed implementations.

## Core decision

All consequential operations against protected external resources must pass through one logical PEP. The PEP may be distributed for availability and scale, but enforcement semantics, policy versions, request binding, replay coordination, and audit requirements must remain consistent. A partitioned gateway must not fall back to local-only acceptance for protected one-time operations.

## Relationship to existing work

This milestone does not replace the v1.1 manuscript, alter `main`, or merge the separate veto-calibration PR. Existing formal models and prototype tests remain separate pieces of evidence; they are not an end-to-end proof of this architecture.

## Current status

Working research specification. The reference gateway, cryptographic capability format, distributed replay coordinator, resource adapters, tamper-evident audit service, full path-bypass tests, and independent review remain open implementation and validation tasks.

## Review request

Please review the trust boundaries, assumptions, failure behavior, and open decisions. Counterexamples and alternative designs are welcome.
