# ADR-001 — One Logical Policy Enforcement Point, Distributed Implementations

- **Status:** Accepted as the v2.2 research architecture decision
- **Date:** 25 December 2026
- **Decision owner:** Anirban Chowdhury
- **Scope:** Consequential operations against protected external resources

## Context

ZT-AEF requires a final, independent enforcement boundary. A single physical gateway would create an availability and scaling bottleneck. Independent gateways with local policy or replay state can diverge and may accept the same one-time authorization more than once. Existing finite TLC models produced counterexamples for split check-then-commit and independent local replay caches, while the atomic shared-state abstraction completed without invariant violation.

## Decision

Adopt **one logical PEP** implemented by one or more distributed gateway instances.

All protected execution paths must be mediated by an authorized instance operating under a consistent, versioned policy and the same request-binding semantics. One-time authorization acceptance must use atomic shared state or an equivalent coordination protocol with a single-winner guarantee.

A gateway must fail closed for protected operations if it cannot establish the required policy, revocation, freshness, replay, or authorization evidence. It must never silently fall back to independent local replay acceptance.

## Consequences

### Positive

- Avoids requiring one physical gateway for the entire deployment.
- Preserves one logical authorization authority and consistent enforcement semantics.
- Supports horizontal scaling and high availability, subject to coordination guarantees.
- Makes bypass resistance and replay semantics explicit test targets.

### Costs and risks

- Shared coordination adds latency and operational complexity.
- Network partitions may reduce availability because protected actions must fail closed.
- The PEP fleet, control plane, policy distribution, identity/key services, resource adapters, and audit integrity mechanisms form a substantial trusted computing base.
- A compromised PEP or resource adapter may still defeat guarantees unless isolation, hardening, attestation, and independent controls address that threat.
- “One logical PEP” does not itself prove that every alternate resource path has been discovered or closed.

## Required invariants

1. Every protected external effect is mediated by an authorized PEP.
2. The request executed equals the request authorized.
3. At most one PEP accepts a one-time authorization within its defined scope.
4. No local-only fallback accepts protected one-time operations during coordination failure.
5. Every authorization decision and execution transition produces a correlated audit event.
6. Unknown external outcomes are not represented as confirmed success.

## Rejected alternatives

- **One physical gateway:** simpler to reason about, but introduces a single physical availability and scaling dependency.
- **Independent gateways with local replay caches:** rejected because the existing abstract model produces duplicate-acceptance counterexamples.
- **Split check-then-commit replay operation:** rejected because concurrent gateways can both pass the check before either commit.
- **Model-controlled authorization:** rejected because the component proposing the operation must not be the authority that approves its own execution.

## Verification status

This is an architecture decision, not a proof. Existing TLC results support the replay-state rationale only within their finite models. The distributed PEP design, complete path mediation, shared coordinator, and audit coverage remain to be implemented and tested end to end.
