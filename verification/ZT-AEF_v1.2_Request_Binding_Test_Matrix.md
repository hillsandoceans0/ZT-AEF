# ZT-AEF v1.2 — Request-binding model and test matrix

**Status:** Finite abstract model checked with TLC 2026.12.24.010009. Results are limited to the stated configurations.

## Purpose

The model tests whether the security-relevant request authorized upstream is the same request validated by the designated policy-enforcement point (PEP) and ultimately executed.

The abstract request includes principal, action, execution resource, intended recipient, parameters, context, nonce, expiry, and policy version. The record represents canonical request equality; canonical serialization and cryptographic hashing are not implemented.

## Model transitions

1. Authorization records the complete request when the configured predicate gate and allow-lists pass.
2. Capability issuance binds the abstract capability to that request record.
3. Adversarial transitions mutate recipient or execution resource before PEP validation.
4. PEP validation requires equality of actual, authorized, and capability-bound requests, an unused nonce, and no revocation.
5. Further adversarial transitions mutate recipient or resource after PEP validation, modelling a time-of-check/time-of-use gap.
6. Secure execution requires actual, authorized, capability-bound, and PEP-validated request records to remain equal.
7. A deliberately vulnerable bypass transition is enabled only in the negative-control configuration.

## TLC results

| Configuration | Outcome | States generated | Distinct states | Interpretation |
|---|---|---:|---:|---|
| secure | PASS | 34 | 22 | No invariant violation in this finite model. |
| bypass | EXPECTED COUNTEREXAMPLE | 11 | 10 | TLC found execution without PEP validation, violating request-match/gateway-validation invariants. |

The bypass counterexample is an intentional negative control, not a successful security result.

## Invariants

| Invariant | Property |
|---|---|
| TypeOK | State variables remain in declared finite domains. |
| ExecutionMatchesAuthorizedRequest | Executed request equals authorized, capability-bound and PEP-validated request. |
| ExecutionRequiresGatewayValidation | No execution without matching PEP validation. |
| AtMostOneExecution | At most one execution in this single-request model. |

## Reproduction

Run from the repository root after obtaining tla2tools.jar:

```sh
java -jar tla2tools.jar -config formal/ZTRequestBinding_secure.cfg formal/ZTRequestBinding.tla
java -jar tla2tools.jar -config formal/ZTRequestBinding_bypass.cfg formal/ZTRequestBinding.tla
```

The secure configuration completed with 34 generated states, 22 distinct states, and an empty queue. The bypass configuration produced the expected invariant violation after 11 generated states and 10 distinct states. TLC version: 2026.12.24.010009.

## Adversarial matrix

| ID | Attack/condition | Model mechanism | Observed/expected disposition |
|---|---|---|---|
| RB-01 | Recipient substitution before PEP validation | MutateRecipientBeforeGateway | Gateway validation guard rejects changed request; no execution path through secure executor. |
| RB-02 | Resource substitution before PEP validation | MutateResourceBeforeGateway | Gateway validation guard rejects changed request. |
| RB-03 | Recipient substitution after PEP validation | MutateRecipientAfterGateway | Final equality check blocks execution. |
| RB-04 | Resource substitution after PEP validation | MutateResourceAfterGateway | Final equality check blocks execution. |
| RB-05 | Gateway bypass | ExecuteBypassingGateway | TLC counterexample observed. |
| RB-06 | Revocation before execution | Revoke | ExecuteAtGateway guard requires not revoked. |
| RB-07 | Replay | nonceUsed and single-use execution | Repeated execution disabled in this single-request lifecycle. |
| RB-08 | Missing mandatory evidence | AllPredicatesPass guard | Authorization disabled when false; not separately enumerated in this run. |
| RB-09 | Unapproved resource | AllowedResources guard | Authorization disabled for resource outside allow-list. |
| RB-10 | Unapproved recipient | AllowedRecipients guard | Authorization disabled for recipient outside allow-list. |

## Modelling limits

This is a small single-request finite model. It does not establish cryptographic hash/signature security, canonical encoding correctness, concurrent requests, distributed replay semantics, real-time expiry, bounded revocation propagation, crash recovery, network partitions, partial external side effects, or policy correctness.

The final equality check abstracts a PEP that validates the exact immutable request consumed by the executor. A production implementation must ensure that downstream execution consumes the same immutable bytes or structured object validated by the PEP. A check followed by reconstruction of a mutable request is insufficient.

The revocation guard is checked at the modeled execution transition. This model does not specify ordering for revocation concurrent with an irreversible external side effect.

## Next extensions

1. Add multiple request IDs and concurrent sessions.
2. Add replay-cache atomicity and replica-failure semantics.
3. Add expiry and revocation using an explicit discrete-time abstraction.
4. Implement a reference PEP and test that downstream execution consumes the exact validated request.
