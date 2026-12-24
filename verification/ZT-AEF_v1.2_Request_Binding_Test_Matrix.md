# ZT-AEF v1.2 — Request-binding model and test matrix

**Status:** Proposed finite TLA+ model. TLC outcomes must be added only after actual runs.

## Purpose

The model tests whether the security-relevant request authorized upstream is the same request validated by the designated policy-enforcement point (PEP) and ultimately executed.

The abstract request includes principal, action, execution resource, intended recipient, parameters, context, nonce, expiry, and policy version. The record itself represents canonical request equality; canonical serialization and cryptographic hashing are not implemented.

## Model transitions

1. Authorization records the complete request when all configured predicates and allow-lists pass.
2. Capability issuance binds the abstract capability to that request record.
3. Adversarial transitions mutate recipient or execution resource before PEP validation.
4. PEP validation requires equality of actual, authorized, and capability-bound requests, an unused nonce, and no revocation.
5. Further adversarial transitions mutate recipient or resource after PEP validation, modelling a time-of-check/time-of-use gap.
6. Secure execution requires actual, authorized, capability-bound, and PEP-validated records to remain equal.
7. A deliberately vulnerable bypass transition is enabled only in the negative-control configuration.

## Invariants

| Invariant | Property |
|---|---|
| TypeOK | State variables remain in declared finite domains. |
| ExecutionMatchesAuthorizedRequest | Executed request equals authorized, capability-bound and PEP-validated request. |
| ExecutionRequiresGatewayValidation | No execution without PEP validation. |
| AtMostOneExecution | At most one execution in this single-request model. |
| NoExecutionAfterRevocation | Model does not execute after revocation. |

## TLC commands

```sh
java -jar tla2tools.jar -config formal/ZTRequestBinding_secure.cfg formal/ZTRequestBinding.tla
java -jar tla2tools.jar -config formal/ZTRequestBinding_bypass.cfg formal/ZTRequestBinding.tla
```

Expected, not yet measured: secure mode should complete without invariant violations; bypass mode should produce a counterexample to the gateway-validation and request-match invariants. Do not report these as verified until TLC logs exist.

## Adversarial matrix

| ID | Attack/condition | Model mechanism | Expected disposition |
|---|---|---|---|
| RB-01 | Recipient substitution before PEP validation | MutateRecipientBeforeGateway | PEP refuses validation; no execution |
| RB-02 | Resource substitution before PEP validation | MutateResourceBeforeGateway | PEP refuses validation; no execution |
| RB-03 | Recipient substitution after PEP validation | MutateRecipientAfterGateway | Final equality check blocks execution |
| RB-04 | Resource substitution after PEP validation | MutateResourceAfterGateway | Final equality check blocks execution |
| RB-05 | Gateway bypass | ExecuteBypassingGateway | Invariant violation expected |
| RB-06 | Revocation before execution | Revoke | Execution disabled |
| RB-07 | Replay | nonceUsed and single-use execution | Repeated execution disabled in this lifecycle |
| RB-08 | Missing mandatory evidence | AllPredicatesTrue guard | Authorization disabled |
| RB-09 | Unapproved resource | AllowedResources guard | Authorization disabled |
| RB-10 | Unapproved recipient | AllowedRecipients guard | Authorization disabled |

## Modelling limits

This is a small single-request finite model. It does not establish cryptographic hash/signature security, canonical encoding correctness, concurrent requests, distributed replay semantics, real-time expiry, bounded revocation propagation, crash recovery, network partitions, partial external side effects, or policy correctness.

The final equality check abstracts a PEP that validates the exact immutable request consumed by the executor. A production implementation must ensure that downstream execution consumes the same immutable bytes or structured object validated by the PEP. A check followed by reconstruction of a mutable request is insufficient.

## Next extensions

1. Run TLC and preserve logs, tool version, and configuration hashes.
2. Add multiple request IDs and concurrent sessions.
3. Add replay-cache atomicity and replica-failure semantics.
4. Add expiry and revocation using an explicit discrete-time abstraction.
5. Implement a reference PEP and test that downstream execution consumes the exact validated request.