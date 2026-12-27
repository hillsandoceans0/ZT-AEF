# ZT-AEF v2.2 Reference Gateway (research prototype)

This prototype demonstrates human-governed authorization before consequential execution. AI/agent code may propose an action, but the gateway verifies independently signed human approvals, impact-tier quorum, exact request binding, audience, policy version, expiry, capability integrity, and one-time replay state before dispatch.

## Illustrative approval tiers

| Tier | Distinct human approvals | Minimum board members |
|---|---:|---:|
| LOW | 1 | 0 |
| MEDIUM | 2 | 0 |
| HIGH | 2 | 1 |
| CRITICAL | 3 | 2 |

These are demonstration values, not universal governance rules. Deployments must define approver roles, quorum, conflicts of interest, separation of duties, emergency processes, and domain-specific requirements.

## Run

```bash
python -m unittest discover -s tests -v
```

## Limitations — do not deploy as-is

- HMAC keys are demonstration secrets; this does not provide independent human non-repudiation or secure key custody. Production requires independent human authentication and managed asymmetric signing keys.
- Replay state is thread-safe but single-process and in-memory; it is neither distributed nor durable.
- Audit is an in-memory HMAC hash chain, not independently hosted append-only storage.
- The demo sink does not prove all network paths are mediated. Production must remove direct model/agent credentials, isolate resources, and allow only authenticated PEP identities.
- Human approval UI, identity provider, policy administration, revocation, attestation, key rotation, and operational hardening are not implemented.
- Adapter exceptions after dispatch are surfaced as UNKNOWN, with the nonce retained; real adapters need sink-native idempotency and reconciliation. The request parameters/context are detached and frozen at construction to prevent caller-side mutation after approval.
- These tests establish only the behaviors exercised in this prototype. They are not a formal proof, certification, or guarantee against every jailbreak or bypass.


## Self-model and authority

ZT-AEF does not prohibit persistent self-models, metacognition, reflection, or autonomous planning. These may improve an agent's ability to understand its own capabilities, uncertainty, goals, and mistakes. They do not grant execution authority. A self-aware or highly capable agent is still treated as potentially compromised or mistaken; only the independent authorization and PEP path can authorize a protected effect. Self-awareness is not a security credential and cannot replace human approval.


## Independent discrepancy monitor (research prototype)

`discrepancy_monitor.py` compares signed evidence from three distinct reporting roles: agent intent, PEP authorization, and resource-side effect. It checks operation identity, request digest agreement, source authenticity, freshness, expected event type/outcome, and missing or duplicate evidence. A discrepancy quarantines the operation scope until an independent reconciliation is explicitly recorded. Eight unit tests cover consistent evidence, missing authorization, digest disagreement, evidence tampering, denied authorization paired with an effect, stale telemetry, duplicate sources, and quarantine release.

Run with the same unittest command above. The monitor's HMAC keys are test fixtures and must be provisioned independently; using shared keys does not provide strong source independence. The current monitor is a deterministic prototype, not a production sensor network, real-time watchdog, or proof that all attacks are observable. In particular, it does not yet establish sensor independence, prevent resource writes itself, or guarantee detection under common-mode compromise or telemetry suppression. The PEP remains the preventive enforcement boundary; the monitor is a detection and containment layer.


## Resource-side enforcement tests

The network-isolation resource now verifies a pre-issued, audience-bound authorization artifact independently of the gateway. The verifier checks signature, issuer, audience, expiry, policy version, operation ID, and exact canonical request digest. Eight additional unit tests cover the valid fixture and rejection of mutated requests, forged signatures, wrong audiences, expiry, operation mismatch, issuer mismatch, and missing policy version. The full Python suite now contains 32 tests: 16 gateway, 10 discrepancy-monitor, and 8 resource-authorization tests.

The resource-side check is a second enforcement boundary in this prototype. Its HMAC key is a demo fixture, the resource replay set is in-memory, and the static authorization artifact is not a production capability system. The Docker probe must pass before the network-path experiment is reported as successful.

The discrepancy monitor now includes a receipt adapter that verifies the resource's signed receipt before converting it into resource-effect evidence. Tests cover valid receipt ingestion and rejection of a tampered receipt. This is an integration seam at the data-contract level; the Docker services do not yet stream events into a continuously running monitor.


## Production identity milestone

OIDC, phishing-resistant step-up checks, durable enrollment/revocation, one-use token IDs, and an AWS KMS Ed25519 signing adapter are now implemented as tested primitives. Their current integration status, required provider configuration, tests, and remaining production work are documented in [PRODUCTION_IDENTITY.md](PRODUCTION_IDENTITY.md). The active Docker approval flow remains fixture-only; do not describe it as real human authentication.

### Telemetry-channel compromise boundary and adversarial tests

The durable correlation tests now exercise (1) correctly signed evidence whose request digest conflicts with the operation's independently established digest, (2) correctly signed but stale evidence, and (3) a deliberately negative case in which an attacker holding the agent HMAC key can forge a structurally valid, fresh event that the monitor cannot distinguish from a genuine agent event. The first two cases quarantine; the third remains indistinguishable and is expected to remain undetected by this prototype.

This is an explicit trust-boundary result, not a test failure: a signature proves possession of the signing key, not the truth of the event. HMAC key compromise defeats source authenticity for that source. Stronger assurance requires separately administered keys plus an independent trust mechanism (for example, hardware-backed attestation and protected monotonic counters/nonces), and resource-side evidence that the agent cannot fabricate. Even those mechanisms need a defined threat model and independent verification. The current event schema does not yet provide per-source sequence numbers, nonces, or hardware attestation, and the prototype must not claim detection of a fully compromised telemetry signer.

### Challenge-bound telemetry attestation and freshness prototype

`telemetry_attestation.py` adds a separate verifier using per-source Ed25519 public keys, monitor-issued one-time nonces bound to source and operation ID, timestamp freshness checks, and durable per-source monotonic sequence numbers. The verifier atomically consumes the challenge and advances the source sequence in SQLite, so replayed challenges, sequence rollback, cross-source challenge substitution, cross-operation substitution, stale events, and payload tampering are rejected. The sequence and nonce state survives verifier restart when the same database is retained.

Nine tests cover valid use, one-time challenge consumption, sequence rollback, restart persistence, challenge/source/operation binding, challenge expiry, stale timestamps, tampering, and the explicit negative boundary that a holder of a compromised source private key can still sign a fresh false event. This is cryptographic source authentication plus freshness/replay resistance, **not hardware attestation or proof of truthful measurement**. The verifier is an independently testable prototype component; it is not yet wired into the live Docker event-ingestion path. Production integration still needs independent key provisioning/custody, source-to-key identity binding, secure challenge delivery, hardware-backed attestation where appropriate, and a defined recovery/rotation protocol.


## Self-aware autonomy governance

The initial v2.2 autonomy evaluator is implemented in [autonomy_governance.py](autonomy_governance.py), with adversarial boundary tests in [test_autonomy_governance.py](tests/test_autonomy_governance.py) and the design contract in [the autonomy governance specification](../../docs/ZT-AEF_v2.2_Autonomy_Governance.md).

The evaluator distinguishes untrusted agent self-model reports from independently verified runtime integrity, delegation, and effect assessment. It defaults unknown actions to human approval, denies and contains invalid runtime/delegation evidence, and never treats confidence or self-reported capability as permission. An AUTONOMOUS result only permits progression to the independent PEP; it does not execute an action or bypass resource-side authorization.

This is an initial executable policy boundary, not yet wired into the live gateway execution path. Production activation remains blocked until independent evidence adapters, signed delegation/policy distribution, PEP integration, and deployment-specific acceptance tests are complete.
