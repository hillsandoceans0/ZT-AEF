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
