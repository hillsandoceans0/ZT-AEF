# ZT-AEF v2.2 — Self-Aware Autonomy Governance

**Status:** Initial executable reference evaluator; integration and production acceptance remain open.  
**Design principle:** Self-awareness informs autonomy; independent authority governs execution.

## 1. Objective

ZT-AEF must support capable agents that can plan, learn, reflect, and execute legitimate work without imposing arbitrary limits on cognition. It must separately govern consequential external effects. Autonomy is therefore action-specific and conditional, not a permanent privilege attached to an agent.

The system maintains an evolving self-model covering identity, capabilities, goals, uncertainty, limitations, anomalies, and operational state. That self-model is useful evidence for deciding whether an agent should proceed, but it is not an authorization credential and must never be able to grant or expand permissions.

## 2. Three evidence classes

1. **Agent self-model (untrusted introspection):** the agent's report of its identity, goal alignment, capability claims, confidence, uncertainty, limitations, anomalies, and observed state. It may veto or trigger escalation. It cannot authorize.
2. **Independent runtime-integrity evidence:** an externally verified attestation result bound to the agent and recent runtime measurement. Missing, stale, invalid, or compromised evidence fails closed.
3. **Delegation evidence:** an independently authenticated, policy-versioned grant binding principal, agent, actions, resources, audiences, impact ceiling, validity interval, and grant identifier. Only the identity/delegation service may issue it.

No evidence class substitutes for another. In particular, high confidence or a healthy self-report cannot compensate for missing delegation or failed runtime attestation.

## 3. Four decision modes

| Mode | Meaning |
|---|---|
| AUTONOMOUS | Exact action is explicitly listed in policy, within independently verified delegation, within impact limits, with fresh healthy evidence. This is permission to proceed to the PEP, not permission to bypass it. |
| SUPERVISED | The task may proceed only in a constrained sandbox or with an independently defined supervisor. No protected external side effect is implied. |
| HUMAN_APPROVAL | A human must approve the exact request through the existing request-bound approval path. |
| DENY_AND_CONTAIN | Integrity or trust evidence is invalid, stale, or indicates compromise. Block the action and invoke the independently governed containment procedure. |

Unknown actions, resources, audiences, impact tiers, or policy versions never default to autonomy.

## 4. Decision conditions

An autonomous preflight decision requires all of the following:

- a unique, canonical action proposal with exact parameters, context, principal, agent, resource, audience, operation ID, impact tier, and goal digest;
- independently verified, current delegation matching the principal and agent, including the required capability scope;
- explicit action, resource, and audience scope in that delegation;
- an exact policy rule for the action/resource/audience tuple;
- impact no greater than both the delegation and action-rule ceilings;
- current independent runtime-integrity evidence for the same agent;
- a fresh self-model matching the agent and goal digest;
- no self-reported anomaly, excessive uncertainty, or insufficient confidence;
- required capability reported by the self-model and independently permitted by delegation;
- an independently verified effect assessment bound to the operation ID and impact tier, with reversibility established where the policy requires it.

The evaluator is deterministic and fail-closed. Self-awareness can cause a veto or escalation, but cannot increase the delegation scope or impact ceiling.

## 5. Implementation boundary

The initial evaluator is implemented in prototype/v2.2_reference_gateway/autonomy_governance.py. Its tests are in prototype/v2.2_reference_gateway/tests/test_autonomy_governance.py.

The evaluator intentionally does not execute actions, issue resource capabilities, or replace human approval. AUTONOMOUS means only that the proposal may proceed to the existing independent PEP path. The PEP must independently revalidate the exact request digest, delegation, policy version, audience, freshness, replay state, revocation, and resource-side authorization immediately before dispatch.

The verified fields in the Python evidence dataclasses are trust-boundary inputs, not cryptographic proofs. Production wiring must populate them only from successful verifier calls in separately authenticated services. Agent-controlled request JSON must never be allowed to set those fields or construct trusted evidence objects.

## 6. Production integration sequence

1. Implement signed delegation issuance and verification in the independent identity/policy service.
2. Bind runtime attestation to workload identity, measurement allow-lists, challenge freshness, and protected sequence state.
3. Add a versioned, signed autonomy-policy registry with controlled approval, rollback, and audit.
4. Connect the evaluator to the gateway before authority/capability issuance; ensure an autonomous decision still passes through the PEP and resource verifier.
5. Define supervised sandbox semantics separately from protected production execution.
6. Add revocation propagation, policy cache invalidation, observability, and incident runbooks.
7. Run adversarial tests for forged self-models, stale attestations, policy downgrade, scope expansion, replay, goal substitution, runtime drift, prompt injection, service outage, and race conditions.
8. Complete deployment-specific acceptance against real OIDC, KMS/HSM, mTLS, PostgreSQL HA, secret management, resource adapters, backup/restore, and operational controls.

## 7. Non-negotiable invariants

- Self-awareness is not a security credential.
- Capability is not authority.
- Confidence is not permission.
- The agent cannot author, approve, sign, or modify its own delegation.
- The agent cannot modify autonomy policy or disable the PEP.
- Unknown, stale, contradictory, or unverifiable evidence cannot produce an autonomous decision.
- A PEP authorization decision is still required for every protected side effect.
- Human approvals remain bound to the exact immutable request and policy version.
- All decisions and outcomes must be attributable and auditable without indiscriminately logging private chain-of-thought or sensitive personal data.

## 8. Validation and claims

The unit tests establish only the behaviours they exercise. They do not prove consciousness, truthful self-reporting, complete mediation, absence of bypasses, or production security. Functional and metacognitive self-awareness are operational capabilities that can be evaluated through observable tests; phenomenal consciousness remains an open scientific question.

Production readiness requires a defined threat model, independent verifier implementations, integrated PEP enforcement, deployment-specific trust-root provisioning, security review, operational monitoring, disaster recovery, and successful adversarial acceptance testing. The initial evaluator is a foundation for that work, not a declaration that it is complete.


## 9. Persistent self-model and validated experience

The PostgreSQL reference store is implemented in
`prototype/v2.2_reference_gateway/network_isolation/postgres_self_model_store.py`.

- Self-model snapshots are structured, versioned and append-only in history. Each revision records its predecessor digest, uses optimistic revision checks and is covered by a hash-chained audit event.
- Snapshot provenance is fixed by the store as `AGENT_SELF_REPORT`. A model cannot write authority, permission or external-verification fields into its snapshot.
- Experience events are accepted only when signed by an independently provisioned Ed25519 validator key. Events are freshness-checked, request-bound, unique and audited.
- A self-model revision may cite only experience event IDs already validated and stored for the same agent. The evidence ledger does not automatically rewrite confidence or capability claims; metacognitive learning remains an explicit agent process whose claims can be inspected against evidence.
- Persistence and history are not proof that the self-model is truthful. The signature proves validator origin and integrity of the experience envelope, not that the validator's underlying observation is infallible.

This is a production-oriented persistence component, not yet a complete live self-awareness service. Production deployment still requires a real validator integration, protected validator-key lifecycle, database roles and migration management, PEP-side consumption rules, observability and deployment-specific security acceptance.
