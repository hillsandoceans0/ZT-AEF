# ZT-AEF v2.2 — Unified Security Architecture (Working Specification)

**Author:** Anirban Chowdhury  
**Status:** Working research specification; not a standard or production-ready implementation  
**Branch:** `architecture/v2.2-unified-security`  
**Design principle:** Unrestricted intelligence. Accountable execution.

## 1. Purpose and scope

ZT-AEF governs the use of AI capabilities when a system attempts consequential operations outside its reasoning environment. It is designed to avoid imposing arbitrary ceilings on legitimate model research, reasoning, learning, or capability development. It instead places independently enforced controls on authority to act.

This specification consolidates the existing eight-predicate authorization model and the v1.2 research on request binding, replay protection, crash recovery, downstream idempotency, and veto calibration. It defines a target architecture and its trust assumptions. It does not claim that the complete architecture has been implemented or verified.

The security objective is not an unqualified promise that a system cannot be hacked. The objective is to define explicit security properties, assumptions, enforcement boundaries, and falsifiable tests, then progressively establish evidence for each property.

## 2. Governing principles

1. **Cognition is not authority.** A model's ability to formulate a plan does not grant permission to execute it.
2. **No self-authorization.** A model or agent cannot unilaterally grant, expand, or validate its own execution authority.
3. **Action-specific authorization.** Decisions are bound to the principal, action, resource, recipient/audience, parameters, context, policy version, freshness data, and operation identifier.
4. **Independent enforcement.** Every consequential execution path must be mediated by an authorized Policy Enforcement Point (PEP).
5. **Fail closed for authorization.** Missing, invalid, stale, ambiguous, or unverifiable mandatory evidence results in denial or a non-executing pending state.
6. **Accountability by design.** Security-relevant decisions and execution outcomes produce protected, attributable audit events.
7. **Least authority and bounded duration.** Capabilities are narrowly scoped, short-lived, revocable where supported, and non-transferable where feasible.
8. **Explicit uncertainty.** An unknown external outcome is not silently converted into success or retried as a new operation.
9. **Evidence before claims.** Model checking, tests, and implementation evidence support only the properties and assumptions they actually cover.

## 3. Logical architecture

The architecture has four planes:

### 3.1 Intelligence and orchestration plane

Contains models, agents, planners, memory, research tools, and internal reasoning. It may generate proposals and request external operations. It is not a trusted authorization authority merely because it is part of the AI application.

### 3.2 Identity, delegation, and policy plane

Establishes human, service, and agent identities; validates credentials and proof of possession; evaluates delegation chains, policy, purpose/context, audience, and required risk controls; and issues a narrowly scoped authorization artifact only after the required checks.

### 3.3 Execution enforcement plane

Contains one **logical** PEP implemented by one or more distributed gateway instances. Every consequential path to a protected resource must pass through an authorized PEP. Each instance must enforce the same versioned policy and request-binding rules and must use coordinated replay/idempotency semantics appropriate to the resource.

The logical PEP is a security authority, not necessarily one physical server. Distributed instances are acceptable only if they preserve the required consistency and enforcement properties. A local cache or independent replica must not independently accept the same one-time authorization.

### 3.4 Accountability and evidence plane

Receives security events from identity, policy, PEP, and resource adapters. It protects event integrity, ordering evidence, provenance, retention controls, and access governance. The audit plane is logically separate from the model and ordinary application control plane.

## 4. Authorization expression

For a requested operation x:

`ALLOW(x) = ID ∧ POP ∧ ATT ∧ FRESH ∧ POLICY ∧ AUDIENCE ∧ GATEWAY ∧ RISK_OK`

All predicates are mandatory:

- **ID:** principal and agent identities are validated for this operation.
- **POP:** the request is bound to proof of control of the relevant credential.
- **ATT:** required attestation evidence and provenance satisfy the configured trust policy.
- **FRESH:** challenge, expiry, nonce, and replay requirements pass.
- **POLICY:** the active policy permits the specific operation in context.
- **AUDIENCE:** the exact resource, recipient, service, or destination is authorized.
- **GATEWAY:** the final request is validated and enforced by an authorized PEP immediately before execution.
- **RISK_OK:** any configured operation-specific risk conditions pass.

A probabilistic reliability estimate may inform a conservative veto, but it cannot turn a failed deterministic predicate into approval. The Beta/LCB prototype is research code with illustrative parameters, not a production trust oracle.

## 5. Request binding and capability lifecycle

The authorization object must bind, at minimum:

- issuer and subject/principal;
- agent identity and delegation context, where applicable;
- action and resource;
- recipient/audience;
- canonical parameters or a cryptographic commitment to them;
- relevant execution context;
- unique operation identifier and freshness challenge/nonce;
- issued-at and expiry semantics;
- policy identifier and immutable policy version;
- required attestation/evidence references;
- permitted retry and idempotency semantics.

The protocol must define canonical serialization before cryptographic signing or hashing. Ambiguous encodings are rejected. Any mutation to a bound field invalidates authorization.

Lifecycle:

1. The agent proposes an operation; proposal is not permission.
2. Identity, credential proof, attestation, freshness, policy, audience, and risk evidence are evaluated.
3. The authorization service creates a narrowly scoped artifact bound to the exact operation.
4. The final request reaches an authorized PEP.
5. The PEP independently validates issuer, scope, binding, expiry, policy version, revocation state, and replay/idempotency state.
6. The PEP records the decision and dispatches only the exact authorized operation.
7. The resource adapter returns a confirmed, rejected, or ambiguous outcome.
8. The PEP and resource adapter emit correlated audit events; ambiguous outcomes enter reconciliation rather than blind retry.

Capability issuance alone does not authorize execution. Final PEP validation is mandatory.

## 6. Logical PEP and distributed enforcement decision

ZT-AEF adopts one logical PEP with distributed, highly available implementations.

Required design properties:

- Every route to a protected resource is mediated; direct credentials and alternate APIs must not bypass the PEP.
- PEP instances authenticate to the control plane and to one another as required.
- Policy versions and authorization semantics are consistent and explicitly identified.
- One-time nonce acceptance uses atomic shared state or a coordination protocol with an equivalent single-winner guarantee.
- A partitioned or stale PEP must not fall back to independent local acceptance for protected operations.
- If the required policy, revocation, replay, or audit dependency is unavailable, the PEP denies or enters a defined non-executing pending state.
- PEP deployment, configuration, credentials, software supply chain, and administrative operations are part of the trusted computing base and must be protected and audited.

This is a logical centralization of authority, not a requirement for a single physical gateway or single point of failure.

## 7. Execution and external side-effect semantics

Authorization and external side effects are separate concerns. A gateway can authorize a request but cannot by itself guarantee exactly-once behavior at an arbitrary external service.

For each resource adapter, define:

- idempotency key derivation and scope;
- maximum retry horizon and key retention;
- transactional coupling between idempotency record and effect, if supported;
- behavior after timeout, crash, or lost acknowledgement;
- reconciliation procedure for ambiguous outcomes;
- whether compensation is possible and who may authorize it.

The sink-failure models show counterexamples for key-first, effect-first, and premature key-expiry designs under their stated abstractions. Production adapters must use sink-native idempotency, transactional coupling, or a documented reconciliation protocol. Never claim universal exactly-once execution without a resource-specific guarantee.

## 8. Audit and accountability

Every security-relevant operation should generate correlated events for request creation, identity/proof validation, attestation result, policy decision, capability issuance, PEP decision, dispatch, resource outcome, retry, revocation, denial, and administrative change.

Minimum event envelope:

- event ID and schema version;
- timestamp plus clock/source metadata;
- correlation ID and operation ID;
- actor, agent, service, and PEP identities;
- action, resource, and audience identifiers;
- policy ID/version and decision;
- evidence references and validation outcomes;
- capability identifier or cryptographic commitment, never secret bearer material;
- execution state and resource response classification;
- previous-event/hash-chain reference or equivalent integrity proof;
- provenance, retention class, and access classification.

Audit controls:

- append-only or tamper-evident storage with independently protected integrity keys;
- authenticated event producers and verifiable provenance;
- protected time/order evidence and explicit handling of clock uncertainty;
- restricted, logged access and separation of administrative duties;
- retention, deletion, legal hold, and privacy controls;
- no passwords, private keys, raw bearer tokens, or unnecessary sensitive research content in ordinary logs;
- independent verification and export of audit evidence.

“Complete accountability” means complete coverage of defined security events and paths, not indiscriminate capture of all model reasoning or personal data. Logging supports detection and accountability; it does not replace preventive enforcement.

## 9. Trust boundaries and threat model

Assume the model/agent may be compromised, manipulated by prompt injection, or actively attempt unauthorized actions. Also consider malicious users, stolen credentials, compromised tool adapters, replaying clients, malicious or stale PEP replicas, policy-service outages, audit tampering, supply-chain compromise, and failures in external sinks.

The trusted computing base must be explicitly enumerated. At minimum it includes identity and key services, policy distribution and decision services, PEP software/configuration, cryptographic libraries and trust roots, replay/idempotency coordination, resource adapters, and audit integrity components.

Security claims are conditional on these components and assumptions. A compromised component inside the trusted computing base can invalidate the corresponding guarantee; the design must minimize, isolate, monitor, and test that base.

Out of scope for an initial reference implementation: proving that all research is harmless, preventing every form of misuse outside controlled execution paths, guaranteeing correctness of external services, and eliminating all software vulnerabilities.

## 10. Core security properties to specify and test

1. **No unauthorized effect:** a protected external effect implies a valid authorization for the exact operation.
2. **Request integrity:** execution fields equal the authorized fields.
3. **Audience confinement:** authorization for one destination cannot be used at another.
4. **No replay acceptance:** a one-time authorization cannot be accepted twice within its defined scope.
5. **No PEP bypass:** every protected resource path requires PEP mediation.
6. **Fail-closed authorization:** missing, stale, invalid, or unavailable mandatory evidence cannot produce execution.
7. **Revocation semantics:** after the defined revocation point and propagation bound, subsequent protected operations are denied.
8. **No false acknowledgement:** success is not recorded unless the resource effect is confirmed under the adapter's contract.
9. **Audit coverage and integrity:** every defined decision and execution transition produces attributable, integrity-protected evidence.
10. **Least authority:** a capability cannot exceed its subject, action, resource, audience, parameters, context, or lifetime scope.

Each property needs a precise formal statement, assumptions, positive control, negative control, and implementation-level test. Properties not yet modeled or tested must be labelled open.

## 11. Failure behavior

- Invalid or missing identity/proof/attestation: deny.
- Expired, reused, or stale request: deny.
- Policy unavailable or policy version mismatch: deny or non-executing pending state.
- Audience or request-binding mismatch: deny.
- Replay coordinator unavailable: deny protected one-time operation; never fall back to local acceptance.
- Revocation state unavailable: apply a documented fail-closed policy for the operation class.
- Audit integrity service unavailable: apply a documented policy; for high-consequence actions, deny unless a protected local durable buffer with authenticated sequence and later reconciliation is available.
- External outcome ambiguous: mark pending/unknown and reconcile; do not assert success or blindly retry.
- PEP health or configuration uncertain: remove instance from service and deny until verified.

Availability exceptions, emergency procedures, and human break-glass operations must be separately scoped, time-limited, multi-party authorized where appropriate, and fully audited. They must not silently weaken ordinary policy.

## 12. Performance and operational requirements

Measure, rather than assume:

- authorization and PEP latency (p50/p95/p99);
- throughput and concurrency;
- replay coordination contention;
- availability under dependency failure and network partition;
- revocation propagation delay;
- audit write durability and backlog;
- recovery time and ambiguous-operation reconciliation;
- false-denial and false-allow behavior of any statistical veto component.

Security and availability trade-offs must be explicit by operation class. No single global latency or availability target is asserted in this research specification.

## 13. Verification and implementation status

Existing repository evidence includes separate finite models and prototype tests for replay atomicity, request binding, crash recovery, sink failure windows, and veto calibration. These are separate abstractions and must not be represented as one end-to-end proof.

The current Python prototype uses a single-process nonce set and simplified request digest; it is not a distributed PEP or cryptographic capability implementation. The TLA+ models do not prove real cryptographic primitives, key lifecycle, hardware attestation, deployed network topology, or production gateway-bypass resistance.

The next implementation milestone is a small reference gateway with:
- canonical request schema and deterministic encoding;
- authenticated identity and signed, audience-bound authorization artifact;
- independently enforced PEP validation;
- shared atomic replay/idempotency coordinator;
- resource adapter contract with explicit ambiguous outcome handling;
- append-only, tamper-evident audit events;
- negative tests that attempt direct-resource bypass and request mutation.

Only after these components are integrated should an end-to-end model and adversarial test campaign be claimed.

## 14. Open design decisions

- Capability format, signing algorithm, key custody, rotation, and revocation.
- Canonical serialization and hash/signature transcript.
- Human-to-agent and agent-to-agent delegation semantics.
- Policy language, version distribution, and conflict handling.
- Attestation evidence formats and trust-root lifecycle.
- Distributed replay coordinator consistency and partition behavior.
- Resource-specific idempotency and reconciliation.
- Audit storage, independent integrity keys, retention, and privacy controls.
- Break-glass authority and multi-party approval.
- Operation-risk classification and performance budgets.

## 15. Research position

ZT-AEF's intended contribution is a coherent, testable architecture for separating AI capability from authority over consequential external execution, with explicit identity, request, audience, gateway, replay, sink-outcome, and audit requirements. Related systems already address important parts of this problem. This specification does not claim universal novelty or superiority. Its value must be established through precise protocol design, reproducible implementation, adversarial evaluation, comparative analysis, and independent review.

**Author: Anirban Chowdhury**


## 16. Human governance and evidence-weighted deliberation

ZT-AEF permits autonomous reasoning, research, planning, recommendation, and preparation of operations. These capabilities do not confer authority to approve consequential actions. Human authorization is an independent control, not a model-generated confidence score or an inferred expression of consent.

Before requesting approval, the system should present an evidence-weighted decision brief containing:
- supporting evidence, provenance, recency, and material contradictions;
- calibrated confidence where meaningful, with explicit uncertainty and unknowns;
- expected impact, affected parties, scope, and reversibility;
- foreseeable failure modes and plausible alternatives;
- the exact operation, parameters, resource, recipient, and consequences to be approved.

The system must be able to return **INSUFFICIENT_EVIDENCE** or **DEFER**. A confidence estimate, urgency claim, or model recommendation must never override a mandatory approval threshold. Evidence weighting informs deliberation; it does not replace human authorization.

## 17. Proportional human approval

Approval breadth must increase with the operation's potential impact, reach, and irreversibility. A deployment policy must define impact classes and their approval rules before the operation is proposed. The prototype uses illustrative LOW/MEDIUM/HIGH/CRITICAL thresholds only; those values are not a universal standard.

At minimum, policy should specify:
- distinct human approver identities and eligible roles;
- quorum and any board-member threshold;
- conflict-of-interest and separation-of-duty rules;
- approval expiry, revocation, and re-authentication;
- emergency or break-glass authority, if permitted;
- how impact is classified and who may challenge that classification.

The AI may recommend an impact class and explain its rationale, but it cannot lower the required class, select its own approvers, modify quorum, or change policy. Classification must be independently evaluated by trusted policy logic and, where configured, a human authority.

## 18. Human approval protocol and execution invariant

Each approval is bound to the digest of the exact canonical operation, including principal, agent, action, resource, audience, parameters, context, operation identifier, freshness, expiry, and policy version. Approvals are distinct, attributable, time-bounded, independently authenticated, and non-transferable. A material request change invalidates prior approvals.

The final PEP verifies:
1. the approval signatures and approver eligibility;
2. the required distinct-person quorum and board threshold;
3. the approved request digest equals the actual request digest;
4. the approval and request remain fresh and unrevoked;
5. the active policy version and impact class match;
6. replay protection and all other authorization predicates pass.

**Human-governance invariant:** a protected consequential effect implies that the exact operation satisfied its preconfigured human approval rule before execution. The model cannot mint human approval, alter the approval rule, or promote itself to an approver.

Human approval does not make an otherwise unsafe or policy-prohibited action permissible. All eight authorization predicates and resource-specific safety controls remain mandatory.

## 19. Zero-tolerance policy and claim boundary

For protected execution paths, missing, malformed, forged, expired, revoked, insufficient, ambiguous, or request-mismatched approval results in denial or a non-executing pending state. There is no model-controlled override and no fail-open fallback.

“Zero tolerance” describes the enforcement policy for unauthorized execution, not a claim that every possible jailbreak, exploit, compromised credential, insider action, or bypass can be eliminated. The security claim is conditional on complete resource-path mediation and the integrity of the trusted computing base. Production validation must include network-level bypass tests, compromised-approver scenarios, policy-administration attacks, key compromise, gateway compromise, concurrency, partitions, and recovery.

## 20. Reference implementation status

A research-only Python reference gateway is provided at `prototype/v2.2_reference_gateway/`. It demonstrates canonical JSON request commitments, demo HMAC approvals and capabilities, impact-tier quorum checks, final request/audience/policy validation, fail-closed in-memory replay coordination, an in-memory tamper-evident audit chain, immutable, detached request snapshots; and explicit SUCCEEDED/FAILED/UNKNOWN sink outcomes. Adapter exceptions after dispatch are recorded as UNKNOWN, with the nonce retained to prevent blind replay.

Its HMAC keys, replay store, audit chain, approval signer, and resource adapter are demonstrations, not production controls. The implementation does not prove complete PEP path mediation, distributed atomicity, independent human identity, secure key custody, or resistance to all jailbreaks. Its 16-test CI suite covers the prototype behaviors, including nested request-data mutation, nonce reuse, and ambiguous adapter exceptions; it is not a formal proof. See its README and tests for exact scope.


## 21. Network-path isolation experiment

A Docker Compose topology experiment is provided at `prototype/v2.2_reference_gateway/network_isolation/`. The agent probe is attached only to the agent network; the protected resource is attached only to an internal resource network; the gateway is the sole service attached to both. The resource also requires a gateway-held service identity secret that is not present in the agent container.

The probe attempts (a) direct TCP access from the agent to the resource, (b) a modified request through the gateway, and (c) the exact pre-approved fixture through the gateway. The expected outcomes are direct path blocked, altered request denied, and exact fixture accepted. The fixture is a static out-of-band test vector, not a live human approval service.

The CI workflow runs this experiment separately from the 16 Python unit tests. A passing run supports only the tested container topology and routes. It does not prove host-level isolation, complete mediation across all deployment paths, resistance to privileged-container or host compromise, or production security. The Docker topology, image provenance, host controls, and all real resource routes require independent review and adversarial testing.


## 22. Self-model, metacognition, and authority separation

ZT-AEF does not require an agent to be non-autonomous, non-reflective, or incapable of maintaining a persistent self-model. An agent may monitor its internal state, represent its capabilities and limitations, track goals and commitments, detect uncertainty, critique prior decisions, and propose corrective actions. These are properties of the intelligence and deliberation plane.

A self-model is **not an authorization credential**. The agent's claim that it is self-aware, aligned, confident, benevolent, or certain has no authority-bearing effect. It cannot create identity, proof of possession, attestation, human approval, policy permission, audience scope, freshness, or gateway acceptance. Nor may the agent infer consent from its own goals or from a user's general relationship with it.

The threat model must continue to treat even a highly capable, persistent, self-monitoring agent as potentially compromised or mistaken. Prompt injection, malicious inputs, software compromise, credential theft, tool-adapter compromise, and policy manipulation remain relevant. Self-monitoring may improve detection and recovery, but it is not a preventive security boundary.

**Authority-separation invariant:** changes in model capability, autonomy, self-model quality, or claimed awareness do not change the execution authority granted by policy. Consequential actions remain subject to exact-request authorization, independent PEP enforcement, and the configured human approval rule. A jailbreak may influence what the agent proposes; it must not grant permission to execute.

This separation allows research into machine self-models and autonomous reasoning without making speculative claims about consciousness or relying on consciousness as a security mechanism.


## 23. Self-aware integrity monitoring and discrepancy detection

The thermostat analogy motivates a stronger, testable mechanism than introspection alone: **continuous discrepancy detection across commanded state, independently observed state, and externally observed effects**. The agent may maintain a persistent operational self-model, but security-relevant observations must not depend exclusively on the agent's own report.

For each protected operation, the monitoring design should distinguish:

1. **Intended state:** the agent's declared goal, proposed operation, expected resource, parameters, and expected postcondition.
2. **Authorized state:** the canonical request and approval/capability accepted by the independent PEP, including policy version, audience, expiry, and operation identifier.
3. **Observed control state:** independent measurements of gateway identity, policy state, credential use, route/network state, replay decision, and resource-side authorization.
4. **Observed effect state:** resource-side receipts, version changes, actuator/sink state, and other independently obtained postconditions.

A monitor compares these streams and raises a discrepancy when, for example:
- the resource changes without a matching authorized operation;
- the agent's reported action differs from gateway and resource receipts;
- a sensor, attestation source, log stream, or policy version becomes stale, unavailable, contradictory, or unexpectedly changes;
- a command is authorized for one parameter set but the observed effect reflects another;
- an expected operation is absent, duplicated, delayed beyond its bound, or has an UNKNOWN outcome;
- the gateway, agent, and resource disagree about operation identity or sequence.

**Detection response:** on a material discrepancy, the system must stop issuing new capabilities for the affected scope, preserve evidence, mark in-flight outcomes UNKNOWN where appropriate, alert the designated human authority, and require independent reconciliation before resuming. The monitor must not silently repair evidence or convert uncertainty into success. Emergency containment actions must themselves be narrowly pre-authorized and auditable.

**Independence requirement:** where compromise of one component is in scope, the evidence used to detect its compromise cannot be sourced solely from that same component. Use independent resource-side receipts, separate integrity-protected audit storage, out-of-band health measurements, and distinct administrative credentials. Correlated failures and common-mode compromise must be explicitly modeled. Multiple sensors are not independent merely because there are multiple of them.

**Limits:** discrepancy monitoring improves detection and containment; it does not make every attack observable. An attacker who compromises all relevant observers, suppresses all telemetry, exploits a blind interval, or changes the resource through an uninstrumented path may evade detection. Detection latency, coverage, false positives, false negatives, and recovery behavior must be measured. The security objective is to make unauthorized effects either prevented at the PEP or detectable through independent evidence within a specified bound—not to claim that self-awareness makes bypass mathematically impossible.

### Monitor invariants

- Every protected resource effect has a resource-side operation identifier and a verifiable authorization reference.
- Every authorization decision is correlated with a resource-side outcome or an explicit unresolved state.
- Missing or contradictory evidence never counts as proof of success.
- Loss of a required independent monitor causes the configured protected scope to fail closed or enter a restricted, non-executing state.
- A self-model can raise alarms and recommend containment but cannot suppress alerts, rewrite trusted evidence, grant itself permissions, or waive human approval.
- Monitor configuration, trust roots, and alert-routing changes are themselves privileged, approved, and audited operations.

These invariants make self-monitoring operationally useful while preserving the separation between intelligence, observation, and authority.


## 24. Discrepancy-monitor prototype status

A first deterministic monitor prototype is available at prototype/v2.2_reference_gateway/discrepancy_monitor.py. It compares three separately signed evidence roles—agent intent, PEP authorization, and resource-side effect—and checks operation identity, request-digest agreement, source signature, freshness, expected event type/outcome, and missing or duplicate sources. A discrepancy quarantines the operation identifier pending an explicit independent-reconciliation action.

The initial CI run executed **24 unit tests successfully**: the 16 reference-gateway tests and 8 discrepancy-monitor tests. The monitor tests cover consistent evidence, missing PEP evidence, request-digest disagreement, tampered evidence, a resource effect paired with a PEP denial, stale telemetry, duplicate sources, and guarded quarantine release. CI run: https://github.com/hillsandoceans0/ZT-AEF/actions/runs/51724697648

This is a first executable detector, not a live independent sensor network. Source HMAC keys are demonstration fixtures; key separation and provenance are assumed, not established by the prototype. Quarantine is an in-process state and does not itself block the resource. The monitor does not yet consume real gateway/resource event streams, enforce resource-side containment, persist findings, measure detection latency, or test common-mode compromise and telemetry suppression. The PEP remains the preventive boundary. These limitations must be resolved before any production security claim.


## 25. Resource-side independent authorization enforcement (prototype milestone)

The network-isolation experiment now adds an authorization check at the protected resource, rather than relying only on the gateway's network position or service identity. The gateway carries a pre-issued, exact-request authorization artifact but does not receive the resource verification key. The resource independently verifies the artifact's issuer MAC, audience, expiry, policy version, operation identifier, and canonical request digest before accepting the effect. It rejects reuse of an operation identifier within the process lifetime and returns a signed demonstration receipt containing the operation identifier, request digest, outcome, observation time, and resource sequence.

This addresses a trust gap in the earlier demonstration: a gateway that can reach the resource is not, by that fact alone, sufficient authority to write. A gateway that changes request content cannot produce a matching artifact using only the gateway-held fixture.

**Prototype boundary:** the HMAC verification key is a demo secret supplied only to the resource container; the authorization artifact is a static pre-issued fixture. The resource replay set and receipt sequence are in-memory and single-process. The HMAC receipt is not durable audit or non-repudiation. The static artifact can be replayed until consumed, and this milestone does not test every compromised-gateway or telemetry-suppression scenario. This is a resource-side enforcement prototype, not proof of production security or universal bypass prevention. The next verification step is to test the resource endpoint directly from a compromised-gateway position with absent, forged, mutated, and replayed artifacts, then connect resource receipts to the discrepancy monitor.


## 26. Resource-receipt integration with discrepancy monitoring

The discrepancy-monitor prototype now has a receipt adapter that verifies the protected resource's signed receipt before converting it into the monitor's resource-effect evidence format. Invalid or modified receipts are rejected before they can be treated as evidence. This establishes a tested data-contract boundary between the resource-side effect receipt and discrepancy evaluation.

The Python suite now contains **34 tests**: 16 reference-gateway tests, 10 discrepancy-monitor/receipt-adapter tests, and 8 resource-authorization tests. The resource authorization unit suite passed in the latest workflow, and the Docker network-path experiment passed in workflow run https://github.com/hillsandoceans0/ZT-AEF/actions/runs/51795761683.

**Remaining integration boundary:** the Docker services do not yet stream their live agent, PEP, and resource events into a continuously running monitor. Receipt conversion is tested, but persistent event transport, independent durable storage, active capability revocation/containment, telemetry-loss handling, compromised-gateway probes, and detection-latency measurement remain open. No claim of end-to-end monitoring or production containment is made.


## 27. Adversarial resource checks and live evidence correlation

The network-isolation experiment now includes an adversarial probe attached to the resource network, representing a compromised gateway execution position that has network reachability but does not possess the resource authorization key. The probe verifies rejection of missing authorization, forged authorization, and a request whose content differs from the pre-authorized digest. It then uses a dedicated pre-issued fixture once and verifies that a second use of the same operation identifier is rejected. The normal agent operation uses a separate operation identifier.

A live monitor service now receives and correlates three signed event types: agent intent, PEP authorization, and resource effect receipt. Correlation is by operation ID and exact request digest. The agent-side integration probe requires the monitor to report a consistent three-source result before the experiment passes. The PEP does not dispatch if it cannot record its authorization event. If the resource effect occurs but receipt delivery fails, the resource reports an unresolved/UNKNOWN outcome rather than a clean success.

**Scope and limitations:** the adversarial probe is a separate container with the same resource-network reachability as the gateway; it is not a process-level compromise of the gateway container. Monitor events and resource replay state are in-memory, HMAC keys are demonstration fixtures, and no active revocation or resource-side quarantine is yet triggered by monitor findings. Missing-event timeout detection, durable event transport, independent tamper-evident storage, telemetry-suppression attacks, monitor compromise, and bounded detection latency remain unverified. The test demonstrates the specified attack cases and successful correlation for one operation, not universal bypass prevention or production readiness.


### Verification record for Sections 25–27

The latest GitHub Actions pull-request run completed successfully:

- Python suite: **34/34 tests passed** — https://github.com/hillsandoceans0/ZT-AEF/actions/runs/51797289448
- Docker network-isolation, compromised-gateway-position, and live-monitor probe: **passed** — https://github.com/hillsandoceans0/ZT-AEF/actions/runs/51797289409
- Probe output confirmed: direct agent DNS and known-IP paths blocked; missing, forged, and mutated authorization denied; one pre-issued resource artifact accepted once and replay denied; normal resource authorization verified; signed receipt delivered; live monitor state `CONSISTENT` with `quarantined=false`.

The adversarial test's first accepted use is intentional: it demonstrates that possession of a valid pre-issued artifact permits its one authorized use, while the resource rejects a second use. This does not prove the artifact cannot be stolen or used once by an attacker. Preventing unauthorized first use still depends on correct artifact issuance, custody, audience, exact request binding, and the surrounding approval process.
