# ZT-AEF: A Zero-Trust Framework for Governing Consequential AI Execution

**Anirban Chowdhury**  
Independent Research Proposal  
Version 1.0 — 24 December 2026

## Abstract

The rapid expansion of AI capabilities raises a governance question that is distinct from model capability: under what conditions should an AI system be authorized to perform consequential actions in external environments? This paper presents the Zero-Trust AI Execution Framework (ZT-AEF), a proposed architecture that separates cognition and legitimate research from execution authority. ZT-AEF places a conjunctive authorization boundary around consequential operations. The decision requires established identity (ID), proof-of-possession (POP), valid attestation (ATT), freshness (FRESH), policy compliance (POLICY), explicit audience authorization (AUDIENCE), passage through a policy-enforcement gateway (GATEWAY), and risk approval (RISK_OK). Successful authorization yields a short-lived, scoped, revocable capability rather than broad standing permission.

The paper describes the system model, authorization lifecycle, replay-control design, revocation considerations, and formal abstraction. Native TLC model checking was performed on finite TLA+ models. The atomic shared replay-cache abstraction completed without invariant violation, while split check-then-commit and independent local-cache abstractions produced counterexamples. Two finite session configurations completed; the original three-valued two-nonce/two-flow session configuration did not complete because of state-space growth. These results are limited to the supplied abstract models and do not establish production security. The contribution is a governance architecture and a reproducible formal-design exploration, not a certified standard or deployed security solution.

**Keywords:** AI governance; AI safety; zero trust; execution control; authorization; capability security; TLA+; formal methods; model checking.

## 1. Introduction

AI governance debates often combine several different questions: what systems may be developed, what knowledge may be explored, what data or infrastructure may be accessed, and what actions may be executed in the world. These questions are related but not identical. A system's ability to reason about an action does not by itself establish that it should be authorized to perform that action.

ZT-AEF proposes a narrower technical focus: govern the authority to perform consequential external operations. The framework's guiding proposition is, “Restrict dangerous usage, not legitimate innovation and research.” This is not a claim that research is inherently harmless. Research environments may involve sensitive data, dangerous capabilities, or access to external systems and can require proportionate safeguards. The distinction is that broad limits on AI development should not be the only or default mechanism for controlling external execution.

The framework's companion principle is “Freedom to think. Accountability to act.” It aims to make action authority explicit, bounded, auditable, and revocable.

### 1.1 Research questions

This proposal addresses four questions:
1. Can authorization be expressed as a conjunction of independently testable predicates bound to a specific action and audience?
2. Can execution authority be represented as a narrowly scoped, short-lived capability?
3. What replay-control assumptions are necessary when multiple enforcement replicas process requests?
4. What can finite formal models demonstrate, and where do their conclusions stop?

### 1.2 Contributions

This paper contributes:
- a separation between cognition and external execution authority;
- an eight-predicate authorization expression that includes explicit audience authorization;
- a request-bound capability and enforcement lifecycle;
- an abstract replay model contrasting atomic shared state, split check/commit, and replica-local caches;
- finite native TLC results, counterexamples, and explicit limitations;
- an engineering roadmap for implementation-level evaluation.

## 2. Related work and conceptual foundations

ZT-AEF builds on established security and risk-management foundations; it does not introduce zero trust, proof-of-possession, or formal specification as new concepts.

NIST SP 800-207 describes zero-trust architecture as a resource-focused approach in which subject and device authentication and authorization are evaluated before access to enterprise resources is established [1]. ZT-AEF adopts this resource- and request-oriented perspective but applies it specifically to AI-initiated consequential operations, making the action, destination audience, execution gateway, and bounded capability explicit in one authorization expression.

The NIST AI Risk Management Framework provides a voluntary, lifecycle-oriented structure for incorporating trustworthiness considerations into the design, development, use, and evaluation of AI systems [2]. Its Generative AI Profile further identifies risks and suggested risk-management actions for generative AI contexts [3]. These frameworks address broad organizational AI risk management; ZT-AEF is intended as a complementary technical control architecture for authorization at the boundary of consequential external execution. It does not replace lifecycle risk management, governance, human oversight, or domain-specific safeguards.

Proof-of-possession and replay resistance also have established precedents. IETF RFC 9449 specifies Demonstrating Proof of Possession (DPoP) for sender-constraining OAuth tokens and detecting replay of access and refresh tokens [4]. Importantly, RFC 9449 states that a DPoP proof by itself is not an authentication or access-control mechanism. ZT-AEF similarly treats proof-of-possession as one mandatory predicate rather than as sufficient authorization. RFC 9700 documents current OAuth 2.0 security best practices and updates the associated threat model [5]. These standards provide relevant protocol-level mechanisms, but they do not by themselves specify the complete AI-action governance model proposed here.

The formal specifications use the Temporal Logic of Actions (TLA+) and the TLC model checker. Lamport's *Specifying Systems* provides the foundational treatment of TLA+ and its use in specifying and checking concurrent and distributed systems [6]. The present models are deliberately finite abstractions; their checked properties must be interpreted only within the supplied specifications and configurations.

The intended contribution is therefore not a claim to have invented the component security mechanisms. It is a proposed composition and governance framing: bind an AI-initiated operation to identity, proof, attestation, freshness, policy, audience, enforcement boundary, and risk approval, then grant only a short-lived and narrowly scoped capability. The extent to which this composition is novel or superior to particular existing systems remains a question for a fuller comparative study and independent review.

## 3. System model

The logical actors are:
- **Principal / AI agent:** initiates a request.
- **Identity authority:** establishes principal identity and credential status.
- **Credential holder:** proves control of a credential.
- **Attestation verifier:** checks evidence and provenance where required.
- **Policy decision point:** evaluates action, resource, audience, context, and policy.
- **Capability issuer:** issues constrained authorization after successful checks.
- **Policy enforcement point / gateway:** validates and mediates execution.
- **External resource:** service, account, recipient, device, or system affected.
- **Audit service:** records decision and execution metadata with data minimization.

A deployment may consolidate roles, but must document the resulting trust assumptions. Internal components are not automatically trusted merely because they are within one organization or application.

## 4. Authorization model

For a requested action x:

**ALLOW(x) = ID ∧ POP ∧ ATT ∧ FRESH ∧ POLICY ∧ AUDIENCE ∧ GATEWAY ∧ RISK_OK**

Each term is mandatory:
- **ID:** the requesting principal is identified.
- **POP:** proof binds the request to control of the relevant credential.
- **ATT:** required attestation evidence and provenance are accepted.
- **FRESH:** challenge / request freshness and replay controls pass.
- **POLICY:** the requested operation complies with the active policy.
- **AUDIENCE:** the target, recipient, or destination is explicitly authorized.
- **GATEWAY:** the operation is mediated by the designated enforcement point.
- **RISK_OK:** risk checks permit the operation under configured policy.

Unknown or failed mandatory evidence must not become implicit approval. A risk score cannot compensate for a failed identity, freshness, audience, or enforcement check. The model leaves predicate-specific algorithms and thresholds to a future protocol profile.

## 5. Authorization lifecycle

A proposed request lifecycle is:

1. Construct an integrity-protected request binding principal, action, parameters, resource, audience, context, nonce, expiry, and policy version.
2. Issue a fresh challenge.
3. Submit proof-of-possession and required evidence bound to the challenge and request.
4. Verify identity, proof, attestation, provenance, freshness, and replay state.
5. Evaluate policy, audience, and risk.
6. Issue a short-lived capability scoped to the authorized operation.
7. Validate the capability and request binding at the gateway immediately before execution.
8. Monitor lease validity and revocation; deny subsequent actions when authority expires or is revoked.
9. Record the decision and outcome with privacy-conscious audit metadata.

The lifecycle is a design outline, not a complete interoperable protocol. Canonical encoding, cryptographic transcript construction, retry semantics, idempotency, and partial-operation handling remain to be specified.

## 6. Capability properties

The capability should be scoped to the minimum action and resource, bound to an explicit audience, limited in time, bound to the request, revocable, and non-transferable where feasible. It should not grant an agent general-purpose authority. Delegation, attenuation, renewal, emergency override, and multi-party approval are open design areas.

## 7. Replay protection

The TLA+ replay abstraction models two enforcement replicas and proof values. It compares:
- atomic shared insert-if-absent acceptance;
- a split check-then-commit operation;
- independent local replay caches.

The native TLC run for the atomic shared model completed with 9 generated states and 4 distinct states, with no invariant violation. The split model generated a counterexample: two replicas can both check that a proof is unused before either commits it, after which both commits accept it. The local-cache model also generated a counterexample: each replica can accept the same proof against its own empty cache.

These results motivate a requirement for atomic shared replay-state semantics or a coordination protocol with equivalent guarantees. They do not prove that any particular distributed cache or database implements the required semantics. Partition, failover, eviction, crash recovery, and persistence need additional modeling and implementation tests.

## 8. Session, revocation, and enforcement model

The session specification represents phases for offline, challenge, evidence, verification, policy evaluation, capability, active operation, denial, and termination. It also models nonce consumption, lease validity, revocation, PEP awareness of revocation, network partition state, and flow opening.

The model is untimed and considers one session at a time. Its fairness assumptions and temporal properties do not establish a real-time revocation service-level objective. A deployed system must define maximum stale-authorization intervals, behavior during revocation-service unavailability, active-operation interruption semantics, clock assumptions, and races between revocation and execution.

## 9. Formal verification method and results

The specifications were checked with native TLA+ TLC model checking. The recorded tool version is 2026.12.24.010009. The repository release includes the models, configurations, logs, manifest, and report.

| Model / configuration | TLC result | States generated | Distinct states |
|---|---|---:|---:|
| Replay atomic shared | PASS | 9 | 4 |
| Replay split check/commit | Expected counterexample | 34 | 22 |
| Replay independent local caches | Expected counterexample | 6 | 6 |
| Original three-valued session, 1 nonce / 1 flow | PASS | 237,733 | 79,342 |
| Quotient session, 2 nonces / 2 flows | PASS | 113,956 | 38,130 |
| Original three-valued session, 2 nonces / 2 flows | Incomplete | — | — |

The session quotient groups evidence values F and U into NOT_T because the current model's authorization guards test only whether a value equals T. This preserves the guard outcomes of the specified model. The original three-valued model was separately checked in the smaller one-nonce/one-flow configuration. The full original three-valued two-nonce/two-flow configuration was attempted but stopped due to state-space growth; it is not a passing result.

The replay counterexamples are expected negative findings. They demonstrate invariant violations in the modeled split and local-cache designs.

## 10. Limitations

The finite checks establish properties only of the supplied abstract models and configurations. They do not verify:
- cryptographic primitives, signature algorithms, or protocol composition;
- key generation, storage, rotation, recovery, or compromise;
- hardware attestation or trust-root governance;
- real distributed cache linearizability, partition, failover, eviction, or recovery;
- physical clock accuracy or numeric freshness and revocation bounds;
- deployed gateway-bypass resistance;
- policy correctness, fairness, or risk-score validity;
- privacy, insider threats, supply-chain threats, or operational processes;
- correctness or security of any deployed implementation.

The model's abstraction omits important implementation details. Therefore, the results should be described as finite abstract-model verification, not proof that ZT-AEF is secure or production-ready.

## 11. Discussion

ZT-AEF's central governance idea is to separate permission to develop and reason from permission to act externally. In practical terms, an agent may be able to formulate a plan without holding a capability to execute it. When execution is requested, the action must be explicitly authorized for its target and context, pass through an enforcement boundary, and remain within a bounded capability.

This approach may help focus controls on consequential use while preserving space for legitimate research and innovation. It does not eliminate the need for domain-specific safeguards, human oversight, legal requirements, or restrictions on dangerous access. The right control depends on the potential consequences and environment.

The framework also shifts attention from agent identity alone to action-specific authorization. A trusted agent should not automatically be allowed to perform every action, against every resource, for every audience, indefinitely.

## 12. Future work

The next research stage should:
1. specify a cryptographic request transcript and canonical serialization;
2. define a capability token format and key lifecycle;
3. model distributed replay state under partitions, failover, eviction, and crash recovery;
4. add bounded-time freshness, lease, and revocation semantics;
5. model concurrent sessions, multiple PEPs, retries, and partial execution;
6. define attestation provenance and trust-root lifecycle;
7. implement a reference enforcement gateway and test bypass resistance;
8. conduct fault-injection, property-based, adversarial, and integration testing;
9. commission independent security review;
10. compare the architecture against relevant standards and prior systems with a verified bibliography.

## 13. Conclusion

ZT-AEF proposes a zero-trust authorization boundary for consequential AI execution. Its core rule is that authority should be explicit, action-specific, audience-bound, scoped, short-lived, and revocable. The finite TLC results illustrate both a replay-control design that satisfies the modeled at-most-once invariant and alternative designs that admit counterexamples. They also expose the limits of finite state-space exploration and the importance of transparent reporting.

The framework is a research proposal and formal-design exploration, not a certified standard or production security guarantee. Its intended contribution is to advance a practical governance distinction: restrict dangerous usage and consequential execution authority without unnecessarily restricting legitimate innovation and research.

**Author:** Anirban Chowdhury


## References

[1] S. Rose, O. Borchert, S. Mitchell, and S. Connelly, “Zero Trust Architecture,” National Institute of Standards and Technology, NIST Special Publication 800-207, Aug. 2020. doi: [10.6028/NIST.SP.800-207](https://doi.org/10.6028/NIST.SP.800-207).

[2] E. Tabassi, “Artificial Intelligence Risk Management Framework (AI RMF 1.0),” National Institute of Standards and Technology, NIST AI 100-1, Jan. 2023. doi: [10.6028/NIST.AI.100-1](https://doi.org/10.6028/NIST.AI.100-1).

[3] C. Autio, R. Schwartz, J. Dunietz, S. Jain, M. Stanley, E. Tabassi, P. Hall, and K. Roberts, “Artificial Intelligence Risk Management Framework: Generative Artificial Intelligence Profile,” National Institute of Standards and Technology, NIST AI 600-1, July 2024. doi: [10.6028/NIST.AI.600-1](https://doi.org/10.6028/NIST.AI.600-1).

[4] D. Fett, B. Campbell, J. Bradley, T. Lodderstedt, M. Jones, and D. Waite, “OAuth 2.0 Demonstrating Proof of Possession (DPoP),” IETF RFC 9449, Sept. 2023. doi: [10.17487/RFC9449](https://doi.org/10.17487/RFC9449).

[5] T. Lodderstedt, J. Bradley, A. Labunets, and D. Fett, “Best Current Practice for OAuth 2.0 Security,” IETF RFC 9700, Jan. 2025. doi: [10.17487/RFC9700](https://doi.org/10.17487/RFC9700).

[6] L. Lamport, *Specifying Systems: The TLA+ Language and Tools for Hardware and Software Engineers*. Addison-Wesley, 2002. ISBN 0-321-14306-X. Available at: https://lamport.org/tla/book.html.
