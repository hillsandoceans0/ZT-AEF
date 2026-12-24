# ZT-AEF v2.1.2 — Technical Specification

**Author:** Anirban Chowdhury  
**Status:** Research proposal and abstract formal specification  
**Release baseline:** v2.1.2  
**Repository:** https://github.com/hillsandoceans0/ZT-AEF

> Restrict dangerous usage, not legitimate innovation and research.  
> Freedom to think. Accountability to act.

## Abstract

The Zero-Trust AI Execution Framework (ZT-AEF) is a proposed architecture for governing consequential actions initiated by AI systems. It separates a system's capacity to reason, learn, simulate, or conduct research from its authority to affect external systems. Rather than using broad limits on AI development as the primary control, ZT-AEF places explicit authorization checks at the execution boundary. Its conjunctive decision model combines principal identity, proof of possession, attestation, freshness, policy, audience authorization, gateway enforcement, and risk approval. Authority is represented as a short-lived, scoped, revocable capability. This document specifies the design intent, trust boundaries, protocol stages, threat model, formal abstraction, assumptions, and unresolved engineering work. It does not claim that the proposal is a certified standard or a production-validated security system.

## 1. Scope and objectives

ZT-AEF addresses the authorization of externally consequential AI actions: operations that can alter data, systems, accounts, resources, communications, transactions, or physical processes beyond the model's internal computation.

The framework aims to:
1. Separate cognition from execution authority.
2. Bind authorization to a specific principal, action, resource, audience, context, and policy.
3. Require multiple independent predicates before an action is permitted.
4. Use minimal, short-lived, scoped and revocable capabilities.
5. Route consequential operations through an explicit policy-enforcement boundary.
6. Fail closed when required evidence is missing, stale, ambiguous, invalid, or unverifiable.
7. Preserve privacy-conscious auditability and reproducibility.

Out of scope for this version are a standardized wire protocol, production cryptographic suite, reference implementation, universal risk taxonomy, legal compliance certification, and proof that every possible AI harm can be prevented.

## 2. Design thesis

A useful governance distinction is between what an AI system can formulate and what it is authorized to execute. Model development, experimentation, simulation, and legitimate research should not automatically be treated as equivalent to permission to perform consequential external actions. Conversely, research activity is not inherently risk-free: access to sensitive data, dangerous capabilities, or external infrastructure may itself require safeguards. ZT-AEF therefore focuses on controlling authority at the boundary of consequential execution, while allowing risk-proportionate controls for research environments where warranted.

## 3. System model and actors

The abstract architecture uses the following roles:

- **Principal / agent:** the AI system or delegated actor requesting an operation.
- **Identity authority:** establishes the principal identity and credential status.
- **Credential holder:** possesses the private key or equivalent secret used for proof-of-possession.
- **Attestation verifier:** evaluates required attestation evidence and its provenance.
- **Policy decision point (PDP):** evaluates action, resource, context, audience, and policy.
- **Policy enforcement point (PEP) / gateway:** mediates the consequential operation and enforces the decision.
- **Capability issuer:** issues a bounded authorization artifact after successful checks.
- **External resource:** the system, service, account, recipient, or device affected by the action.
- **Audit service:** records decision evidence and outcomes with data minimization.

These are logical roles. A deployment may combine them, but combining roles increases the importance of explicit trust boundaries, separation of duties, and independent review.

## 4. Trust boundaries and request binding

A request should be represented as a canonical, integrity-protected object binding at least:
- principal and credential identifier;
- action and operation parameters;
- resource identifier and scope;
- audience / recipient / destination;
- session identifier and unique nonce;
- issuance and expiry data;
- relevant policy identifier and version;
- evidence references and attestation context;
- requested capability constraints.

The authorization decision must apply to the exact request that is executed. A decision for one action, target, audience, or parameter set must not be reused for a materially different request. Canonical serialization, signature coverage, domain separation, and version negotiation are essential protocol design requirements, but are not implemented or formally verified by the current abstract models.

## 5. Core authorization predicate

An action is permitted only if every required predicate is satisfied:

**ALLOW(x) = ID ∧ POP ∧ ATT ∧ FRESH ∧ POLICY ∧ AUDIENCE ∧ GATEWAY ∧ RISK_OK**

- **ID:** requesting principal / agent identity is established.
- **POP:** request is bound to proof that the requester controls the relevant credential.
- **ATT:** required attestation evidence is valid and provenance is checked.
- **FRESH:** request evidence is sufficiently fresh and replay protection accepts it.
- **POLICY:** operation complies with the applicable policy.
- **AUDIENCE:** target, recipient, destination, or execution audience is explicitly authorized.
- **GATEWAY:** request passes through the designated enforcement boundary.
- **RISK_OK:** configured risk checks permit the operation.

This is a conjunctive rule. A missing, unknown, failed, or unverifiable required predicate is not approval. Risk scoring does not override a failed mandatory predicate. The exact semantics of each predicate must be made machine-testable in an implementation.

## 6. Proposed authorization lifecycle

1. **Request construction:** principal creates a request bound to action, parameters, resource, audience, context, nonce, and policy version.
2. **Challenge:** verifier issues a fresh challenge / nonce and defines the expected proof transcript.
3. **Proof and evidence submission:** requester supplies proof-of-possession and required identity / attestation evidence bound to the challenge and request.
4. **Verification:** identity, proof, attestation, provenance, freshness, and replay state are checked.
5. **Policy evaluation:** policy decision point evaluates action, resource, audience, context, and risk.
6. **Capability issuance:** if all mandatory checks pass, issuer creates a short-lived, scoped capability bound to the request and audience.
7. **Enforcement:** gateway validates the capability and request binding immediately before execution.
8. **Monitoring and revocation:** capability expiry, revocation, policy change, risk signal, or session termination can prevent further actions.
9. **Audit:** decision and execution outcome are recorded with policy version and evidence references while minimizing retained sensitive material.

The sequence is a design proposal, not a finalized interoperable protocol. Error handling, retries, idempotency, partial completion, and compensation semantics require specification for each class of action.

## 7. Capabilities and least authority

A capability should be:
- **Scoped:** limited to one action or a narrowly defined action set and resource.
- **Audience-bound:** unusable at another recipient or service.
- **Time-bounded:** limited by explicit issuance and expiry semantics.
- **Revocable:** invalidated through a defined revocation mechanism.
- **Request-bound:** tied to the canonical request or its cryptographic digest.
- **Non-transferable where feasible:** bound to the authenticated holder / key.
- **Auditable:** identifiable in decision and execution logs without exposing unnecessary secrets.

A capability is not a general agent permission. Delegation, sub-capabilities, attenuation, renewal, and emergency override rules remain open protocol topics.

## 8. Replay resistance and distributed enforcement

The replay model in `formal/ZTReplay.tla` compares three abstract modes:
- **atomic:** shared insert-if-absent acceptance;
- **split:** separate check and commit operations;
- **local:** independent per-replica replay caches.

The finite TLC results show the atomic shared model preserves the modeled at-most-once invariant, while the split and local variants produce duplicate-acceptance counterexamples. This supports a design requirement: replay acceptance must have atomic shared semantics across enforcement replicas, or an equivalently strong coordination protocol.

It does not establish that a real database, cache, cluster, or distributed deployment provides linearizability. Production design must analyze partition, failover, eviction, persistence, replication lag, clock drift, retry behavior, and recovery. The safe behavior during loss of replay-state integrity or availability should be explicitly fail-closed for protected operations.

## 9. Revocation and session control

The session abstraction models a challenge/evidence/verification/policy/capability/active lifecycle, lease validity, revocation, partition state, PEP knowledge of revocation, flow opening, and termination. It is untimed and models one session at a time. It does not establish a numeric maximum revocation delay.

A real deployment must define:
- authoritative revocation source and consistency model;
- maximum tolerated stale authorization interval;
- behavior when PEP cannot reach revocation state;
- lease duration and renewal rules;
- whether active operations are interrupted, drained, or allowed to complete;
- race handling between revocation and execution;
- clock source, skew tolerance, and monotonic-time behavior.

The model's temporal property is evaluated under its stated fairness assumptions; it should not be interpreted as a wall-clock service-level guarantee.

## 10. Threat model

The design is intended to address or reduce:
- unauthorized principals attempting execution;
- stolen or misused credentials without valid proof-of-possession;
- replay of previously accepted requests;
- requests redirected to unauthorized audiences;
- policy bypass through direct access around the PEP;
- stale or revoked capabilities;
- missing or invalid required evidence;
- overbroad or long-lived agent permissions;
- audit gaps that prevent reconstruction of authorization decisions.

Adversaries may include compromised agents, malicious users, credential thieves, compromised services, malicious insiders, and network attackers. The framework does not assume that every component is trustworthy merely because it is internal.

### Important threats not yet resolved

The current formal models do not verify cryptographic protocol security, key compromise, side channels, parser/canonicalization bugs, malicious or compromised attestation roots, policy-engine defects, PEP bypass in a real deployment, cache partitions/failover, insider collusion, supply-chain compromise, model deception, data exfiltration through permitted channels, or physical-world safety. These require separate controls and analysis.

## 11. Formal model inventory

The repository contains:
- `formal/ZTReplay.tla` and three mode configurations for replay behavior;
- `formal/ZTSession.tla` and a small three-valued configuration;
- `formal/ZTSession_TLC.tla` and a two-nonce/two-flow quotient configuration.

The replay invariant is `ProofAcceptedAtMostOnce`. The session model checks `AcceptedMeansAllTrue`, `ChallengeAcceptedAtMostOnce`, and `FlowsOnlyInSession`, together with temporal properties `NoNewFlowWhenBarred` and `RevokedFlowsEventuallyClose`.

The session model defines eight predicates matching the authorization expression. Its evidence values are T (true), F (false), and U (unknown). The quotient model groups F and U into NOT_T because every authorization guard in that model tests only equality to T. The original three-valued model was checked in the smaller one-nonce/one-flow configuration; the quotient model was checked with two nonces and two flows.

## 12. Native TLC results

The v2.1.2 manifest records TLC version 2026.12.24.010009 and these results:

| Run | Result | States generated | Distinct states | Meaning |
|---|---:|---:|---:|---|
| Replay atomic | PASS | 9 | 4 | Atomic shared insert-if-absent preserves modeled invariant. |
| Replay split | Expected counterexample | 34 | 22 | Check/commit race permits duplicate acceptance. |
| Replay local | Expected counterexample | 6 | 6 | Separate local caches permit duplicate acceptance. |
| Session small | PASS | 237,733 | 79,342 | Original three-valued model, one nonce / one flow. |
| Session quotient | PASS | 113,956 | 38,130 | Two nonces / two flows; F and U collapsed to NOT_T. |
| Original session 2x2 three-valued | Incomplete | — | — | Stopped due to state-space growth; not a pass. |

Counterexamples in the split and local replay runs are expected negative findings. They are evidence that those modeled designs violate the specified invariant, not successful passes.

## 13. Assumptions and limitations

The results apply only to supplied abstract models and finite configurations. They do not prove:
- security of a deployed implementation;
- correctness of cryptographic algorithms or protocol composition;
- key generation, storage, rotation, revocation, or compromise handling;
- hardware attestation implementation or trust-root governance;
- distributed cache linearizability under real partitions, failover, eviction, or recovery;
- physical clock accuracy or numeric freshness / revocation bounds;
- resistance to real gateway bypass;
- correctness, fairness, or completeness of policies and risk scoring;
- privacy, insider-threat resilience, or operational safety.

The original three-valued two-nonce/two-flow session configuration did not complete. The quotient configuration is not a substitute for a completed run of that larger original model, even though F and U have identical guard outcomes in the current specification.

## 14. Engineering roadmap

Priority work before production-oriented claims:
1. Specify a cryptographic request transcript, canonical encoding, domain separation, signature algorithm profile, and key lifecycle.
2. Define capability token format, attenuation, audience binding, delegation, expiry, and revocation.
3. Model distributed replay storage under partitions, failover, eviction, and crash recovery.
4. Add bounded-time semantics for freshness, leases, and revocation.
5. Model concurrent sessions, multiple PEPs, retries, idempotency, and partial execution.
6. Specify attestation provenance, trust-root rotation, and compromise response.
7. Build a reference PEP / gateway and test bypass resistance.
8. Add property-based, integration, fault-injection, and adversarial tests.
9. Commission independent security review and publish reproducible findings.
10. Develop governance for policy updates, appeals, emergency controls, privacy, and audit retention.

## 15. Responsible-use and governance position

ZT-AEF advocates risk-proportionate governance of consequential execution rather than indiscriminate restriction of legitimate innovation. This does not mean every research activity is harmless or exempt from safeguards. Controls should be proportionate to the capabilities, data, environment, and potential consequences involved. The framework is a technical proposal to make execution authority explicit, scoped, reviewable, and revocable.

## 16. Status

ZT-AEF v2.1.2 is a research proposal with abstract TLA+ specifications and finite native TLC results. It is not a certified standard, legal compliance framework, production security guarantee, or proof that all AI-related risks are controlled. Contributions, counterexamples, and independent review are invited.

**Author:** Anirban Chowdhury
