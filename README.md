# ZT-AEF — Zero-Trust AI Execution Framework

**Author:** Anirban Chowdhury  
**Status:** Research proposal and prototype formal specification  
**Release:** v2.1.2 verification materials

> **Restrict dangerous usage, not legitimate innovation and research.**  
> **Freedom to think. Accountability to act.**

ZT-AEF is a proposed governance and execution-control architecture for AI systems. Its central design distinction is between a system's ability to reason, learn, simulate, or conduct legitimate research and its authority to perform consequential actions in external environments.

Rather than treating broad restrictions on AI development as the primary safety mechanism, ZT-AEF proposes placing explicit, verifiable controls at the boundary where an AI system attempts an externally consequential action.

## Core authorization model

An action is permitted only when all required predicates are satisfied:

ALLOW(x) = ID ∧ POP ∧ ATT ∧ FRESH ∧ POLICY ∧ AUDIENCE ∧ GATEWAY ∧ RISK_OK

Where:

- **ID** — the requesting principal or agent identity is established.
- **POP** — proof of possession binds the request to the relevant credential/key.
- **ATT** — required attestation evidence is valid and its provenance is checked.
- **FRESH** — request evidence is sufficiently fresh; replay is rejected.
- **POLICY** — the action complies with applicable policy.
- **AUDIENCE** — the target, recipient, or execution audience is explicitly authorized.
- **GATEWAY** — the request passes through the designated policy enforcement boundary.
- **RISK_OK** — risk checks permit the requested action under the configured policy.

This is a conjunctive authorization policy: failure or uncertainty in a required predicate must not silently become approval. The model is a design specification, not a claim that any deployed system already implements these controls securely.

## Design principles

1. **Separate cognition from execution authority.** Internal reasoning and research are not themselves grants of authority to affect external systems.
2. **Authorize actions, not just agents.** Decisions should bind identity, action, target/audience, context, and policy.
3. **Use short-lived, scoped, revocable capabilities.** Authority should be limited to the minimum action and resource scope required.
4. **Make the enforcement boundary explicit.** Consequential actions should pass through a policy enforcement point/gateway.
5. **Fail closed on missing critical evidence.** Unavailable, stale, ambiguous, or invalid evidence must not be treated as a successful check.
6. **Preserve auditability.** Decisions should record the relevant policy version, evidence references, outcome, and revocation state while minimizing sensitive data.
7. **Treat implementation assumptions as part of the security model.** Cache consistency, key management, clock assumptions, attestation provenance, and gateway availability must be specified and tested.

## Formal verification status

The v2.1.2 verification package includes TLA+ models and native TLC model-checking logs.

Verified finite abstract cases include:

- An atomic shared replay-cache model that preserves the at-most-once proof-acceptance invariant.
- Split check-then-commit and independent local-cache models that produce counterexamples showing duplicate acceptance.
- A small original three-valued session configuration.
- A two-nonce/two-flow quotient session model in which evidence values F and U are grouped because they have identical authorization-guard outcomes in that model.

The full original three-valued two-nonce/two-flow session state space was attempted but not completed because of state-space growth. It is **not** reported as passing.

These results are bounded/model-specific checks. They do not prove the security of a production implementation, cryptographic primitives, key management, hardware attestation, distributed cache failover/partition behavior, physical clock bounds, or real-world policy correctness. The models do not replace implementation testing, adversarial review, or independent security assessment.

## Publication documents

- [Technical specification v2.1.2](docs/ZT-AEF_Technical_Specification_v2.1.2.md) — architecture, authorization lifecycle, threat model, formal models, verification results, limitations, and engineering roadmap.
- [Research manuscript v1.0](docs/ZT-AEF_Research_Paper_v1.0.md) — research framing, model-checking results, limitations, and future work.
- [Verification scope](verification/VERIFICATION_SCOPE.md)
- [Reproducibility instructions](verification/REPRODUCIBILITY.md)

The manuscript includes an initial bibliography of primary standards and foundational references. Before arXiv submission, expand the comparative analysis where needed and conduct an independent technical and editorial review. The manuscript does not claim peer review or certification.

## Repository contents

The repository currently includes:

- Formal TLA+ specifications and TLC configuration files.
- Native TLC logs and verification manifest.
- A reproducibility package and verification report.
- Architecture, threat-model, assumptions, and limitations documentation.

## Reproducibility

The verification package includes the TLA+ models, .cfg files, the TLC tool JAR used for the recorded runs, and the corresponding logs. To reproduce locally, use a compatible Java runtime and run TLC against each model/configuration pair. Consult the manifest and report for the exact run status and scope.

## Important limitations

ZT-AEF is a research proposal and formalized design exploration. It is not a certified standard, production-ready security product, legal compliance framework, or guarantee against AI-related harm. Formal results apply only to the abstract models and configurations explicitly recorded in this repository.

In particular, production deployments would still need rigorous treatment of cryptographic protocol design, secure key lifecycle, capability issuance and revocation, distributed consistency, time/freshness semantics, trusted attestation roots, gateway bypass resistance, policy governance, privacy, insider threats, and operational failure modes.

## Contributions and review

Technical criticism, counterexamples, alternative designs, and reproducible experiments are welcome. Please distinguish between claims supported by the published models and properties that remain design goals or open questions.

## Author

**Anirban Chowdhury**


## Research manuscript and submission source

- [Research manuscript (Markdown)](docs/ZT-AEF_Research_Paper_v1.0.md) — source draft
- [Research manuscript v1.1 (PDF)](docs/ZT-AEF_Research_Paper_v1.1.pdf)
- [Technical specification v2.1.2](docs/ZT-AEF_Technical_Specification_v2.1.2.md)
- [LaTeX manuscript source](arxiv/ZT-AEF_v1.0.tex)
- [BibTeX references](arxiv/references.bib)
- [Draft arXiv metadata](arxiv/SUBMISSION_METADATA.md)
- [arXiv source package notes](arxiv/README.md)

The LaTeX source is a preparation draft and must be compiled and checked against the Markdown manuscript before submission. The `.bib` file is provided as reusable metadata; the current manuscript prints its numbered references directly. Independent review and author approval remain required. The formal results are limited to the finite abstract models and configurations documented in the verification materials.
