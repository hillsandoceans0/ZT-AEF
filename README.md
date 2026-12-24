# ZT-AEF — Zero-Trust AI Execution Framework

**Author:** Anirban Chowdhury  
**Author description:** Independent Researcher; AI Developer; Machine Learning Scientist  
**Status:** Research proposal and abstract formal specification  
**Verification baseline:** v2.1.2  
**Current research manuscript:** v1.1

> **Restrict dangerous usage, not legitimate innovation and research.**  
> **Freedom to think. Accountability to act.**

ZT-AEF is a proposed governance and execution-control architecture for AI systems. It separates a system's ability to reason, learn, simulate, or conduct legitimate research from its authority to perform consequential actions in external environments.

## Core authorization model

`ALLOW(x) = ID ∧ POP ∧ ATT ∧ FRESH ∧ POLICY ∧ AUDIENCE ∧ GATEWAY ∧ RISK_OK`

All eight predicates are mandatory. In particular, GATEWAY means the final execution request must be presented to and enforced by the designated policy-enforcement point; an upstream decision or capability must not permit a bypass. Missing, unknown, failed, or unverifiable evidence is not approval.

## Current research manuscript

- [Research manuscript v1.1 (PDF)](docs/ZT-AEF_Research_Paper_v1.1.pdf)
- [LaTeX source v1.1](arxiv/ZT-AEF_v1.1.tex)
- [arXiv submission metadata draft](arxiv/SUBMISSION_METADATA.md)
- [arXiv source-package notes](arxiv/README.md)
- [Reusable BibTeX references](arxiv/references.bib)

The older [Markdown manuscript v1.0](docs/ZT-AEF_Research_Paper_v1.0.md) is retained as historical drafting material and is not the current submission source.

## Formal verification status

The v2.1.2 verification package includes TLA+ models and native TLC model-checking logs.

Finite abstract cases include:
- An atomic shared replay-cache model that preserves the modeled at-most-once proof-acceptance invariant.
- Split check-then-commit and independent local-cache models that produce counterexamples showing duplicate acceptance.
- A small original three-valued session configuration.
- A two-nonce/two-flow quotient session model in which evidence values F and U are grouped because they have identical authorization-guard outcomes in that model.

The full original three-valued two-nonce/two-flow session state space was attempted but not completed because of state-space growth. It is not reported as passing. These results apply only to the stated finite models and configurations; they do not prove production security or validate cryptographic primitives, key management, hardware attestation, distributed failover, physical clock bounds, or real-world policy correctness.

## Technical specification and reproducibility

- [Technical specification v2.1.2](docs/ZT-AEF_Technical_Specification_v2.1.2.md)
- [Verification scope](verification/VERIFICATION_SCOPE.md)
- [Reproducibility instructions](verification/REPRODUCIBILITY.md)

The repository includes formal TLA+ specifications, TLC configurations and logs, a verification manifest, and a reproducibility package. Consult the report and manifest for exact run outcomes.

## Important limitations

ZT-AEF is a research proposal and formalized design exploration. It is not a certified standard, production-ready security product, legal compliance framework, or guarantee against AI-related harm. Production work still requires a concrete cryptographic protocol, secure key lifecycle, capability issuance and revocation semantics, distributed consistency, time/freshness semantics, trusted attestation roots, gateway-bypass resistance, policy governance, privacy analysis, operational testing, and independent security review.

## Contributions and review

Technical criticism, counterexamples, alternative designs, and reproducible experiments are welcome. Please distinguish between claims supported by the published models and properties that remain design goals or open questions.

## Author

**Anirban Chowdhury**
