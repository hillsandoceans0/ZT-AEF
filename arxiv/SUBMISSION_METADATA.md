# arXiv submission metadata draft

Title: ZT-AEF: A Zero-Trust Framework for Governing Consequential AI Execution

Author: Anirban Chowdhury

Abstract:
The rapid expansion of AI capabilities raises a governance question distinct from model capability: under what conditions should an AI system be authorized to perform consequential actions in external environments? This paper presents the Zero-Trust AI Execution Framework (ZT-AEF), a proposed architecture separating cognition and legitimate research from execution authority. It places a conjunctive authorization boundary around consequential operations, requiring identity, proof-of-possession, attestation, freshness, policy compliance, explicit audience authorization, gateway enforcement, and risk approval. Successful authorization yields a short-lived, scoped, revocable capability. Native TLC model checking was performed on finite TLA+ models. An atomic shared replay-cache abstraction completed without invariant violation, while split check-then-commit and independent local-cache abstractions produced counterexamples. Two finite session configurations completed; the original three-valued two-nonce/two-flow configuration did not complete because of state-space growth. Results are limited to supplied abstract models and do not establish production security. The contribution is a governance architecture and reproducible formal-design exploration, not a certified standard or deployed security solution.

Suggested primary category: cs.CR (Cryptography and Security)
Possible cross-list: cs.SE (Software Engineering)

Keywords: AI governance, zero trust, execution control, authorization, capability security, TLA+, formal methods, model checking.

Submission note: Confirm category fit and current arXiv submission/endorsement requirements before submission. The author must review and approve the final source, metadata, license, and all claims.
