# arXiv submission metadata draft

Title: ZT-AEF: A Zero-Trust Framework for Governing Consequential AI Execution

Author: Anirban Chowdhury

Abstract:
The growing capabilities of AI systems make one governance question increasingly practical: when should an AI system be allowed to take consequential action outside its own computational environment? This paper introduces the Zero-Trust AI Execution Framework (ZT-AEF), a proposed architecture that separates a system's ability to reason, learn, and support research from its authority to act externally. An operation is allowed only when eight conditions are satisfied: identity, proof-of-possession, attestation, freshness, policy compliance, explicit audience authorization, gateway enforcement, and risk approval. Approval grants a short-lived capability limited to the requested action and scope. We use native TLC model checking to examine finite TLA+ models. The atomic shared replay-cache model completed without an invariant violation, while split check-then-commit and independent local-cache models produced counterexamples. Two finite session configurations completed; the original three-valued, two-nonce/two-flow configuration did not complete because of state-space growth. These findings apply only to the specified abstract models and do not establish production security. ZT-AEF is an architecture proposal and a reproducible formal-design study, not a certified standard or deployed security solution.

Suggested primary category: cs.CR (Cryptography and Security)
Possible cross-list: cs.SE (Software Engineering)

Keywords: AI governance, zero trust, execution control, authorization, capability security, TLA+, formal methods, model checking.

Submission note: Confirm category fit and current arXiv submission/endorsement requirements before submission. The author must review and approve the final source, metadata, license, and all claims.
