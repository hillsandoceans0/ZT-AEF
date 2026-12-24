# arXiv submission metadata draft

Title: ZT-AEF: A Zero-Trust Framework for Governing Consequential AI Execution

Author: Anirban Chowdhury

Author description: Independent Researcher; AI Developer; Machine Learning Scientist

Country: India

Abstract:

The growing capabilities of AI systems make one governance question increasingly practical: when should an AI system be allowed to do something consequential outside its own computational environment? This paper introduces the Zero-Trust AI Execution Framework (ZT-AEF), a proposed way to separate a system's ability to reason, learn, and support research from the authority to take external action. Under ZT-AEF, an operation is allowed only when eight conditions are satisfied: the principal is identified (ID), control of the relevant credential is demonstrated (POP), required attestation is accepted (ATT), the request is fresh (FRESH), policy permits the operation (POLICY), the intended audience or destination is authorized (AUDIENCE), execution passes through the designated gateway (GATEWAY), and the configured risk checks approve it (RISK\_OK). Approval grants a short-lived capability limited to the action and scope in question, rather than open-ended permission.  The paper sets out the actors, authorization lifecycle, capability properties, replay-control design, and formal models used to explore selected safety properties. We checked finite TLA+ specifications with the native TLC model checker. The atomic shared replay-cache model completed without an invariant violation. By contrast, the split check-then-commit and independent local-cache models produced counterexamples showing how duplicate acceptance can occur. Two finite session configurations completed; the original three-valued, two-nonce/two-flow configuration did not complete because its state space grew beyond the practical run. These findings apply only to the models and configurations described here. They do not establish the security of a deployed system. ZT-AEF is presented as a governance architecture and a reproducible formal-design study, not as a certified standard or production-ready solution.

Suggested primary category: cs.CR (Cryptography and Security)

Possible cross-list: cs.SE (Software Engineering), subject to category suitability and arXiv moderation.

Keywords: AI governance, zero trust, execution control, authorization, capability security, TLA+, formal methods, model checking.

Submission note: This metadata is aligned to the v1.1 manuscript source. Before submission, the author must review the exact PDF and source archive, verify category suitability and current arXiv requirements, select the license, and approve the final upload. No submission is authorized by this draft.
