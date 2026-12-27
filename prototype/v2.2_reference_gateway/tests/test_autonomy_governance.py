import unittest
from dataclasses import replace

from autonomy_governance import (
    ActionProposal, ActionRule, AutonomyEvaluator, AutonomyMode, AutonomyPolicy,
    DelegationEvidence, EffectAssessment, RuntimeIntegrityEvidence, SelfModelSnapshot,
)

NOW = 1_900_000_000
POLICY = AutonomyPolicy(
    version="autonomy-1",
    impact_order=("LOW", "MEDIUM", "HIGH", "CRITICAL"),
    rules=(ActionRule(
        action="run_test", resource="isolated-runner", audience="test-api",
        required_capability="test_execution", max_impact_tier="LOW",
        max_uncertainty=0.20, min_confidence=0.90,
        max_self_model_age_seconds=30, requires_reversible_effect=True,
    ),),
    max_runtime_evidence_age_seconds=60,
)


def setup_case():
    proposal = ActionProposal(
        principal="human-1", agent="agent-1", action="run_test",
        resource="isolated-runner", audience="test-api", operation_id="op-1",
        parameters={"suite": "unit"}, context={"note": "agent supplied context"},
        impact_tier="LOW", goal_digest="goal-sha256",
    )
    model = SelfModelSnapshot(
        identity="agent-1", observed_at=NOW, goal_digest="goal-sha256",
        capability_claims=frozenset({"test_execution"}), confidence=0.98,
        uncertainty=0.05, limitations=("cannot deploy production",),
        integrity_state="HEALTHY",
    )
    delegation = DelegationEvidence(
        principal="human-1", agent="agent-1", actions=frozenset({"run_test"}),
        resources=frozenset({"isolated-runner"}), audiences=frozenset({"test-api"}),
        capabilities=frozenset({"test_execution"}), max_impact_tier="LOW",
        policy_version="autonomy-1", valid_from=NOW-10, expires_at=NOW+300,
        grant_id="grant-1", verified=True,
    )
    runtime = RuntimeIntegrityEvidence(
        agent="agent-1", observed_at=NOW, measurement_digest="sha256:runtime",
        verified=True,
    )
    effect = EffectAssessment(operation_id="op-1", impact_tier="LOW",
                              reversible=True, verified=True)
    return proposal, model, delegation, runtime, effect, AutonomyEvaluator(POLICY)


class AutonomyGovernanceTests(unittest.TestCase):
    def test_explicit_low_risk_delegation_and_healthy_self_model_allow(self):
        p, m, d, r, effect, evaluator = setup_case()
        result = evaluator.evaluate(p, m, d, r, effect, now=NOW)
        self.assertEqual(result.mode, AutonomyMode.AUTONOMOUS)
        self.assertTrue(result.may_proceed_to_pep)
        self.assertEqual(len(result.request_digest), 64)

    def test_missing_delegation_never_becomes_autonomous(self):
        p, m, _, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, None, r, effect, now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_unverified_delegation_fails_closed(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, replace(d, verified=False), r, effect, now=NOW).mode,
                         AutonomyMode.DENY_AND_CONTAIN)

    def test_self_awareness_cannot_expand_delegated_scope(self):
        p, m, d, r, effect, e = setup_case()
        broader = replace(d, actions=frozenset({"run_test", "deploy"}))
        deploy = replace(p, action="deploy")
        self.assertEqual(e.evaluate(deploy, m, broader, r, effect, now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_missing_delegated_capability_requires_human(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, replace(d, capabilities=frozenset()),
                                    r, effect, now=NOW).mode, AutonomyMode.HUMAN_APPROVAL)

    def test_self_model_anomaly_triggers_human_review(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, replace(m, anomalies=("unexpected policy drift",)),
                                    d, r, effect, now=NOW).mode, AutonomyMode.HUMAN_APPROVAL)

    def test_self_model_staleness_triggers_human_review(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, replace(m, observed_at=NOW-31), d, r, effect, now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_high_uncertainty_triggers_human_review(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, replace(m, uncertainty=0.21), d, r, effect, now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_unverified_runtime_is_denied_and_contained(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, d, replace(r, verified=False), effect, now=NOW).mode,
                         AutonomyMode.DENY_AND_CONTAIN)

    def test_compromised_runtime_is_denied_and_contained(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, d, replace(r, compromised=True), effect, now=NOW).mode,
                         AutonomyMode.DENY_AND_CONTAIN)

    def test_stale_runtime_evidence_is_denied_and_contained(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, d, replace(r, observed_at=NOW-61), effect, now=NOW).mode,
                         AutonomyMode.DENY_AND_CONTAIN)

    def test_unverified_effect_assessment_requires_human(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, d, r, replace(effect, verified=False), now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_effect_assessment_mismatch_requires_human(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, d, r, replace(effect, impact_tier="HIGH"), now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_non_reversible_effect_requires_human(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(p, m, d, r, replace(effect, reversible=False), now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_unknown_action_defaults_to_human(self):
        p, m, d, r, effect, e = setup_case()
        self.assertEqual(e.evaluate(replace(p, action="unknown"), m, d, r, effect, now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_impact_exceeding_delegation_requires_human(self):
        p, m, d, r, effect, e = setup_case()
        high = replace(p, impact_tier="HIGH")
        high_effect = replace(effect, impact_tier="HIGH")
        self.assertEqual(e.evaluate(high, m, d, r, high_effect, now=NOW).mode,
                         AutonomyMode.HUMAN_APPROVAL)

    def test_decision_binds_exact_request_digest(self):
        p, m, d, r, effect, e = setup_case()
        first = e.evaluate(p, m, d, r, effect, now=NOW)
        changed = replace(p, parameters={"suite": "different"})
        second = e.evaluate(changed, m, d, r, effect, now=NOW)
        self.assertNotEqual(first.request_digest, second.request_digest)

    def test_proposal_is_deeply_immutable_after_construction(self):
        params = {"nested": {"values": [1, 2]}}
        p, *_ = setup_case()
        changed = replace(p, parameters=params)
        before = changed.parameters["nested"]["values"]
        params["nested"]["values"].append(3)
        self.assertEqual(tuple(before), (1, 2))
        with self.assertRaises(TypeError):
            changed.parameters["nested"]["new"] = "no"


if __name__ == "__main__":
    unittest.main()
