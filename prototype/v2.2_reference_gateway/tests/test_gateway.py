import unittest
from dataclasses import replace
from gateway import (ActionRequest, ApprovalAuthority, ApprovalPolicy, AuditChain,
                     Denied, DemoResource, InMemoryReplayCoordinator,
                     ReferenceGateway, Outcome)

NOW = 1_800_000_000
KEYS = {"alice": b"alice-demo", "bob": b"bob-demo",
        "carol": b"carol-demo", "dave": b"dave-demo"}
POLICY = ApprovalPolicy("policy-7", frozenset(KEYS), frozenset({"bob", "carol"}),
                        {"LOW": (1, 0), "MEDIUM": (2, 0),
                         "HIGH": (2, 1), "CRITICAL": (3, 2)})


def setup(tier="LOW"):
    req = ActionRequest("human-1", "agent-1", "transfer", "ledger-1", "ledger-api",
                        {"amount": 10, "currency": "INR"}, {"purpose": "test"},
                        "op-" + tier, "nonce-" + tier, NOW - 1, NOW + 600,
                        "policy-7", tier)
    sink, replay, audit = DemoResource(), InMemoryReplayCoordinator(), AuditChain(b"audit-key")
    gw = ReferenceGateway(POLICY, KEYS, b"capability-key", replay, audit, sink)
    return req, sink, replay, audit, gw, ApprovalAuthority(KEYS)


class GatewayTests(unittest.TestCase):
    def test_valid_human_approval_executes(self):
        req, sink, _, audit, gw, auth = setup()
        result, cap = gw.execute(req, (auth.approve("alice", req, NOW),), NOW, "ledger-api")
        self.assertEqual(result, Outcome.SUCCEEDED)
        self.assertEqual(len(sink.effects), 1)
        self.assertTrue(cap.signature)
        self.assertTrue(audit.verify())

    def test_critical_requires_three_humans_and_two_board_members(self):
        req, sink, _, _, gw, auth = setup("CRITICAL")
        approvals = (auth.approve("alice", req, NOW), auth.approve("bob", req, NOW))
        with self.assertRaisesRegex(Denied, "INSUFFICIENT_HUMAN_APPROVALS"):
            gw.execute(req, approvals, NOW, "ledger-api")
        self.assertEqual(sink.effects, [])

    def test_high_tier_requires_board_member(self):
        req, sink, _, _, gw, auth = setup("HIGH")
        approvals = (auth.approve("alice", req, NOW), auth.approve("dave", req, NOW))
        with self.assertRaisesRegex(Denied, "INSUFFICIENT_BOARD_APPROVALS"):
            gw.execute(req, approvals, NOW, "ledger-api")
        self.assertEqual(sink.effects, [])

    def test_approval_bound_to_exact_parameters(self):
        req, sink, _, _, gw, auth = setup()
        changed = replace(req, parameters={"amount": 1000000, "currency": "INR"})
        approval = auth.approve("alice", req, NOW)
        with self.assertRaisesRegex(Denied, "APPROVAL_REQUEST_MISMATCH"):
            gw.execute(changed, (approval,), NOW, "ledger-api")
        self.assertEqual(sink.effects, [])

    def test_wrong_audience_denied(self):
        req, sink, _, _, gw, auth = setup()
        with self.assertRaisesRegex(Denied, "AUDIENCE_MISMATCH"):
            gw.execute(req, (auth.approve("alice", req, NOW),), NOW, "other-api")
        self.assertEqual(sink.effects, [])

    def test_forged_human_signature_denied(self):
        req, sink, _, _, gw, auth = setup()
        approval = replace(auth.approve("alice", req, NOW), signature="00" * 32)
        with self.assertRaisesRegex(Denied, "INVALID_HUMAN_SIGNATURE"):
            gw.execute(req, (approval,), NOW, "ledger-api")
        self.assertEqual(sink.effects, [])

    def test_expired_approval_denied(self):
        req, sink, _, _, gw, auth = setup()
        approval = auth.approve("alice", req, NOW - 400, ttl=10)
        with self.assertRaisesRegex(Denied, "APPROVAL_EXPIRED"):
            gw.execute(req, (approval,), NOW, "ledger-api")
        self.assertEqual(sink.effects, [])

    def test_replay_denied(self):
        req, sink, _, _, gw, auth = setup()
        approval = auth.approve("alice", req, NOW)
        gw.execute(req, (approval,), NOW, "ledger-api")
        with self.assertRaisesRegex(Denied, "REPLAY_DETECTED"):
            gw.execute(req, (approval,), NOW, "ledger-api")
        self.assertEqual(len(sink.effects), 1)

    def test_replay_store_outage_fails_closed(self):
        req, sink, replay, _, gw, auth = setup()
        replay.available = False
        with self.assertRaisesRegex(Denied, "REPLAY_COORDINATOR_UNAVAILABLE"):
            gw.execute(req, (auth.approve("alice", req, NOW),), NOW, "ledger-api")
        self.assertEqual(sink.effects, [])

    def test_policy_version_mismatch_denied(self):
        req, sink, _, _, gw, auth = setup()
        changed = replace(req, policy_version="old")
        approval = auth.approve("alice", changed, NOW)
        with self.assertRaisesRegex(Denied, "POLICY_VERSION_MISMATCH"):
            gw.execute(changed, (approval,), NOW, "ledger-api")
        self.assertEqual(sink.effects, [])

    def test_audit_tampering_detected(self):
        req, _, _, audit, gw, auth = setup()
        gw.execute(req, (auth.approve("alice", req, NOW),), NOW, "ledger-api")
        audit.events[0]["event"]["outcome"] = "FORGED"
        self.assertFalse(audit.verify())

    def test_unknown_sink_outcome_stays_unknown(self):
        req, sink, _, audit, gw, auth = setup()
        sink.outcome = Outcome.UNKNOWN
        result, _ = gw.execute(req, (auth.approve("alice", req, NOW),), NOW, "ledger-api")
        self.assertEqual(result, Outcome.UNKNOWN)
        self.assertEqual(audit.events[-1]["event"]["outcome"], "UNKNOWN")

    def test_nonfinite_parameter_rejected(self):
        req, *_ = setup()
        with self.assertRaises(ValueError):
            replace(req, parameters={"amount": float("nan")})

    def test_request_detaches_and_freezes_nested_input(self):
        original = {"amount": {"value": 10}, "tags": ["approved"]}
        req = ActionRequest("human-1", "agent-1", "transfer", "ledger-1", "ledger-api",
                            original, {}, "op-freeze", "nonce-freeze", NOW - 1,
                            NOW + 600, "policy-7", "LOW")
        commitment = req.commitment()
        original["amount"]["value"] = 999
        original["tags"].append("changed")
        self.assertEqual(req.commitment(), commitment)
        self.assertEqual(req.parameters["amount"]["value"], 10)
        with self.assertRaises(TypeError):
            req.parameters["amount"]["value"] = 999
        with self.assertRaises(AttributeError):
            req.parameters["tags"].append("changed")

    def test_nonce_cannot_be_reused_for_different_operation(self):
        req, sink, _, _, gw, auth = setup()
        gw.execute(req, (auth.approve("alice", req, NOW),), NOW, "ledger-api")
        other = replace(req, operation_id="different-op", nonce=req.nonce)
        approval = auth.approve("alice", other, NOW)
        with self.assertRaisesRegex(Denied, "REPLAY_DETECTED"):
            gw.execute(other, (approval,), NOW, "ledger-api")
        self.assertEqual(len(sink.effects), 1)

    def test_adapter_exception_returns_unknown_and_is_audited(self):
        class RaisingResource:
            def execute(self, request, idempotency_key):
                raise TimeoutError("response lost after dispatch")
        req, _, replay, audit, _, auth = setup()
        gw = ReferenceGateway(POLICY, KEYS, b"capability-key", replay, audit, RaisingResource())
        result, _ = gw.execute(req, (auth.approve("alice", req, NOW),), NOW, "ledger-api")
        self.assertEqual(result, Outcome.UNKNOWN)
        self.assertEqual(audit.events[-1]["event"]["outcome"], "UNKNOWN")
        self.assertEqual(audit.events[-1]["event"]["adapter_exception_class"], "TimeoutError")
        with self.assertRaisesRegex(Denied, "REPLAY_DETECTED"):
            gw.execute(req, (auth.approve("alice", req, NOW),), NOW, "ledger-api")


if __name__ == "__main__":
    unittest.main()
