import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'network_isolation'))

from dynamic_approval import (
    ApprovalDenied, ApprovalPolicy, issue_resource_artifact, sign_approval,
    verify_dynamic_resource_artifact, mac,
)

NOW = 1_800_000_000
KEYS = {"alice": b"alice-test-key", "bob": b"bob-test-key", "carol": b"carol-test-key", "dave": b"dave-test-key"}
POLICY = ApprovalPolicy(
    "policy-dynamic-1", frozenset(KEYS), frozenset({"bob", "carol"}),
    {"LOW": (1, 0), "HIGH": (2, 1), "CRITICAL": (3, 2)},
)


def request(**changes):
    value = {
        "principal": "human-1", "agent": "agent-1", "action": "write",
        "resource": "records", "audience": "demo-resource",
        "parameters": {"record": {"value": 17}}, "context": {"purpose": "test"},
        "operation_id": "op-dynamic-1", "nonce": "nonce-dynamic-1",
        "issued_at": NOW - 1, "expires_at": NOW + 600,
        "policy_version": "policy-dynamic-1", "impact_tier": "LOW",
    }
    value.update(changes)
    return value


def approvals(req, names=("alice",)):
    return tuple(sign_approval(n, req, KEYS[n], now=NOW) for n in names)


class DynamicApprovalTests(unittest.TestCase):
    def validate(self, req, items):
        return POLICY.validate(req, items, KEYS, now=NOW)

    def test_exact_request_approval_passes(self):
        self.assertEqual(self.validate(request(), approvals(request())), ("alice",))

    def test_parameter_mutation_invalidates_approval(self):
        original = request()
        changed = request(parameters={"record": {"value": 18}})
        with self.assertRaisesRegex(ApprovalDenied, "REQUEST_MISMATCH"):
            self.validate(changed, approvals(original))

    def test_operation_mutation_invalidates_approval(self):
        original = request()
        changed = request(operation_id="op-other")
        with self.assertRaisesRegex(ApprovalDenied, "REQUEST_MISMATCH"):
            self.validate(changed, approvals(original))

    def test_forged_signature_denied(self):
        item = approvals(request())[0]
        forged = type(item)(**{**item.__dict__, "signature": "0" * 64})
        with self.assertRaisesRegex(ApprovalDenied, "INVALID_APPROVER_SIGNATURE"):
            self.validate(request(), (forged,))

    def test_expired_approval_denied(self):
        req = request()
        item = sign_approval("alice", req, KEYS["alice"], now=NOW - 500, ttl=10)
        with self.assertRaisesRegex(ApprovalDenied, "APPROVAL_EXPIRED"):
            self.validate(req, (item,))

    def test_negative_decision_denied(self):
        req = request()
        item = sign_approval("alice", req, KEYS["alice"], now=NOW, decision="DENY")
        with self.assertRaisesRegex(ApprovalDenied, "NOT_GRANTED"):
            self.validate(req, (item,))

    def test_duplicate_approver_denied(self):
        item = approvals(request())[0]
        with self.assertRaisesRegex(ApprovalDenied, "DUPLICATE_APPROVER"):
            self.validate(request(), (item, item))

    def test_unknown_approver_denied(self):
        req = request()
        item = sign_approval("mallory", req, b"mallory-key", now=NOW)
        with self.assertRaisesRegex(ApprovalDenied, "UNAUTHORIZED_APPROVER"):
            self.validate(req, (item,))

    def test_high_impact_requires_board_approval(self):
        req = request(impact_tier="HIGH")
        items = approvals(req, ("alice", "carol"))
        self.assertEqual(len(self.validate(req, items)), 2)
        non_board = approvals(req, ("alice", "dave"))
        with self.assertRaisesRegex(ApprovalDenied, "INSUFFICIENT_BOARD_APPROVALS"):
            self.validate(req, non_board)

    def test_critical_requires_three_and_two_board_members(self):
        req = request(impact_tier="CRITICAL")
        with self.assertRaisesRegex(ApprovalDenied, "INSUFFICIENT_HUMAN_APPROVALS"):
            self.validate(req, approvals(req, ("alice", "bob")))
        items = approvals(req, ("alice", "bob", "carol"))
        self.assertEqual(len(self.validate(req, items)), 3)

    def test_policy_version_mismatch_denied(self):
        req = request(policy_version="stale")
        with self.assertRaisesRegex(ApprovalDenied, "POLICY_VERSION_MISMATCH"):
            self.validate(req, approvals(req))

    def test_issued_artifact_binds_digest_audience_and_expiry(self):
        req = request()
        ids = self.validate(req, approvals(req))
        token = issue_resource_artifact(req, ids, b"issuer-test-key", now=NOW, ttl=90)
        self.assertEqual(token["payload"]["request_digest"],
                         __import__("hashlib").sha256(
                             __import__("json").dumps(req, sort_keys=True,
                             separators=(",", ":"), ensure_ascii=False,
                             allow_nan=False).encode()).hexdigest())
        self.assertEqual(token["payload"]["audience"], "demo-resource")
        self.assertEqual(token["payload"]["expires_at"], NOW + 90)


    def resource_token(self, req, *, ttl=90):
        ids = self.validate(req, approvals(req))
        return issue_resource_artifact(req, ids, b"issuer-test-key", now=NOW, ttl=ttl)

    def test_resource_verifier_accepts_exact_request(self):
        req = request()
        token = self.resource_token(req)
        verified = verify_dynamic_resource_artifact(
            token, req, b"issuer-test-key", now=NOW)
        self.assertEqual(verified["operation_id"], req["operation_id"])

    def test_resource_verifier_rejects_parameter_mutation(self):
        req = request()
        token = self.resource_token(req)
        changed = request(parameters={"record": {"value": 99}})
        with self.assertRaisesRegex(ApprovalDenied, "REQUEST_DIGEST_MISMATCH"):
            verify_dynamic_resource_artifact(token, changed, b"issuer-test-key", now=NOW)

    def test_resource_verifier_rejects_expired_artifact(self):
        req = request()
        token = self.resource_token(req, ttl=-1)
        with self.assertRaisesRegex(ApprovalDenied, "EXPIRED"):
            verify_dynamic_resource_artifact(token, req, b"issuer-test-key", now=NOW)

    def test_resource_verifier_rejects_wrong_audience_even_with_valid_signature(self):
        req = request()
        token = self.resource_token(req)
        payload = dict(token["payload"])
        payload["audience"] = "other-resource"
        forged_for_test = {"payload": payload, "signature": mac(b"issuer-test-key", payload)}
        with self.assertRaisesRegex(ApprovalDenied, "AUDIENCE_MISMATCH"):
            verify_dynamic_resource_artifact(forged_for_test, req, b"issuer-test-key", now=NOW)

    def test_resource_verifier_rejects_policy_version_mismatch(self):
        req = request()
        token = self.resource_token(req)
        payload = dict(token["payload"])
        payload["policy_version"] = "stale-policy"
        forged_for_test = {"payload": payload, "signature": mac(b"issuer-test-key", payload)}
        with self.assertRaisesRegex(ApprovalDenied, "POLICY_VERSION_MISMATCH"):
            verify_dynamic_resource_artifact(forged_for_test, req, b"issuer-test-key", now=NOW)


if __name__ == "__main__":
    unittest.main()
