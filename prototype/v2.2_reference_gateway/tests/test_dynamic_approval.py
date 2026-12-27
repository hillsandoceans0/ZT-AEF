import unittest
import sys
from dataclasses import replace
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "network_isolation"))

from dynamic_approval import (
    ApprovalPolicy, issue_resource_artifact, sign_approval,
    verify_dynamic_resource_artifact, sign_payload,
)

NOW = 1_800_000_000
PRIVATE = {
    "alice": bytes.fromhex("1f" * 32),
    "bob": bytes.fromhex("2a" * 32),
    "carol": bytes.fromhex("3b" * 32),
    "dave": bytes.fromhex("5d" * 32),
}
ISSUER_PRIVATE = bytes.fromhex("4c" * 32)

def public(seed):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)

PUBLIC = {name: public(seed) for name, seed in PRIVATE.items()}
ISSUER_PUBLIC = public(ISSUER_PRIVATE)
POLICY = ApprovalPolicy(
    "policy-dynamic-1", frozenset(PRIVATE), frozenset({"bob", "carol"}),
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
    return tuple(sign_approval(n, req, PRIVATE[n], now=NOW) for n in names)

class DynamicApprovalTests(unittest.TestCase):
    def validate(self, req, items):
        return POLICY.validate(req, items, PUBLIC, now=NOW)

    def test_exact_request_approval_passes(self):
        self.assertEqual(self.validate(request(), approvals(request())), ("alice",))

    def test_parameter_mutation_invalidates_approval(self):
        original = request()
        changed = request(parameters={"record": {"value": 18}})
        with self.assertRaisesRegex(PermissionError, "APPROVAL_REQUEST_MISMATCH"):
            self.validate(changed, approvals(original))

    def test_operation_mutation_invalidates_approval(self):
        original = request()
        changed = request(operation_id="op-other")
        with self.assertRaisesRegex(PermissionError, "APPROVAL_REQUEST_MISMATCH"):
            self.validate(changed, approvals(original))

    def test_forged_approval_signature_denied(self):
        item = approvals(request())[0]
        forged = replace(item, signature="A" * 88)
        with self.assertRaisesRegex(PermissionError, "INVALID_APPROVER_SIGNATURE"):
            self.validate(request(), (forged,))

    def test_key_id_is_covered_by_approval_signature(self):
        item = approvals(request())[0]
        changed = replace(item, key_id="alice-v2")
        with self.assertRaisesRegex(PermissionError, "INVALID_APPROVER_SIGNATURE"):
            self.validate(request(), (changed,))

    def test_public_key_material_cannot_forge_approver_signature(self):
        req = request()
        forged = sign_approval("alice", req, PUBLIC["alice"], now=NOW)
        with self.assertRaisesRegex(PermissionError, "INVALID_APPROVER_SIGNATURE"):
            self.validate(req, (forged,))

    def test_expired_approval_denied(self):
        req = request()
        item = sign_approval("alice", req, PRIVATE["alice"], now=NOW - 500, ttl=10)
        with self.assertRaisesRegex(PermissionError, "APPROVAL_EXPIRED"):
            self.validate(req, (item,))

    def test_negative_decision_denied(self):
        req = request()
        item = sign_approval("alice", req, PRIVATE["alice"], now=NOW, decision="DENY")
        with self.assertRaisesRegex(PermissionError, "APPROVAL_NOT_GRANTED"):
            self.validate(req, (item,))

    def test_duplicate_approver_denied(self):
        item = approvals(request())[0]
        with self.assertRaisesRegex(PermissionError, "DUPLICATE_APPROVER"):
            self.validate(request(), (item, item))

    def test_unknown_approver_denied(self):
        req = request()
        item = sign_approval("mallory", req, bytes.fromhex("6e" * 32), now=NOW)
        with self.assertRaisesRegex(PermissionError, "UNAUTHORIZED_APPROVER"):
            self.validate(req, (item,))

    def test_high_impact_requires_board_approval(self):
        req = request(impact_tier="HIGH")
        items = approvals(req, ("alice", "carol"))
        self.assertEqual(len(self.validate(req, items)), 2)
        non_board = approvals(req, ("alice", "dave"))
        with self.assertRaisesRegex(PermissionError, "INSUFFICIENT_BOARD_APPROVALS"):
            self.validate(req, non_board)

    def test_critical_requires_three_and_two_board_members(self):
        req = request(impact_tier="CRITICAL")
        with self.assertRaisesRegex(PermissionError, "INSUFFICIENT_HUMAN_APPROVALS"):
            self.validate(req, approvals(req, ("alice", "bob")))
        self.assertEqual(len(self.validate(req, approvals(req, ("alice", "bob", "carol")))), 3)

    def test_policy_version_mismatch_denied(self):
        req = request(policy_version="stale")
        with self.assertRaisesRegex(PermissionError, "POLICY_VERSION_MISMATCH"):
            self.validate(req, approvals(req))

    def resource_token(self, req, *, ttl=90):
        ids = self.validate(req, approvals(req))
        return issue_resource_artifact(req, ids, ISSUER_PRIVATE, now=NOW, ttl=ttl)

    def test_resource_artifact_binds_digest_audience_and_expiry(self):
        req = request()
        token = self.resource_token(req)
        self.assertEqual(token["payload"]["request_digest"], __import__("dynamic_approval").digest(req))
        self.assertEqual(token["payload"]["audience"], "demo-resource")
        self.assertEqual(token["payload"]["expires_at"], NOW + 90)

    def test_resource_verifier_accepts_exact_request(self):
        req = request()
        verified = verify_dynamic_resource_artifact(self.resource_token(req), req, ISSUER_PUBLIC, now=NOW)
        self.assertEqual(verified["operation_id"], req["operation_id"])

    def test_resource_verifier_rejects_parameter_mutation(self):
        req = request()
        with self.assertRaisesRegex(PermissionError, "REQUEST_DIGEST_MISMATCH"):
            verify_dynamic_resource_artifact(self.resource_token(req), request(parameters={"record":{"value":99}}), ISSUER_PUBLIC, now=NOW)

    def test_resource_verifier_rejects_expired_artifact(self):
        req = request()
        with self.assertRaisesRegex(PermissionError, "EXPIRED"):
            verify_dynamic_resource_artifact(self.resource_token(req, ttl=-1), req, ISSUER_PUBLIC, now=NOW)

    def test_resource_verifier_rejects_wrong_audience(self):
        req = request()
        token = self.resource_token(req)
        payload = dict(token["payload"])
        payload["audience"] = "other-resource"
        forged = {"payload": payload, "signature": sign_payload(ISSUER_PRIVATE, payload)}
        with self.assertRaisesRegex(PermissionError, "AUDIENCE_MISMATCH"):
            verify_dynamic_resource_artifact(forged, req, ISSUER_PUBLIC, now=NOW)

    def test_resource_verifier_rejects_policy_version_mismatch(self):
        req = request()
        token = self.resource_token(req)
        payload = dict(token["payload"])
        payload["policy_version"] = "stale-policy"
        forged = {"payload": payload, "signature": sign_payload(ISSUER_PRIVATE, payload)}
        with self.assertRaisesRegex(PermissionError, "POLICY_VERSION_MISMATCH"):
            verify_dynamic_resource_artifact(forged, req, ISSUER_PUBLIC, now=NOW)

    def test_public_key_material_cannot_forge_resource_capability(self):
        req = request()
        forged = issue_resource_artifact(req, ("alice",), ISSUER_PUBLIC, now=NOW)
        with self.assertRaisesRegex(PermissionError, "INVALID_AUTHORIZATION_SIGNATURE"):
            verify_dynamic_resource_artifact(forged, req, ISSUER_PUBLIC, now=NOW)

if __name__ == "__main__":
    unittest.main()
