import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "network_isolation"))

from production_identity import (
    DurableHumanApprovalStore, DurableIdentityRegistry, IdentityBoundaryError,
    ProductionIdentityService, canonical, issue_kms_resource_artifact,
)
from dynamic_approval import verify_dynamic_resource_artifact


class FakeSigner:
    def __init__(self, private=None):
        self.private = private or Ed25519PrivateKey.generate()
        self.calls = []

    def sign(self, key_id, message):
        self.calls.append((key_id, message))
        return self.private.sign(message)

    def public_key(self, key_id):
        return self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class DurableApprovalStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "approvals.sqlite3")
        self.store = DurableHumanApprovalStore(self.path)
        self.envelope = {
            "approver_id": "alice", "key_id": "alice-v1",
            "request_digest": "a" * 64, "decision": "APPROVE",
            "approved_at": 100, "expires_at": 200,
            "identity_issuer": "https://idp.example", "identity_subject": "alice-sub",
            "authentication_acr": "phishing-resistant",
            "authentication_amr": ["webauthn"], "signature": "fixture-signature",
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_approval_is_durable_and_audited(self):
        self.store.add(self.envelope, now=110)
        restarted = DurableHumanApprovalStore(self.path)
        self.assertEqual(restarted.pending("a" * 64), [self.envelope])
        self.assertTrue(restarted.verify_audit_chain())

    def test_duplicate_approval_cannot_overwrite_original(self):
        self.store.add(self.envelope, now=110)
        changed = {**self.envelope, "signature": "replacement"}
        with self.assertRaisesRegex(IdentityBoundaryError, "ALREADY_RECORDED"):
            self.store.add(changed, now=111)
        self.assertEqual(self.store.pending("a" * 64), [self.envelope])

    def test_approval_set_is_one_use_and_consumption_is_durable(self):
        self.store.add(self.envelope, now=110)
        self.store.consume("a" * 64, ["alice"], now=120)
        self.assertEqual(self.store.pending("a" * 64), [])
        restarted = DurableHumanApprovalStore(self.path)
        with self.assertRaisesRegex(IdentityBoundaryError, "ALREADY_CONSUMED"):
            restarted.consume("a" * 64, ["alice"], now=121)
        self.assertTrue(restarted.verify_audit_chain())

    def test_incomplete_or_duplicate_consumption_set_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "CONSUMPTION_BINDING"):
            self.store.consume("a" * 64, ["alice", "alice"], now=120)
        with self.assertRaisesRegex(IdentityBoundaryError, "MISSING_OR_ALREADY_CONSUMED"):
            self.store.consume("a" * 64, ["alice"], now=120)


class ProductionApprovalVerificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = DurableIdentityRegistry(os.path.join(self.tmp.name, "identity.sqlite3"))
        self.store = DurableHumanApprovalStore(os.path.join(self.tmp.name, "approvals.sqlite3"))
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.registry.enroll(
            issuer="https://idp.example", subject="alice-sub", approver_id="alice",
            role="BOARD", key_id="alice-v1", kms_key_id="alias/alice",
            public_key_b64=base64.b64encode(self.public).decode(),
            valid_from=100, valid_until=1000, now=150,
        )
        self.service = ProductionIdentityService(None, None, self.registry, FakeSigner(self.key), self.store)

    def tearDown(self):
        self.tmp.cleanup()

    def envelope(self, request_digest, **changes):
        payload = {
            "approver_id": "alice", "key_id": "alice-v1",
            "request_digest": request_digest, "decision": "APPROVE",
            "approved_at": 150, "expires_at": 300,
            "identity_issuer": "https://idp.example", "identity_subject": "alice-sub",
            "authentication_acr": "urn:test:strong",
            "authentication_amr": ["webauthn"],
        }
        payload.update(changes)
        signature = base64.b64encode(self.key.sign(canonical(payload))).decode()
        return {**payload, "signature": signature}

    def test_valid_enrolled_human_signature_verifies_with_role(self):
        result = self.service.verify_approval(self.envelope("a" * 64), "a" * 64, now=200)
        self.assertEqual(result, {
            "approver_id": "alice", "role": "BOARD",
            "key_id": "alice-v1", "request_digest": "a" * 64,
        })

    def test_wrong_digest_or_mutated_signature_is_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "DIGEST_MISMATCH"):
            self.service.verify_approval(self.envelope("a" * 64), "b" * 64, now=200)
        forged = self.envelope("a" * 64)
        forged["signature"] = base64.b64encode(b"forged-signature").decode()
        with self.assertRaisesRegex(IdentityBoundaryError, "INVALID_HUMAN_APPROVAL_SIGNATURE"):
            self.service.verify_approval(forged, "a" * 64, now=200)

    def test_expired_or_revoked_identity_is_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "EXPIRED"):
            self.service.verify_approval(
                self.envelope("a" * 64, expires_at=199), "a" * 64, now=200)
        self.registry.revoke(issuer="https://idp.example", subject="alice-sub",
                             actor="admin", reason="test", now=201)
        with self.assertRaisesRegex(IdentityBoundaryError, "REVOKED"):
            self.service.verify_approval(self.envelope("a" * 64), "a" * 64, now=202)


class KmsArtifactCompatibilityTests(unittest.TestCase):
    def test_kms_signature_matches_existing_resource_capability_verifier(self):
        signer = FakeSigner()
        request = {
            "operation_id": "prod-op-1", "audience": "demo-resource",
            "policy_version": "policy-dynamic-1", "expires_at": 500,
            "parameters": {"value": 42},
        }
        artifact = issue_kms_resource_artifact(
            request, ("alice",), signer, "alias/issuer", now=200, ttl=120)
        public = signer.public_key("alias/issuer")
        result = verify_dynamic_resource_artifact(
            artifact, request, public, now=250)
        self.assertEqual(result["approver_ids"], ["alice"])
        self.assertEqual(signer.calls[0][0], "alias/issuer")



class ApprovalReplacementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = DurableHumanApprovalStore(os.path.join(self.tmp.name, "approvals.sqlite3"))
        self.base = {
            "approver_id": "alice", "key_id": "alice-v1",
            "request_digest": "b" * 64, "decision": "APPROVE",
            "approved_at": 100, "expires_at": 200,
            "identity_issuer": "https://idp.example", "identity_subject": "alice-sub",
            "authentication_acr": "strong", "authentication_amr": ["webauthn"],
            "signature": "signed-envelope-v1",
        }

    def tearDown(self):
        self.tmp.cleanup()

    def test_live_approval_cannot_be_replaced(self):
        self.store.add(self.base, now=110)
        with self.assertRaisesRegex(IdentityBoundaryError, "ALREADY_RECORDED"):
            self.store.add({**self.base, "signature": "replacement"}, now=150)

    def test_expired_approval_can_be_replaced_and_audited(self):
        self.store.add(self.base, now=110)
        replacement = {**self.base, "approved_at": 201, "expires_at": 301,
                       "signature": "signed-envelope-v2"}
        self.store.add(replacement, now=201)
        self.assertEqual(self.store.pending("b" * 64), [replacement])
        self.assertTrue(self.store.verify_audit_chain())

    def test_consumed_approval_can_be_replaced_with_fresh_human_action(self):
        self.store.add(self.base, now=110)
        self.store.consume("b" * 64, ["alice"], now=120)
        replacement = {**self.base, "approved_at": 130, "expires_at": 230,
                       "signature": "signed-envelope-v2"}
        self.store.add(replacement, now=130)
        self.assertEqual(self.store.pending("b" * 64), [replacement])


class IdentityKeyRotationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = DurableIdentityRegistry(os.path.join(self.tmp.name, "identity.sqlite3"))
        self.old_key = Ed25519PrivateKey.generate()
        self.new_key = Ed25519PrivateKey.generate()
        self.old_public = self.old_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.new_public = self.new_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.registry.enroll(
            issuer="https://idp.example", subject="alice-sub", approver_id="alice",
            role="APPROVER", key_id="alice-v1", kms_key_id="alias/alice-v1",
            public_key_b64=base64.b64encode(self.old_public).decode(),
            valid_from=100, valid_until=1000, now=150,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_rotation_replaces_active_key_and_records_previous_version(self):
        self.registry.rotate_key(
            issuer="https://idp.example", subject="alice-sub",
            key_id="alice-v2", kms_key_id="alias/alice-v2",
            public_key_b64=base64.b64encode(self.new_public).decode(),
            valid_from=200, valid_until=1200, now=200,
        )
        active = self.registry.get_active("https://idp.example", "alice-sub", now=201)
        self.assertEqual(active["key_id"], "alice-v2")
        history = self.registry.key_history("https://idp.example", "alice-sub")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["old_key_id"], "alice-v1")
        self.assertEqual(history[0]["new_key_id"], "alice-v2")
        self.assertTrue(self.registry.verify_audit_chain())

    def test_rotation_requires_new_key_identifiers(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "NEW_KEY_VERSION"):
            self.registry.rotate_key(
                issuer="https://idp.example", subject="alice-sub",
                key_id="alice-v1", kms_key_id="alias/alice-v1",
                public_key_b64=base64.b64encode(self.new_public).decode(),
                valid_from=200, valid_until=1200, now=200,
            )

if __name__ == "__main__":
    unittest.main()
