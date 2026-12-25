import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "network_isolation"))

from dynamic_approval import sign_payload
from identity_verification import IdentityDenied, verify_identity_record

NOW=1_800_000_000
REGISTRY_PRIVATE=bytes.fromhex("5e"*32)
APPROVER_PRIVATE=bytes.fromhex("1f"*32)

def public(seed):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw)

REGISTRY_PUBLIC=public(REGISTRY_PRIVATE)
APPROVER_PUBLIC=public(APPROVER_PRIVATE)

def record(**changes):
    payload={
        "subject_id":"alice","key_id":"alice-v1",
        "public_key":__import__("base64").b64encode(APPROVER_PUBLIC).decode(),
        "role":"APPROVER","status":"ACTIVE",
        "valid_from":NOW-100,"valid_until":NOW+1000,
        "identity_provider":"ztaef-test-identity-registry",
        "assurance":"TEST_FIXTURE_ONLY",
    }
    payload.update(changes)
    return {"payload":payload,"signature":sign_payload(REGISTRY_PRIVATE,payload)}

class IdentityVerificationTests(unittest.TestCase):
    def verify(self,envelope,subject="alice"):
        return verify_identity_record(envelope,REGISTRY_PUBLIC,subject,now=NOW)

    def test_valid_signed_enrollment_passes(self):
        item=self.verify(record())
        self.assertEqual(item["subject_id"],"alice")
        self.assertEqual(item["key_id"],"alice-v1")
        self.assertEqual(item["public_key_bytes"],APPROVER_PUBLIC)

    def test_registry_signature_tampering_denied(self):
        item=record()
        item["payload"]["role"]="BOARD"
        with self.assertRaisesRegex(IdentityDenied,"INVALID_IDENTITY_REGISTRY_SIGNATURE"):
            self.verify(item)

    def test_wrong_subject_denied(self):
        with self.assertRaisesRegex(IdentityDenied,"IDENTITY_SUBJECT_MISMATCH"):
            self.verify(record(),"bob")

    def test_revoked_identity_denied(self):
        with self.assertRaisesRegex(IdentityDenied,"IDENTITY_NOT_ACTIVE"):
            self.verify(record(status="REVOKED"))

    def test_expired_identity_record_denied(self):
        with self.assertRaisesRegex(IdentityDenied,"IDENTITY_RECORD_EXPIRED"):
            self.verify(record(valid_until=NOW))

    def test_untrusted_provider_denied(self):
        with self.assertRaisesRegex(IdentityDenied,"UNTRUSTED_IDENTITY_PROVIDER"):
            self.verify(record(identity_provider="untrusted"))

    def test_invalid_public_key_denied(self):
        with self.assertRaisesRegex(IdentityDenied,"INVALID_REGISTERED_PUBLIC_KEY"):
            self.verify(record(public_key="bad-key"))

    def test_invalid_role_denied(self):
        with self.assertRaisesRegex(IdentityDenied,"INVALID_APPROVER_ROLE"):
            self.verify(record(role="ADMIN"))

if __name__=="__main__":
    unittest.main()
