import base64
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
from cryptography.hazmat.primitives import serialization

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "network_isolation"))
from production_identity import (
    AwsKmsEd25519Provider, DurableIdentityRegistry, HumanApprovalService, IdentityAdminService,
    IdentityBoundaryError, OIDCConfig, OIDCVerifier, canonical, verify_human_approval,
)

NOW = 1_900_000_000
ISSUER = "https://idp.example.test/"
AUDIENCE = "ztaef-approvals"
ACR = "urn:example:loa:phishing-resistant"


class FakeJwks:
    def __init__(self, key):
        self.key = key
    def get_signing_key_from_jwt(self, token):
        return Mock(key=self.key)


class FakeSigner:
    def __init__(self):
        self.calls = []
        self.private = ed25519.Ed25519PrivateKey.generate()
    def sign(self, key_id, message):
        self.calls.append((key_id, message))
        return self.private.sign(message)
    def public_key(self, key_id):
        return self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class OIDCTests(unittest.TestCase):
    def setUp(self):
        self.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.verifier = OIDCVerifier(
            OIDCConfig(ISSUER, AUDIENCE, "https://idp.example.test/jwks",
                       frozenset({ACR}), frozenset({"webauthn"})),
            jwks_client=FakeJwks(self.private.public_key()), clock=lambda: NOW)

    def token(self, **changes):
        claims = {
            "iss": ISSUER, "aud": AUDIENCE, "sub": "subject-123",
            "iat": NOW - 10, "exp": NOW + 300, "auth_time": NOW - 20, "jti": "jti-123",
            "acr": ACR, "amr": ["webauthn", "mfa"],
        }
        claims.update(changes)
        return jwt.encode(claims, self.private, algorithm="RS256")

    def test_valid_recent_phishing_resistant_token_passes(self):
        self.assertEqual(self.verifier.verify(self.token())["sub"], "subject-123")

    def test_cognito_policy_requires_id_token_and_passkey_amr(self):
        config = OIDCConfig.amazon_cognito(region="ap-south-1", user_pool_id="ap-south-1_Example", app_client_id="client-123")
        self.assertEqual(config.issuer, "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Example")
        self.assertEqual(config.expected_token_use, "id")
        self.assertEqual(config.allowed_acr, frozenset({"urn:cognito:loa:3"}))
        self.assertEqual(config.required_amr_any, frozenset({"swk", "hwk"}))

    def test_cognito_passkey_id_token_is_accepted(self):
        config = OIDCConfig.amazon_cognito(
            region="ap-south-1", user_pool_id="ap-south-1_Example",
            app_client_id="client-123")
        verifier = OIDCVerifier(config, jwks_client=FakeJwks(self.private.public_key()),
                                clock=lambda: NOW)
        token = jwt.encode({
            "iss": config.issuer, "aud": "client-123", "sub": "cognito-subject",
            "iat": NOW - 10, "exp": NOW + 300, "auth_time": NOW - 20,
            "jti": "cognito-jti", "token_use": "id",
            "acr": "urn:cognito:loa:3", "amr": ["swk"],
        }, self.private, algorithm="RS256")
        self.assertEqual(verifier.verify(token)["sub"], "cognito-subject")

    def test_cognito_password_otp_does_not_satisfy_passkey_policy(self):
        config = OIDCConfig.amazon_cognito(
            region="ap-south-1", user_pool_id="ap-south-1_Example",
            app_client_id="client-123")
        verifier = OIDCVerifier(config, jwks_client=FakeJwks(self.private.public_key()),
                                clock=lambda: NOW)
        token = jwt.encode({
            "iss": config.issuer, "aud": "client-123", "sub": "cognito-subject",
            "iat": NOW - 10, "exp": NOW + 300, "auth_time": NOW - 20,
            "jti": "cognito-jti", "token_use": "id",
            "acr": "urn:cognito:loa:3", "amr": ["pwd", "sms", "mfa"],
        }, self.private, algorithm="RS256")
        with self.assertRaisesRegex(IdentityBoundaryError, "PHISHING_RESISTANT"):
            verifier.verify(token)

    def test_cognito_access_token_cannot_be_used_as_id_token(self):
        config = OIDCConfig.amazon_cognito(
            region="ap-south-1", user_pool_id="ap-south-1_Example",
            app_client_id="client-123")
        verifier = OIDCVerifier(config, jwks_client=FakeJwks(self.private.public_key()),
                                clock=lambda: NOW)
        token = jwt.encode({
            "iss": config.issuer, "aud": "client-123", "sub": "cognito-subject",
            "iat": NOW - 10, "exp": NOW + 300, "auth_time": NOW - 20,
            "jti": "cognito-jti", "token_use": "access",
            "acr": "urn:cognito:loa:3", "amr": ["hwk"],
        }, self.private, algorithm="RS256")
        with self.assertRaisesRegex(IdentityBoundaryError, "TOKEN_USE_INVALID"):
            verifier.verify(token)

    def test_wrong_issuer_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "OIDC_TOKEN_INVALID"):
            self.verifier.verify(self.token(iss="https://attacker.invalid/"))

    def test_wrong_audience_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "OIDC_TOKEN_INVALID"):
            self.verifier.verify(self.token(aud="other-app"))

    def test_non_phishing_resistant_acr_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "ASSURANCE_LEVEL"):
            self.verifier.verify(self.token(acr="urn:example:loa:password"))

    def test_missing_webauthn_amr_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "PHISHING_RESISTANT"):
            self.verifier.verify(self.token(amr=["pwd", "otp"]))

    def test_malformed_amr_values_fail_closed_without_type_error(self):
        for malformed in ([{"nested": "object"}], [None], "webauthn"):
            with self.subTest(amr=malformed):
                with self.assertRaisesRegex(IdentityBoundaryError, "PHISHING_RESISTANT"):
                    self.verifier.verify(self.token(amr=malformed))

    def test_stale_step_up_authentication_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "TOO_OLD"):
            self.verifier.verify(self.token(auth_time=NOW - 900))

    def test_future_authentication_time_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "IN_FUTURE"):
            self.verifier.verify(self.token(auth_time=NOW + 90))


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "identities.sqlite3")
        self.registry = DurableIdentityRegistry(self.db_path)
        self.public = base64.b64encode(b"p" * 32).decode()

    def tearDown(self):
        self.tmp.cleanup()

    def enroll(self):
        self.registry.enroll(
            issuer=ISSUER, subject="subject-123", approver_id="alice",
            role="APPROVER", key_id="alice-k1", kms_key_id="arn:aws:kms:region:acct:key/1",
            public_key_b64=self.public, valid_from=NOW - 10, valid_until=NOW + 500,
            now=NOW)

    def test_enrollment_is_durable_and_resolves_identity(self):
        self.enroll()
        reopened = DurableIdentityRegistry(self.db_path)
        item = reopened.get_active(ISSUER, "subject-123", now=NOW)
        self.assertEqual(item["approver_id"], "alice")
        self.assertEqual(item["role"], "APPROVER")

    def test_duplicate_subject_or_key_denied(self):
        self.enroll()
        with self.assertRaisesRegex(IdentityBoundaryError, "ALREADY_ENROLLED"):
            self.enroll()

    def test_revocation_is_immediate_and_durable(self):
        self.enroll()
        self.registry.revoke(issuer=ISSUER, subject="subject-123",
                             actor="security-admin", reason="credential lost", now=NOW)
        with self.assertRaisesRegex(IdentityBoundaryError, "REVOKED"):
            self.registry.get_active(ISSUER, "subject-123", now=NOW)
        self.assertTrue(self.registry.verify_audit_chain())

    def test_expired_enrollment_denied(self):
        self.enroll()
        with self.assertRaisesRegex(IdentityBoundaryError, "OUTSIDE_VALIDITY"):
            self.registry.get_active(ISSUER, "subject-123", now=NOW + 600)

    def test_enrollment_audit_records_governing_administrators(self):
        self.registry.enroll(
            issuer=ISSUER, subject="subject-admin-audit", approver_id="audit-user",
            role="APPROVER", key_id="audit-k1", kms_key_id="audit-kms",
            public_key_b64=self.public, valid_from=NOW-1, valid_until=NOW+10,
            now=NOW, authorized_by=["admin-issuer|admin-subject"])
        with self.registry._connect() as db:
            event = db.execute(
                "SELECT event_json FROM identity_audit ORDER BY sequence DESC LIMIT 1"
            ).fetchone()["event_json"]
        self.assertIn("admin-issuer|admin-subject", event)
        self.assertTrue(self.registry.verify_audit_chain())

    def test_invalid_key_length_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "INVALID_ENROLLMENT_PUBLIC_KEY"):
            self.registry.enroll(
                issuer=ISSUER, subject="s", approver_id="a", role="APPROVER",
                key_id="k", kms_key_id="kms", public_key_b64=base64.b64encode(b"x").decode(),
                valid_from=NOW-1, valid_until=NOW+10, now=NOW)


class KmsAdapterTests(unittest.TestCase):
    def test_aws_kms_sign_and_public_key_adapter(self):
        private = ed25519.Ed25519PrivateKey.generate()
        der = private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        class FakeKms:
            def sign(self, **kwargs):
                self.sign_args = kwargs
                return {"Signature": private.sign(kwargs["Message"])}
            def get_public_key(self, **kwargs):
                return {"KeySpec": "ECC_NIST_EDWARDS25519", "KeyUsage": "SIGN_VERIFY", "SigningAlgorithms": ["ED25519_SHA_512"], "PublicKey": der}
            def describe_key(self, **kwargs):
                return {"KeyMetadata": {"KeySpec": "ECC_NIST_EDWARDS25519", "KeyUsage": "SIGN_VERIFY", "KeyState": "Enabled", "SigningAlgorithms": ["ED25519_SHA_512"]}}

        client = FakeKms()
        adapter = AwsKmsEd25519Provider(client)
        signature = adapter.sign("kms-key", b"payload")
        self.assertEqual(client.sign_args["SigningAlgorithm"], "ED25519_SHA_512")
        self.assertEqual(adapter.public_key("kms-key"), private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        private.public_key().verify(signature, b"payload")


class HumanApprovalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = DurableIdentityRegistry(os.path.join(self.tmp.name, "ids.db"))
        self.signer = FakeSigner()
        self.public = base64.b64encode(self.signer.public_key("kms-key-1")).decode()
        self.registry.enroll(
            issuer=ISSUER, subject="subject-123", approver_id="alice",
            role="BOARD", key_id="alice-k1", kms_key_id="kms-key-1",
            public_key_b64=self.public, valid_from=NOW-10, valid_until=NOW+500,
            now=NOW)
        self.oidc = Mock()
        self.oidc.verify.return_value = {
            "iss": ISSUER, "sub": "subject-123", "acr": ACR,
            "amr": ["webauthn", "mfa"], "jti": "human-approval-jti"}
        self.service = HumanApprovalService(self.oidc, self.registry, self.signer)

    def tearDown(self):
        self.tmp.cleanup()

    def test_authenticated_human_approval_is_exact_request_bound(self):
        request = {"operation_id": "op-1", "parameters": {"amount": 5}}
        result = self.service.approve("Bearer signed-token", request, now=NOW)
        self.assertEqual(result["approver_id"], "alice")
        self.assertEqual(result["request_digest"],
                         __import__("hashlib").sha256(canonical(request)).hexdigest())
        self.assertEqual(self.signer.calls[0][0], "kms-key-1")
        self.assertEqual(result["authentication_amr"], ["mfa", "webauthn"])
        self.assertTrue(verify_human_approval(result, self.signer.public_key("kms-key-1")))
        changed = dict(result)
        changed["decision"] = "DENY"
        self.assertFalse(verify_human_approval(changed, self.signer.public_key("kms-key-1")))

    def test_same_oidc_token_cannot_approve_twice(self):
        self.service.approve("Bearer signed-token", {"operation_id": "op-1"}, now=NOW)
        with self.assertRaisesRegex(IdentityBoundaryError, "OIDC_TOKEN_REPLAYED"):
            self.service.approve("Bearer signed-token", {"operation_id": "op-2"}, now=NOW)

    def test_missing_bearer_token_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "BEARER_TOKEN"):
            self.service.approve("", {"x": 1}, now=NOW)

    def test_revoked_user_cannot_approve(self):
        self.registry.revoke(issuer=ISSUER, subject="subject-123",
                             actor="admin", reason="removed", now=NOW)
        with self.assertRaisesRegex(IdentityBoundaryError, "REVOKED"):
            self.service.approve("Bearer signed-token", {"x": 1}, now=NOW)

    def test_invalid_decision_denied(self):
        with self.assertRaisesRegex(IdentityBoundaryError, "INVALID_HUMAN_DECISION"):
            self.service.approve("Bearer signed-token", {"x": 1},
                                 decision="MAYBE", now=NOW)


if __name__ == "__main__":
    unittest.main()
