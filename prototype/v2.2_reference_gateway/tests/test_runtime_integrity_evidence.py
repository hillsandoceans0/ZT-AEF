import base64
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from runtime_integrity_evidence import (
    RuntimeIntegrityEvidenceError, RuntimeIntegrityEvidenceVerifier, canonical,
)


class RuntimeIntegrityEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.private = Ed25519PrivateKey.generate()
        public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.verifier = RuntimeIntegrityEvidenceVerifier(
            {"independent-attestor": public}, expected_agent_id="darsa-agent",
            max_age_seconds=30,
        )
        self.payload = {
            "agent_id": "darsa-agent", "verifier_id": "independent-attestor",
            "event_id": "attestation-event-1", "observed_at": 1000,
            "sequence_number": 7, "integrity_state": "HEALTHY",
            "measurement_digest": "sha256:approved-measurement",
            "hardware_root_id": "tpm-ek-identity",
            "attestation_key_fingerprint": "ak-fingerprint",
        }

    def envelope(self, payload=None):
        payload = dict(self.payload if payload is None else payload)
        signature = self.private.sign(canonical(payload))
        return {"payload": payload,
                "signature": base64.b64encode(signature).decode("ascii")}

    def test_valid_independent_signature_is_accepted(self):
        result = self.verifier.verify(self.envelope(), now=1010)
        self.assertTrue(result["verified"])
        self.assertEqual(result["integrity_state"], "HEALTHY")
        self.assertEqual(result["hardware_root_id"], "tpm-ek-identity")
        self.assertEqual(result["sequence_number"], 7)

    def test_tampered_payload_is_rejected(self):
        envelope = self.envelope()
        envelope["payload"]["integrity_state"] = "COMPROMISED"
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "SIGNATURE_INVALID"):
            self.verifier.verify(envelope, now=1010)

    def test_untrusted_verifier_key_is_rejected(self):
        payload = {**self.payload, "verifier_id": "agent-self"}
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "VERIFIER_UNTRUSTED"):
            self.verifier.verify(self.envelope(payload), now=1010)

    def test_wrong_agent_binding_is_rejected(self):
        payload = {**self.payload, "agent_id": "other-agent"}
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "AGENT_MISMATCH"):
            self.verifier.verify(self.envelope(payload), now=1010)

    def test_stale_and_future_evidence_are_rejected(self):
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "STALE"):
            self.verifier.verify(self.envelope(), now=1031)
        future = {**self.payload, "observed_at": 1030}
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "STALE"):
            self.verifier.verify(self.envelope(future), now=1020)

    def test_missing_signature_and_unknown_state_are_rejected(self):
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "SIGNATURE_MISSING"):
            self.verifier.verify({"payload": self.payload, "signature": ""}, now=1010)
        invalid = {**self.payload, "integrity_state": "MAYBE"}
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "PAYLOAD_INVALID"):
            self.verifier.verify(self.envelope(invalid), now=1010)


if __name__ == "__main__":
    unittest.main()
