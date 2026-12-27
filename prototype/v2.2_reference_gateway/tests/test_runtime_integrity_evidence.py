import base64
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from runtime_integrity_evidence import (
    RuntimeIntegrityEvidenceError, RuntimeIntegrityEvidenceVerifier,
    SQLiteRuntimeIntegrityReplayGuard, canonical,
)


class RuntimeIntegrityEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.guard = SQLiteRuntimeIntegrityReplayGuard(
            self.tempdir.name + "/runtime-integrity.sqlite3"
        )
        self.private = Ed25519PrivateKey.generate()
        public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.verifier = RuntimeIntegrityEvidenceVerifier(
            {"independent-attestor": public}, expected_agent_id="test-agent",
            replay_guard=self.guard, max_age_seconds=30,
        )
        self.payload = {
            "agent_id": "test-agent", "verifier_id": "independent-attestor",
            "event_id": "attestation-event-1", "observed_at": 1000,
            "sequence_number": 7, "integrity_state": "HEALTHY",
            "measurement_digest": "sha256:approved-measurement",
            "hardware_root_id": "tpm-ek-identity",
            "attestation_key_fingerprint": "ak-fingerprint",
        }

    def tearDown(self):
        self.tempdir.cleanup()

    def envelope(self, payload=None):
        payload = dict(self.payload if payload is None else payload)
        signature = self.private.sign(canonical(payload))
        return {"payload": payload,
                "signature": base64.b64encode(signature).decode("ascii")}

    def test_valid_independent_signature_is_accepted_once(self):
        result = self.verifier.verify(self.envelope(), now=1010)
        self.assertTrue(result["verified"])
        self.assertEqual(result["integrity_state"], "HEALTHY")
        self.assertEqual(result["hardware_root_id"], "tpm-ek-identity")
        self.assertEqual(result["sequence_number"], 7)

    def test_duplicate_envelope_is_rejected_as_replay(self):
        envelope = self.envelope()
        self.verifier.verify(envelope, now=1010)
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "REPLAY_OR_SEQUENCE_ROLLBACK"):
            self.verifier.verify(envelope, now=1010)

    def test_lower_sequence_is_rejected_after_restart(self):
        self.verifier.verify(self.envelope(), now=1010)
        # A new guard instance models a verifier process restart.
        restarted_guard = SQLiteRuntimeIntegrityReplayGuard(
            self.tempdir.name + "/runtime-integrity.sqlite3"
        )
        restarted = RuntimeIntegrityEvidenceVerifier(
            {"independent-attestor": self.private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )},
            expected_agent_id="test-agent", replay_guard=restarted_guard,
            max_age_seconds=30,
        )
        lower = {**self.payload, "event_id": "event-6", "sequence_number": 6}
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "REPLAY_OR_SEQUENCE_ROLLBACK"):
            restarted.verify(self.envelope(lower), now=1010)

    def test_higher_sequence_is_accepted(self):
        self.verifier.verify(self.envelope(), now=1010)
        higher = {**self.payload, "event_id": "event-8", "sequence_number": 8}
        result = self.verifier.verify(self.envelope(higher), now=1011)
        self.assertEqual(result["sequence_number"], 8)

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
