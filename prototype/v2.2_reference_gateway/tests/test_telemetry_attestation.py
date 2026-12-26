import os
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from telemetry_attestation import (
    TelemetryAttestationVerifier,
    sign_attested_event,
)

NOW = 1_800_000_000
DIGEST = "a" * 64


class TelemetryAttestationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "attestation.sqlite3")
        self.private = {
            "agent": Ed25519PrivateKey.generate(),
            "pep": Ed25519PrivateKey.generate(),
            "resource": Ed25519PrivateKey.generate(),
        }
        self.public = {name: key.public_key() for name, key in self.private.items()}
        self.verifier = TelemetryAttestationVerifier(
            self.path, self.public, max_age_seconds=30, challenge_ttl_seconds=20
        )

    def tearDown(self):
        self.temp.cleanup()

    def make_event(self, source="agent", operation="op-attested",
                   sequence=1, now=NOW, challenge=None):
        challenge = challenge or self.verifier.issue_challenge(
            source, operation, now=now
        )
        return sign_attested_event(
            self.private[source],
            source=source,
            operation_id=operation,
            request_digest=DIGEST,
            sequence_number=sequence,
            nonce=challenge["nonce"],
            observed_at=now,
        )

    def test_valid_event_consumes_one_time_challenge(self):
        event = self.make_event()
        result = self.verifier.verify_and_consume(event, now=NOW)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["sequence_number"], 1)
        with self.assertRaisesRegex(ValueError, "already consumed"):
            self.verifier.verify_and_consume(event, now=NOW)

    def test_sequence_rollback_rejected_even_with_fresh_challenge(self):
        first = self.make_event(sequence=4)
        self.verifier.verify_and_consume(first, now=NOW)
        second = self.make_event(sequence=3)
        with self.assertRaisesRegex(ValueError, "sequence replay or rollback"):
            self.verifier.verify_and_consume(second, now=NOW)

    def test_sequence_state_survives_verifier_restart(self):
        self.verifier.verify_and_consume(self.make_event(sequence=8), now=NOW)
        restarted = TelemetryAttestationVerifier(
            self.path, self.public, max_age_seconds=30, challenge_ttl_seconds=20
        )
        event = sign_attested_event(
            self.private["agent"], source="agent", operation_id="op-attested",
            request_digest=DIGEST, sequence_number=7,
            nonce=restarted.issue_challenge("agent", "op-attested", now=NOW)["nonce"],
            observed_at=NOW,
        )
        with self.assertRaisesRegex(ValueError, "sequence replay or rollback"):
            restarted.verify_and_consume(event, now=NOW)

    def test_challenge_cannot_be_reassigned_to_another_operation(self):
        challenge = self.verifier.issue_challenge("agent", "op-one", now=NOW)
        event = self.make_event(operation="op-two", challenge=challenge)
        with self.assertRaisesRegex(ValueError, "mismatched telemetry challenge"):
            self.verifier.verify_and_consume(event, now=NOW)

    def test_challenge_cannot_be_reassigned_to_another_source(self):
        challenge = self.verifier.issue_challenge("agent", "op-attested", now=NOW)
        event = sign_attested_event(
            self.private["pep"], source="pep", operation_id="op-attested",
            request_digest=DIGEST, sequence_number=1,
            nonce=challenge["nonce"], observed_at=NOW,
        )
        with self.assertRaisesRegex(ValueError, "mismatched telemetry challenge"):
            self.verifier.verify_and_consume(event, now=NOW)

    def test_expired_challenge_rejected(self):
        event = self.make_event(now=NOW)
        with self.assertRaisesRegex(ValueError, "challenge expired"):
            self.verifier.verify_and_consume(event, now=NOW + 21)

    def test_stale_signed_event_rejected(self):
        challenge = self.verifier.issue_challenge("agent", "op-attested", now=NOW)
        event = sign_attested_event(
            self.private["agent"], source="agent", operation_id="op-attested",
            request_digest=DIGEST, sequence_number=1,
            nonce=challenge["nonce"], observed_at=NOW - 60,
        )
        with self.assertRaisesRegex(ValueError, "stale or future"):
            self.verifier.verify_and_consume(event, now=NOW)

    def test_tampered_payload_rejected(self):
        event = self.make_event()
        event["payload"]["request_digest"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "signature invalid"):
            self.verifier.verify_and_consume(event, now=NOW)

    def test_fresh_forgery_with_compromised_private_key_remains_possible(self):
        # A stolen source key can sign a new event for a fresh challenge.
        # The verifier rejects replay, not a live lie from a compromised signer.
        challenge = self.verifier.issue_challenge("agent", "op-attested", now=NOW)
        forged = sign_attested_event(
            self.private["agent"], source="agent", operation_id="op-attested",
            request_digest="f" * 64, sequence_number=1,
            nonce=challenge["nonce"], observed_at=NOW,
        )
        accepted = self.verifier.verify_and_consume(forged, now=NOW)
        self.assertTrue(accepted["accepted"])


if __name__ == "__main__":
    unittest.main()
