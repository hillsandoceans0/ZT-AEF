import os
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from telemetry_attestation import (
    DurableSequence, TelemetryAttestationVerifier, sign_challenge_request,
)


def raw_public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class AuthenticatedChallengeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "telemetry.sqlite3")
        self.agent = Ed25519PrivateKey.generate()
        self.pep = Ed25519PrivateKey.generate()
        self.verifier = TelemetryAttestationVerifier(
            self.path, {"agent": self.agent.public_key(), "pep": self.pep.public_key()},
            challenge_request_max_age_seconds=10, challenge_rate_limit=2,
            challenge_rate_window_seconds=60,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, key=None, source="agent", op="op-1", now=1000, nonce="request-nonce-00000001"):
        return sign_challenge_request(
            key or self.agent, source=source, operation_id=op,
            issued_at=now, request_nonce=nonce,
        )

    def test_valid_source_signature_issues_bound_challenge(self):
        challenge = self.verifier.issue_authenticated_challenge(self.request(), now=1000)
        self.assertEqual(challenge["source"], "agent")
        self.assertEqual(challenge["operation_id"], "op-1")
        self.assertTrue(challenge["nonce"])

    def test_unsigned_and_invalid_signatures_are_rejected(self):
        envelope = self.request()
        envelope["signature"] = "AAAA"
        with self.assertRaisesRegex(ValueError, "signature invalid"):
            self.verifier.issue_authenticated_challenge(envelope, now=1000)

    def test_source_cannot_request_challenge_for_another_source(self):
        envelope = self.request(source="pep")
        with self.assertRaisesRegex(ValueError, "signature invalid"):
            self.verifier.issue_authenticated_challenge(envelope, now=1000)

    def test_challenge_request_replay_is_rejected_durably(self):
        envelope = self.request()
        self.verifier.issue_authenticated_challenge(envelope, now=1000)
        restarted = TelemetryAttestationVerifier(
            self.path, {"agent": self.agent.public_key(), "pep": self.pep.public_key()},
            challenge_request_max_age_seconds=10, challenge_rate_limit=10,
        )
        with self.assertRaisesRegex(ValueError, "replayed"):
            restarted.issue_authenticated_challenge(envelope, now=1000)

    def test_stale_and_future_challenge_requests_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "stale or future"):
            self.verifier.issue_authenticated_challenge(self.request(now=900), now=1000)
        with self.assertRaisesRegex(ValueError, "stale or future"):
            self.verifier.issue_authenticated_challenge(self.request(nonce="request-nonce-00000002", now=1001), now=1000)

    def test_rate_limit_is_durable_and_per_source(self):
        self.verifier.issue_authenticated_challenge(self.request(), now=1000)
        self.verifier.issue_authenticated_challenge(
            self.request(nonce="request-nonce-00000002"), now=1001)
        with self.assertRaisesRegex(ValueError, "rate limit"):
            self.verifier.issue_authenticated_challenge(
                self.request(nonce="request-nonce-00000003"), now=1002)
        # PEP has an independent source quota and key.
        pep_request = self.request(self.pep, source="pep", nonce="pep-request-nonce-0000001")
        self.verifier.issue_authenticated_challenge(pep_request, now=1002)

    def test_rate_limit_does_not_consume_request_nonce_on_rejection(self):
        self.verifier.rate_limit = 1
        self.verifier.issue_authenticated_challenge(self.request(), now=1000)
        with self.assertRaisesRegex(ValueError, "rate limit"):
            self.verifier.issue_authenticated_challenge(
                self.request(nonce="request-nonce-00000002"), now=1001)
        # The rejected request can be retried in a new rate window.
        challenge = self.verifier.issue_authenticated_challenge(
            self.request(nonce="request-nonce-00000002", now=1060), now=1060)
        self.assertEqual(challenge["operation_id"], "op-1")


class DurableSequenceTests(unittest.TestCase):
    def test_counter_survives_reopen_and_is_monotonic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sequence.sqlite3")
            first = DurableSequence(path, "agent")
            self.assertEqual([first.next() for _ in range(3)], [1, 2, 3])
            restarted = DurableSequence(path, "agent")
            self.assertEqual(restarted.next(), 4)

    def test_counters_are_isolated_by_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sequence.sqlite3")
            agent = DurableSequence(path, "agent")
            pep = DurableSequence(path, "pep")
            self.assertEqual(agent.next(), 1)
            self.assertEqual(agent.next(), 2)
            self.assertEqual(pep.next(), 1)

    def test_concurrent_sequence_allocations_are_unique(self):
        import concurrent.futures
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sequence.sqlite3")
            def allocate(_):
                return DurableSequence(path, "agent").next()
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                values = list(pool.map(allocate, range(32)))
            self.assertEqual(sorted(values), list(range(1, 33)))


if __name__ == "__main__":
    unittest.main()
