import os
import tempfile
import unittest

from discrepancy_monitor import DiscrepancyMonitor, digest, issue_evidence
from durable_monitor_store import DurableMonitorStore

KEYS = {"agent": b"agent-test-key", "pep": b"pep-test-key",
        "resource": b"resource-test-key"}
NOW = 1_800_000_000
REQUEST_DIGEST = digest({"action": "write", "resource": "db-1"})


def evidence(source, operation="op-durable", observed_at=NOW):
    event_type, outcome = DiscrepancyMonitor.REQUIRED[source]
    return issue_evidence(
        KEYS[source], source=source, event_type=event_type,
        operation_id=operation, request_digest=REQUEST_DIGEST,
        outcome=outcome, observed_at=observed_at,
    )


class DurableMonitorStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "monitor.sqlite3")
        self.monitor = DiscrepancyMonitor(KEYS, max_age_seconds=30)
        self.store = DurableMonitorStore(self.path, self.monitor, missing_timeout_seconds=5)

    def tearDown(self):
        self.temp.cleanup()

    def test_partial_operation_survives_store_restart(self):
        self.store.ingest(evidence("agent"), REQUEST_DIGEST, now=NOW)
        restarted = DurableMonitorStore(
            self.path, DiscrepancyMonitor(KEYS, max_age_seconds=30), 5
        )
        status = restarted.status("op-durable")
        self.assertEqual(status["state"], "WAITING_FOR_EVIDENCE")
        self.assertEqual(status["received_sources"], ["agent"])

    def test_missing_event_timeout_persists_quarantine(self):
        self.store.ingest(evidence("agent"), REQUEST_DIGEST, now=NOW)
        expired = self.store.sweep_timeouts(now=NOW + 5)
        self.assertEqual(expired, ["op-durable"])
        status = self.store.status("op-durable")
        self.assertEqual(status["state"], "DISCREPANCY")
        self.assertEqual(status["reason"], "MISSING_PEP_AND_RESOURCE_EVIDENCE")
        self.assertTrue(status["quarantined"])

    def test_all_three_sources_reconcile(self):
        for source in ("agent", "pep", "resource"):
            status = self.store.ingest(evidence(source), REQUEST_DIGEST, now=NOW)
        self.assertEqual(status["state"], "CONSISTENT")
        self.assertFalse(status["quarantined"])
        pending = self.store.pending_experience_validations()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["event"].source, "resource")
        self.assertEqual(pending[0]["event"].observed_at, NOW)
        self.assertEqual(pending[0]["event"].outcome, "SUCCEEDED")
        self.store.record_experience_validation_attempt("op-durable", "PENDING_RETRY", now=NOW + 1)
        retry = DurableMonitorStore(self.path, DiscrepancyMonitor(KEYS, max_age_seconds=30), 5)
        self.assertEqual(len(retry.pending_experience_validations()), 1)
        retry.record_experience_validation_attempt("op-durable", "VALIDATED", now=NOW + 2)
        self.assertEqual(retry.pending_experience_validations(), [])

    def test_duplicate_source_quarantines_immediately(self):
        event = evidence("agent")
        self.store.ingest(event, REQUEST_DIGEST, now=NOW)
        status = self.store.ingest(event, REQUEST_DIGEST, now=NOW)
        self.assertEqual(status["state"], "DISCREPANCY")
        self.assertEqual(status["reason"], "DUPLICATE_SOURCE_EVIDENCE")
        self.assertTrue(status["quarantined"])

    def test_invalid_signature_quarantines_immediately(self):
        from dataclasses import replace
        bad = replace(evidence("agent"), signature="0" * 64)
        status = self.store.ingest(bad, REQUEST_DIGEST, now=NOW)
        self.assertEqual(status["reason"], "UNTRUSTED_OR_TAMPERED_EVIDENCE")
        self.assertTrue(status["quarantined"])

    def test_conflicting_expected_digest_quarantines(self):
        self.store.ingest(evidence("agent"), REQUEST_DIGEST, now=NOW)
        status = self.store.ingest(evidence("pep"), "f" * 64, now=NOW)
        self.assertEqual(status["reason"], "EXPECTED_DIGEST_DISAGREEMENT")
        self.assertTrue(status["quarantined"])

    def test_expired_operation_is_not_overwritten_by_late_event(self):
        self.store.ingest(evidence("agent"), REQUEST_DIGEST, now=NOW)
        self.store.sweep_timeouts(now=NOW + 5)
        status = self.store.ingest(evidence("pep", observed_at=NOW + 5),
                                   REQUEST_DIGEST, now=NOW + 5)
        self.assertEqual(status["state"], "DISCREPANCY")
        self.assertTrue(status["quarantined"])

    def test_validly_signed_cross_source_digest_conflict_quarantines(self):
        self.store.ingest(evidence("agent"), REQUEST_DIGEST, now=NOW)
        forged_but_valid = issue_evidence(
            KEYS["pep"], source="pep", event_type="AUTHORIZATION",
            operation_id="op-durable", request_digest="f" * 64,
            outcome="ALLOW", observed_at=NOW,
        )
        status = self.store.ingest(forged_but_valid, REQUEST_DIGEST, now=NOW)
        self.assertEqual(status["state"], "DISCREPANCY")
        self.assertEqual(status["reason"], "REQUEST_DIGEST_DISAGREEMENT")
        self.assertTrue(status["quarantined"])

    def test_stale_but_correctly_signed_event_quarantines(self):
        stale = evidence("agent", observed_at=NOW - 60)
        status = self.store.ingest(stale, REQUEST_DIGEST, now=NOW)
        self.assertEqual(status["state"], "DISCREPANCY")
        self.assertEqual(status["reason"], "STALE_OR_FUTURE_EVIDENCE")
        self.assertTrue(status["quarantined"])

    def test_compromised_source_key_can_forge_indistinguishable_evidence(self):
        # Negative security-boundary test: once the agent signing key is stolen,
        # a fabricated event with valid fields and matching digest is authentic
        # to this HMAC-only verifier. Independent attestation is required to
        # distinguish it from a genuine agent event.
        compromised_key = KEYS["agent"]
        forged_agent = issue_evidence(
            compromised_key, source="agent", event_type="INTENT",
            operation_id="op-durable", request_digest=REQUEST_DIGEST,
            outcome="PROPOSED", observed_at=NOW,
        )
        self.store.ingest(forged_agent, REQUEST_DIGEST, now=NOW)
        self.store.ingest(evidence("pep"), REQUEST_DIGEST, now=NOW)
        status = self.store.ingest(evidence("resource"), REQUEST_DIGEST, now=NOW)
        self.assertEqual(status["state"], "CONSISTENT")
        self.assertFalse(status["quarantined"])


    def test_experience_outbox_leases_backoff_and_dead_letters(self):
        for source in ("agent", "pep", "resource"):
            self.store.ingest(evidence(source, operation="op-outbox-lease"),
                              REQUEST_DIGEST, now=NOW)

        first = self.store.claim_experience_validations(
            "worker-a", now=NOW, lease_seconds=5, max_attempts=2
        )
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["lease_owner"], "worker-a")
        unleased_ack = self.store.record_experience_validation_attempt(
            "op-outbox-lease", "VALIDATED", now=NOW + 1
        )
        self.assertIsNone(unleased_ack["delivered_at"])
        self.assertEqual(unleased_ack["attempts"], 0)
        self.assertEqual(
            self.store.claim_experience_validations("worker-b", now=NOW), []
        )

        failed = self.store.record_experience_validation_attempt(
            "op-outbox-lease", "PENDING_RETRY", now=NOW,
            worker_id="worker-a", max_attempts=2,
        )
        self.assertEqual(failed["attempts"], 1)
        self.assertEqual(failed["next_attempt_at"], NOW + 1)
        self.assertIsNone(failed["lease_owner"])
        self.assertEqual(
            self.store.claim_experience_validations("worker-b", now=NOW), []
        )

        second = self.store.claim_experience_validations(
            "worker-b", now=NOW + 1, lease_seconds=5, max_attempts=2
        )
        self.assertEqual(len(second), 1)
        dead = self.store.record_experience_validation_attempt(
            "op-outbox-lease", "PENDING_RETRY", now=NOW + 1,
            worker_id="worker-b", max_attempts=2,
        )
        self.assertEqual(dead["attempts"], 2)
        self.assertEqual(dead["dead_lettered_at"], NOW + 1)
        self.assertEqual(dead["last_error"], "PENDING_RETRY")
        self.assertEqual(self.store.pending_experience_validations(), [])
        self.assertEqual(
            self.store.claim_experience_validations("worker-c", now=NOW + 100), []
        )

    def test_experience_outbox_expired_lease_can_be_reclaimed(self):
        for source in ("agent", "pep", "resource"):
            self.store.ingest(evidence(source, operation="op-lease-expiry"),
                              REQUEST_DIGEST, now=NOW)
        first = self.store.claim_experience_validations(
            "worker-a", now=NOW, lease_seconds=5
        )
        self.assertEqual(len(first), 1)
        self.assertEqual(
            self.store.claim_experience_validations("worker-b", now=NOW + 4), []
        )
        stale_ack = self.store.record_experience_validation_attempt(
            "op-lease-expiry", "VALIDATED", now=NOW + 5,
            worker_id="worker-a",
        )
        self.assertIsNone(stale_ack["delivered_at"])
        reclaimed = self.store.claim_experience_validations(
            "worker-b", now=NOW + 5, lease_seconds=5
        )
        self.assertEqual(len(reclaimed), 1)
        self.assertEqual(reclaimed[0]["lease_owner"], "worker-b")
        delivered = self.store.record_experience_validation_attempt(
            "op-lease-expiry", "VALIDATED", now=NOW + 5,
            worker_id="worker-b",
        )
        self.assertEqual(delivered["delivered_at"], NOW + 5)
        self.assertEqual(self.store.pending_experience_validations(), [])



if __name__ == "__main__":
    unittest.main()
