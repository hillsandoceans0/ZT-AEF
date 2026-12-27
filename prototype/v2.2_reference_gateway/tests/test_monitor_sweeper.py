import os
import tempfile
import threading
import time
import unittest

from discrepancy_monitor import DiscrepancyMonitor, digest, issue_evidence
from durable_monitor_store import DurableMonitorStore
from monitor_sweeper import TimeoutSweeper

KEYS = {"agent": b"agent-sweeper-test-key", "pep": b"pep-sweeper-test-key",
        "resource": b"resource-sweeper-test-key"}
REQUEST_DIGEST = digest({"action": "write", "resource": "sweeper-probe"})


class MonitorSweeperTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "monitor.sqlite3")
        self.monitor = DiscrepancyMonitor(KEYS, max_age_seconds=30)

    def tearDown(self):
        self.temp.cleanup()

    def _partial_operation(self, store, operation_id, now):
        event = issue_evidence(
            KEYS["agent"], source="agent", event_type="INTENT",
            operation_id=operation_id, request_digest=REQUEST_DIGEST,
            outcome="PROPOSED", observed_at=now,
        )
        store.ingest(event, REQUEST_DIGEST, now=now)

    def test_sweeper_detects_suppressed_events_without_another_request(self):
        store = DurableMonitorStore(self.path, self.monitor, missing_timeout_seconds=1)
        started_at = int(time.time())
        self._partial_operation(store, "op-suppressed-telemetry", started_at)

        contained = threading.Event()
        callback_results = []

        def on_finding(status):
            callback_results.append(status)
            contained.set()
            return "APPLIED"

        sweeper = TimeoutSweeper(store, on_finding, interval_seconds=0.05)
        started = time.monotonic()
        sweeper.start()
        try:
            self.assertTrue(contained.wait(timeout=3.0))
        finally:
            sweeper.stop()

        elapsed = time.monotonic() - started
        self.assertEqual(len(callback_results), 1)
        self.assertEqual(callback_results[0]["state"], "DISCREPANCY")
        self.assertEqual(callback_results[0]["reason"], "MISSING_PEP_AND_RESOURCE_EVIDENCE")
        self.assertTrue(callback_results[0]["quarantined"])
        delivery = store.containment_status("op-suppressed-telemetry")
        self.assertEqual(delivery["last_result"], "APPLIED")
        self.assertIsNotNone(delivery["delivered_at"])
        self.assertLess(elapsed, 2.0)

    def test_deterministic_sweep_invokes_containment_callback(self):
        store = DurableMonitorStore(self.path, self.monitor, missing_timeout_seconds=5)
        now = 1_800_000_000
        self._partial_operation(store, "op-deterministic-sweep", now)
        seen = []
        sweeper = TimeoutSweeper(store, lambda status: seen.append(status) or "APPLIED",
                                 interval_seconds=1)
        result = sweeper.run_once(now=now + 5)
        self.assertEqual(result["expired"], ["op-deterministic-sweep"])
        self.assertEqual(seen[0]["state"], "DISCREPANCY")
        self.assertTrue(seen[0]["quarantined"])
        self.assertEqual(result["containment_attempts"][0]["result"], "APPLIED")

    def test_failed_delivery_is_retried_until_durable_acknowledgement(self):
        store = DurableMonitorStore(self.path, self.monitor, missing_timeout_seconds=1)
        now = 1_800_000_000
        self._partial_operation(store, "op-retry-containment", now)
        calls = []

        def flaky_delivery(status):
            calls.append(status["operation_id"])
            return "DELIVERY_FAILED" if len(calls) == 1 else "APPLIED"

        sweeper = TimeoutSweeper(store, flaky_delivery, interval_seconds=1)
        first = sweeper.run_once(now=now + 1)
        self.assertEqual(first["expired"], ["op-retry-containment"])
        failed = store.containment_status("op-retry-containment")
        self.assertEqual(failed["attempts"], 1)
        self.assertEqual(failed["last_result"], "DELIVERY_FAILED")
        self.assertIsNone(failed["delivered_at"])

        restarted = DurableMonitorStore(
            self.path, DiscrepancyMonitor(KEYS, max_age_seconds=30), 1
        )
        second = TimeoutSweeper(restarted, flaky_delivery, interval_seconds=1)
        result = second.run_once(now=now + 2)
        self.assertEqual(result["expired"], [])
        self.assertEqual(result["containment_attempts"][0]["result"], "APPLIED")
        delivered = restarted.containment_status("op-retry-containment")
        self.assertEqual(delivered["attempts"], 2)
        self.assertEqual(delivered["last_result"], "APPLIED")
        self.assertEqual(delivered["delivered_at"], now + 2)
        self.assertEqual(calls, ["op-retry-containment", "op-retry-containment"])

    def test_acknowledged_delivery_is_not_retried(self):
        store = DurableMonitorStore(self.path, self.monitor, missing_timeout_seconds=1)
        now = 1_800_000_000
        self._partial_operation(store, "op-delivered-once", now)
        calls = []
        sweeper = TimeoutSweeper(
            store, lambda status: calls.append(status) or "APPLIED", interval_seconds=1
        )
        sweeper.run_once(now=now + 1)
        sweeper.run_once(now=now + 2)
        self.assertEqual(len(calls), 1)


    def test_experience_outbox_retries_after_restart_until_validator_acknowledges(self):
        store = DurableMonitorStore(self.path, self.monitor, missing_timeout_seconds=5)
        now = 1_800_000_000
        for source in ("agent", "pep", "resource"):
            event_type, outcome = DiscrepancyMonitor.REQUIRED[source]
            event = issue_evidence(
                KEYS[source], source=source, event_type=event_type,
                operation_id="op-experience-outbox", request_digest=REQUEST_DIGEST,
                outcome=outcome, observed_at=now,
            )
            store.ingest(event, REQUEST_DIGEST, now=now)

        calls = []
        def flaky_validator(status, event):
            calls.append((status["state"], event.source, event.observed_at))
            return "PENDING_RETRY" if len(calls) == 1 else "VALIDATED"

        first = TimeoutSweeper(
            store, lambda status: "NOT_REQUIRED", interval_seconds=1,
            on_experience=flaky_validator,
        ).run_once(now=now + 1)
        self.assertEqual(first["experience_validation_attempts"][0]["result"], "PENDING_RETRY")
        self.assertEqual(store.pending_experience_validations()[0]["attempts"], 1)

        restarted = DurableMonitorStore(
            self.path, DiscrepancyMonitor(KEYS, max_age_seconds=30), 5
        )
        second = TimeoutSweeper(
            restarted, lambda status: "NOT_REQUIRED", interval_seconds=1,
            on_experience=flaky_validator,
        ).run_once(now=now + 2)
        self.assertEqual(second["experience_validation_attempts"][0]["result"], "VALIDATED")
        self.assertEqual(restarted.pending_experience_validations(), [])
        self.assertEqual(calls, [
            ("CONSISTENT", "resource", now),
            ("CONSISTENT", "resource", now),
        ])


if __name__ == "__main__":
    unittest.main()
