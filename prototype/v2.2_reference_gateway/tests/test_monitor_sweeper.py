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

    def test_sweeper_detects_suppressed_events_without_another_request(self):
        timeout = 1
        store = DurableMonitorStore(self.path, self.monitor, missing_timeout_seconds=timeout)
        started_at = int(time.time())
        event = issue_evidence(
            KEYS["agent"], source="agent", event_type="INTENT",
            operation_id="op-suppressed-telemetry",
            request_digest=REQUEST_DIGEST, outcome="PROPOSED",
            observed_at=started_at,
        )
        store.ingest(event, REQUEST_DIGEST, now=started_at)

        contained = threading.Event()
        callback_results = []

        def on_finding(status):
            callback_results.append(status)
            contained.set()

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
        self.assertEqual(
            callback_results[0]["reason"],
            "MISSING_PEP_AND_RESOURCE_EVIDENCE",
        )
        self.assertTrue(callback_results[0]["quarantined"])
        self.assertLess(elapsed, 2.0)

    def test_deterministic_sweep_invokes_containment_callback(self):
        store = DurableMonitorStore(self.path, self.monitor, missing_timeout_seconds=5)
        now = 1_800_000_000
        event = issue_evidence(
            KEYS["agent"], source="agent", event_type="INTENT",
            operation_id="op-deterministic-sweep",
            request_digest=REQUEST_DIGEST, outcome="PROPOSED",
            observed_at=now,
        )
        store.ingest(event, REQUEST_DIGEST, now=now)
        seen = []
        sweeper = TimeoutSweeper(store, seen.append, interval_seconds=1)
        expired = sweeper.run_once(now=now + 5)
        self.assertEqual(expired, ["op-deterministic-sweep"])
        self.assertEqual(seen[0]["state"], "DISCREPANCY")
        self.assertTrue(seen[0]["quarantined"])


if __name__ == "__main__":
    unittest.main()
