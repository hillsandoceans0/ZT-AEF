import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "network_isolation"))
from monitor_dispatch_gate import (
    MonitorDispatchDenied,
    assert_dispatchable_monitor_state,
)


class MonitorDispatchGateTests(unittest.TestCase):
    def test_matching_agent_and_pep_waiting_for_sink_is_dispatchable(self):
        self.assertTrue(assert_dispatchable_monitor_state({
            "state": "WAITING_FOR_EVIDENCE",
            "quarantined": False,
            "received_sources": ["agent", "pep"],
        }))

    def test_missing_agent_evidence_fails_closed(self):
        with self.assertRaisesRegex(MonitorDispatchDenied, "AGENT_AND_PEP"):
            assert_dispatchable_monitor_state({
                "state": "WAITING_FOR_EVIDENCE",
                "quarantined": False,
                "received_sources": ["pep"],
            })

    def test_digest_disagreement_fails_closed(self):
        with self.assertRaisesRegex(MonitorDispatchDenied, "NOT_DISPATCHABLE"):
            assert_dispatchable_monitor_state({
                "state": "DISCREPANCY",
                "quarantined": True,
                "received_sources": ["agent", "pep"],
            })

    def test_quarantine_or_unknown_state_fails_closed(self):
        with self.assertRaisesRegex(MonitorDispatchDenied, "QUARANTINE"):
            assert_dispatchable_monitor_state({
                "state": "WAITING_FOR_EVIDENCE",
                "quarantined": None,
                "received_sources": ["agent", "pep"],
            })

    def test_consistent_state_before_sink_receipt_is_not_accepted(self):
        with self.assertRaisesRegex(MonitorDispatchDenied, "NOT_DISPATCHABLE"):
            assert_dispatchable_monitor_state({
                "state": "CONSISTENT",
                "quarantined": False,
                "received_sources": ["agent", "pep", "resource"],
            })

    def test_duplicate_sources_fail_closed(self):
        with self.assertRaisesRegex(MonitorDispatchDenied, "DUPLICATE"):
            assert_dispatchable_monitor_state({
                "state": "WAITING_FOR_EVIDENCE",
                "quarantined": False,
                "received_sources": ["agent", "pep", "pep"],
            })


if __name__ == "__main__":
    unittest.main()
