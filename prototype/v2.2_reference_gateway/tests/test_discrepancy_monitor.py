import unittest
from discrepancy_monitor import DiscrepancyMonitor, issue_evidence, digest, resource_receipt_to_evidence, canonical

KEYS = {"agent": b"agent-test-key", "pep": b"pep-test-key",
        "resource": b"resource-test-key"}
NOW = 1_800_000_000
REQUEST = {"action": "write", "resource": "db-1", "parameters": {"value": 7}}
D = digest(REQUEST)


def triplet():
    return (
        issue_evidence(KEYS["agent"], source="agent", event_type="INTENT",
                       operation_id="op-1", request_digest=D, outcome="PROPOSED", observed_at=NOW),
        issue_evidence(KEYS["pep"], source="pep", event_type="AUTHORIZATION",
                       operation_id="op-1", request_digest=D, outcome="ALLOW", observed_at=NOW),
        issue_evidence(KEYS["resource"], source="resource", event_type="EFFECT",
                       operation_id="op-1", request_digest=D, outcome="SUCCEEDED", observed_at=NOW),
    )


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.monitor = DiscrepancyMonitor(KEYS)
        self.events = triplet()

    def test_consistent_independent_evidence_has_no_finding(self):
        self.assertIsNone(self.monitor.evaluate("op-1", D, self.events, NOW))
        self.assertNotIn("op-1", self.monitor.quarantined_scopes)

    def test_effect_without_pep_authorization_quarantines(self):
        finding = self.monitor.evaluate("op-1", D, (self.events[0], self.events[2]), NOW)
        self.assertEqual(finding.reason, "MISSING_PEP_EVIDENCE")
        self.assertIn("op-1", self.monitor.quarantined_scopes)

    def test_sensor_or_request_substitution_disagreement_detected(self):
        bad = issue_evidence(KEYS["resource"], source="resource", event_type="EFFECT",
                             operation_id="op-1", request_digest="0" * 64,
                             outcome="SUCCEEDED", observed_at=NOW)
        finding = self.monitor.evaluate("op-1", D, (self.events[0], self.events[1], bad), NOW)
        self.assertEqual(finding.reason, "REQUEST_DIGEST_DISAGREEMENT")

    def test_tampered_sensor_evidence_detected(self):
        from dataclasses import replace
        bad = replace(self.events[2], outcome="FAILED")
        finding = self.monitor.evaluate("op-1", D, (self.events[0], self.events[1], bad), NOW)
        self.assertEqual(finding.reason, "UNTRUSTED_OR_TAMPERED_EVIDENCE")

    def test_resource_reports_effect_without_matching_authorization_state(self):
        bad = issue_evidence(KEYS["pep"], source="pep", event_type="AUTHORIZATION",
                             operation_id="op-1", request_digest=D, outcome="DENY", observed_at=NOW)
        finding = self.monitor.evaluate("op-1", D, (self.events[0], bad, self.events[2]), NOW)
        self.assertEqual(finding.reason, "UNEXPECTED_PEP_STATE")

    def test_stale_telemetry_detected(self):
        stale = issue_evidence(KEYS["resource"], source="resource", event_type="EFFECT",
                               operation_id="op-1", request_digest=D, outcome="SUCCEEDED",
                               observed_at=NOW - 60)
        finding = self.monitor.evaluate("op-1", D, (self.events[0], self.events[1], stale), NOW)
        self.assertEqual(finding.reason, "STALE_OR_FUTURE_EVIDENCE")

    def test_duplicate_sources_are_ambiguous(self):
        finding = self.monitor.evaluate("op-1", D, self.events + (self.events[2],), NOW)
        self.assertEqual(finding.reason, "DUPLICATE_SOURCE_EVIDENCE")

    def test_quarantine_cannot_be_cleared_without_independent_reconciliation(self):
        self.monitor.evaluate("op-1", D, (self.events[0],), NOW)
        with self.assertRaises(PermissionError):
            self.monitor.clear_quarantine("op-1", independently_reconciled=False)
        self.monitor.clear_quarantine("op-1", independently_reconciled=True)
        self.assertNotIn("op-1", self.monitor.quarantined_scopes)


    def test_valid_resource_receipt_converts_to_monitor_evidence(self):
        import hashlib, hmac
        payload = {"source":"protected-resource","operation_id":"op-1",
                   "request_digest":D,"outcome":"SUCCEEDED",
                   "resource_sequence":4,"observed_at":NOW}
        receipt_key = b"resource-receipt-key"
        signature = hmac.new(receipt_key, canonical(payload), hashlib.sha256).hexdigest()
        evidence = resource_receipt_to_evidence({"payload":payload,"signature":signature}, receipt_key)
        self.assertEqual((evidence.source,evidence.event_type,evidence.operation_id),
                         ("resource","EFFECT","op-1"))
        self.assertEqual(evidence.request_digest,D)

    def test_tampered_resource_receipt_is_rejected(self):
        import hashlib, hmac
        payload = {"source":"protected-resource","operation_id":"op-1",
                   "request_digest":D,"outcome":"SUCCEEDED","observed_at":NOW}
        key = b"resource-receipt-key"
        signature = hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()
        payload["outcome"] = "FAILED"
        with self.assertRaisesRegex(ValueError, "signature invalid"):
            resource_receipt_to_evidence({"payload":payload,"signature":signature}, key)


if __name__ == "__main__":
    unittest.main()
