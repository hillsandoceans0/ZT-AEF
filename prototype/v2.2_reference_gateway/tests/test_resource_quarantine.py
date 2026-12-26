import os
import tempfile
import unittest
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "network_isolation"))
from resource_quarantine import ResourceQuarantine, sign_quarantine_command

KEY = b"monitor-resource-control-test-key"
NOW = 1_800_000_000


def command(operation_id="op-quarantine", reason="MISSING_PEP_EVIDENCE", issued_at=NOW):
    payload = {"operation_id": operation_id, "reason": reason, "issued_at": issued_at}
    return {"payload": payload, "signature": sign_quarantine_command(KEY, payload)}


class ResourceQuarantineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "resource-state.sqlite3")
        self.quarantine = ResourceQuarantine(self.path, KEY)

    def tearDown(self):
        self.temp.cleanup()

    def test_resource_starts_unquarantined(self):
        self.assertEqual(self.quarantine.status(), {"active": False})

    def test_valid_command_persistently_latches_resource(self):
        status = self.quarantine.apply(command(), NOW)
        self.assertTrue(status["active"])
        self.assertEqual(status["operation_id"], "op-quarantine")
        restarted = ResourceQuarantine(self.path, KEY)
        self.assertTrue(restarted.status()["active"])

    def test_forged_command_is_rejected(self):
        bad = command()
        bad["signature"] = "0" * 64
        with self.assertRaisesRegex(PermissionError, "signature invalid"):
            self.quarantine.apply(bad, NOW)
        self.assertFalse(self.quarantine.status()["active"])

    def test_expired_command_is_rejected(self):
        with self.assertRaisesRegex(PermissionError, "expired"):
            self.quarantine.apply(command(issued_at=NOW - 61), NOW)

    def test_future_command_is_rejected(self):
        with self.assertRaisesRegex(PermissionError, "future"):
            self.quarantine.apply(command(issued_at=NOW + 1), NOW)

    def test_malformed_command_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "missing required"):
            self.quarantine.apply({"payload": {}, "signature": "x"}, NOW)


    def test_resource_write_is_durable_and_replay_safe_after_restart(self):
        first = self.quarantine.apply_write("op-write-1", "digest-1", {"value": 7}, NOW)
        self.assertEqual(first["status"], "COMMITTED")
        restarted = ResourceQuarantine(self.path, KEY)
        replay = restarted.apply_write("op-write-1", "digest-1", {"value": 7}, NOW + 1)
        self.assertEqual(replay["status"], "REPLAY_REJECTED")
        self.assertEqual(restarted.write_count(), 1)

    def test_quarantine_and_resource_effect_share_atomic_store(self):
        self.quarantine.apply(command(), NOW)
        result = self.quarantine.apply_write("op-write-blocked", "digest-x", {"value": 9}, NOW + 1)
        self.assertEqual(result["status"], "QUARANTINED")
        self.assertEqual(self.quarantine.write_count(), 0)

    def test_distinct_operations_commit_once_each(self):
        self.assertEqual(self.quarantine.apply_write("op-a", "d-a", {"n": 1}, NOW)["status"], "COMMITTED")
        self.assertEqual(self.quarantine.apply_write("op-b", "d-b", {"n": 2}, NOW)["status"], "COMMITTED")
        self.assertEqual(self.quarantine.write_count(), 2)


if __name__ == "__main__":
    unittest.main()
