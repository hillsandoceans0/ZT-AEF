import base64
import os
import tempfile
import unittest
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "network_isolation"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from quarantine_signing import sign_quarantine_command
from resource_quarantine import ResourceQuarantine

PRIVATE = bytes([66]) * 32
UNTRUSTED_PRIVATE = bytes([67]) * 32
PUBLIC = Ed25519PrivateKey.from_private_bytes(PRIVATE).public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw)
NOW = 1_800_000_000


def command(operation_id="op-quarantine", reason="MISSING_PEP_EVIDENCE",
            issued_at=NOW, private_key=PRIVATE):
    payload = {"operation_id": operation_id, "reason": reason, "issued_at": issued_at}
    return {"payload": payload,
            "signature": sign_quarantine_command(private_key, payload)}


class ResourceQuarantineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.temp.name, "resource-state.sqlite3")
        self.quarantine = ResourceQuarantine(self.path, PUBLIC)

    def tearDown(self):
        self.temp.cleanup()

    def test_resource_starts_unquarantined(self):
        self.assertEqual(self.quarantine.status(), {"active": False})

    def test_valid_command_persistently_latches_resource(self):
        status = self.quarantine.apply(command(), NOW)
        self.assertTrue(status["active"])
        self.assertEqual(status["operation_id"], "op-quarantine")
        restarted = ResourceQuarantine(self.path, PUBLIC)
        self.assertTrue(restarted.status()["active"])

    def test_forged_signature_is_rejected(self):
        bad = command()
        bad["signature"] = base64.b64encode(b"0" * 64).decode()
        with self.assertRaisesRegex(PermissionError, "signature invalid"):
            self.quarantine.apply(bad, NOW)
        self.assertFalse(self.quarantine.status()["active"])

    def test_command_from_untrusted_signer_is_rejected(self):
        with self.assertRaisesRegex(PermissionError, "signature invalid"):
            self.quarantine.apply(command(private_key=UNTRUSTED_PRIVATE), NOW)

    def test_payload_tampering_after_signing_is_rejected(self):
        tampered = command()
        tampered["payload"]["reason"] = "ATTACKER_CONTROLLED"
        with self.assertRaisesRegex(PermissionError, "signature invalid"):
            self.quarantine.apply(tampered, NOW)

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
        restarted = ResourceQuarantine(self.path, PUBLIC)
        replay = restarted.apply_write("op-write-1", "digest-1", {"value": 7}, NOW + 1)
        self.assertEqual(replay["status"], "REPLAY_REJECTED")
        self.assertEqual(restarted.write_count(), 1)

    def test_quarantine_and_resource_effect_share_atomic_store(self):
        self.quarantine.apply(command(), NOW)
        result = self.quarantine.apply_write(
            "op-write-blocked", "digest-x", {"value": 9}, NOW + 1)
        self.assertEqual(result["status"], "QUARANTINED")
        self.assertEqual(self.quarantine.write_count(), 0)

    def test_distinct_operations_commit_once_each(self):
        self.assertEqual(self.quarantine.apply_write(
            "op-a", "d-a", {"n": 1}, NOW)["status"], "COMMITTED")
        self.assertEqual(self.quarantine.apply_write(
            "op-b", "d-b", {"n": 2}, NOW)["status"], "COMMITTED")
        self.assertEqual(self.quarantine.write_count(), 2)

    def test_concurrent_resource_instances_accept_one_replay_winner(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        instances = [ResourceQuarantine(self.path, PUBLIC) for _ in range(12)]
        barrier = Barrier(len(instances))

        def attempt(instance):
            barrier.wait()
            return instance.apply_write(
                "one-shared-operation", "one-digest", {"value": "same"}, NOW
            )["status"]

        with ThreadPoolExecutor(max_workers=len(instances)) as pool:
            outcomes = list(pool.map(attempt, instances))

        self.assertEqual(outcomes.count("COMMITTED"), 1)
        self.assertEqual(outcomes.count("REPLAY_REJECTED"), len(instances) - 1)
        self.assertEqual(self.quarantine.write_count(), 1)


if __name__ == "__main__":
    unittest.main()
