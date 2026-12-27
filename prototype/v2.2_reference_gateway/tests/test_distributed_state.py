import base64
import concurrent.futures
import os
import sys
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "network_isolation"))

from distributed_state import (
    PostgresHumanApprovalStore, PostgresIdentityRegistry, PostgresResourceQuarantine,
    PostgresSequence, PostgresDurableMonitorStore, PostgresTelemetryAttestationVerifier,
    PostgresRuntimeAttestationStore,
)
from production_identity import IdentityBoundaryError
from quarantine_signing import sign_quarantine_command
from discrepancy_monitor import DiscrepancyMonitor, issue_evidence
from telemetry_attestation import sign_challenge_request, sign_attested_event
from postgres_self_model_store import (ExperienceValidationError, ExperienceVerifier, PostgresSelfModelStore, SelfModelConflict, SelfModelStoreError)
from production_identity import canonical
from runtime_integrity_evidence import (
    PostgresRuntimeIntegrityReplayGuard, RuntimeIntegrityEvidenceError,
)

DSN = os.environ.get("ZT_AEF_TEST_DATABASE_URL")


@unittest.skipUnless(DSN, "set ZT_AEF_TEST_DATABASE_URL to run PostgreSQL integration tests")
class PostgresBackendsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.dsn = DSN
        cls.registry = PostgresIdentityRegistry(DSN)
        cls.approvals = PostgresHumanApprovalStore(DSN)
        cls.resource_key = Ed25519PrivateKey.generate()
        cls.resource_public = cls.resource_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        cls.resource = PostgresResourceQuarantine(DSN, cls.resource_public)
        cls.sequence = PostgresSequence(DSN, 'schema-init')
        cls.monitor_keys = {"agent": b"a"*32, "pep": b"p"*32, "resource": b"r"*32}
        cls.monitor = DiscrepancyMonitor(cls.monitor_keys)
        cls.monitor_store = PostgresDurableMonitorStore(DSN, cls.monitor, 5)
        cls.telemetry_key = Ed25519PrivateKey.generate()
        cls.telemetry = PostgresTelemetryAttestationVerifier(
            DSN, {"agent": cls.telemetry_key.public_key()},
            max_age_seconds=30, challenge_ttl_seconds=30,
            challenge_request_max_age_seconds=30, challenge_rate_limit=2,
        )
        cls.runtime_store = PostgresRuntimeAttestationStore(DSN, challenge_ttl_seconds=30)
        cls.integrity_replay_guard = PostgresRuntimeIntegrityReplayGuard(DSN)
        cls.experience_key = Ed25519PrivateKey.generate()
        cls.experience_public = cls.experience_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        cls.self_models = PostgresSelfModelStore(DSN, ExperienceVerifier(
            {"validator-1": cls.experience_public}, max_age_seconds=300))

    def setUp(self):
        import psycopg
        with psycopg.connect(self.dsn) as db:
            db.execute("TRUNCATE ztaef_human_approval_audit,ztaef_human_approvals CASCADE")
            db.execute("TRUNCATE ztaef_identity_audit,ztaef_identity_key_history,ztaef_auth_token_uses,ztaef_enrollments CASCADE")
            db.execute("TRUNCATE ztaef_resource_writes,ztaef_quarantine_latch CASCADE")
            db.execute("INSERT INTO ztaef_quarantine_latch VALUES(1,FALSE,'','',0,'')")
            db.execute("DELETE FROM ztaef_audit_heads")
            db.execute("TRUNCATE ztaef_source_sequences CASCADE")
            db.execute("TRUNCATE ztaef_monitor_evidence,ztaef_monitor_quarantine,ztaef_monitor_containment_outbox,ztaef_monitor_experience_outbox,ztaef_monitor_operations CASCADE")
            db.execute("TRUNCATE ztaef_telemetry_challenges,ztaef_telemetry_sequences,ztaef_challenge_request_nonces,ztaef_challenge_rate CASCADE")
            db.execute("TRUNCATE ztaef_runtime_challenges,ztaef_runtime_sequences CASCADE")
            db.execute("TRUNCATE ztaef_runtime_integrity_events,ztaef_runtime_integrity_highwater CASCADE")
            db.execute("TRUNCATE ztaef_agent_experience,ztaef_self_model_history,ztaef_self_model_current,ztaef_self_model_audit CASCADE")

    def test_identity_enrollment_rotation_revocation_and_token_replay(self):
        public = b"i" * 32
        self.registry.enroll(
            issuer="https://idp.example", subject="sub-1", approver_id="alice",
            role="BOARD", key_id="alice-v1", kms_key_id="alias/alice-v1",
            public_key_b64=base64.b64encode(public).decode(),
            valid_from=100, valid_until=1000, now=150,
            authorized_by=["admin-a", "admin-b"],
        )
        self.assertEqual(self.registry.get_active("https://idp.example", "sub-1", now=151)["key_id"], "alice-v1")
        self.registry.consume_auth_token(
            issuer="https://idp.example", token_id="jti-1",
            request_digest="a" * 64, now=151,
        )
        with self.assertRaisesRegex(IdentityBoundaryError, "TOKEN_REPLAYED"):
            self.registry.consume_auth_token(
                issuer="https://idp.example", token_id="jti-1",
                request_digest="a" * 64, now=152,
            )
        rotated = b"r" * 32
        self.registry.rotate_key(
            issuer="https://idp.example", subject="sub-1",
            key_id="alice-v2", kms_key_id="alias/alice-v2",
            public_key_b64=base64.b64encode(rotated).decode(),
            valid_from=200, valid_until=1200, now=200,
        )
        self.assertEqual(self.registry.get_active("https://idp.example", "sub-1", now=201)["key_id"], "alice-v2")
        self.assertEqual(self.registry.key_history("https://idp.example", "sub-1")[0]["old_key_id"], "alice-v1")
        self.registry.revoke(
            issuer="https://idp.example", subject="sub-1",
            actor="admin", reason="rotation test", now=202,
        )
        with self.assertRaisesRegex(IdentityBoundaryError, "REVOKED"):
            self.registry.get_active("https://idp.example", "sub-1", now=203)
        self.assertTrue(self.registry.verify_audit_chain())

    def test_human_approvals_are_durable_immutable_and_one_use(self):
        envelope = {
            "approver_id": "alice", "request_digest": "b" * 64,
            "expires_at": 300, "signature": "signature-v1",
        }
        self.approvals.add(envelope, now=150)
        self.assertEqual(self.approvals.pending("b" * 64), [envelope])
        with self.assertRaisesRegex(IdentityBoundaryError, "ALREADY_RECORDED"):
            self.approvals.add({**envelope, "signature": "tampered"}, now=151)
        self.approvals.consume("b" * 64, ["alice"], now=160)
        self.assertEqual(self.approvals.pending("b" * 64), [])
        replacement = {**envelope, "expires_at": 400, "signature": "signature-v2"}
        self.approvals.add(replacement, now=161)
        self.assertEqual(self.approvals.pending("b" * 64), [replacement])
        self.assertTrue(self.approvals.verify_audit_chain())

    def test_resource_effect_and_quarantine_share_postgres_lock(self):
        body = {"value": 7}
        self.assertEqual(self.resource.apply_write("op-1", "d" * 64, body, 200)["status"], "COMMITTED")
        self.assertEqual(self.resource.apply_write("op-1", "d" * 64, body, 201)["status"], "REPLAY_REJECTED")
        payload = {"operation_id": "op-alert", "reason": "DIGEST_MISMATCH", "issued_at": 202}
        command = {"payload": payload,
                   "signature": sign_quarantine_command(
                       self.resource_key.private_bytes(
                           serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption()), payload)}
        state = self.resource.apply(command, now=203)
        self.assertTrue(state["active"])
        self.assertEqual(self.resource.apply_write("op-2", "e" * 64, body, 204)["status"], "QUARANTINED")


    def test_source_sequence_is_persistent_and_concurrent_across_instances(self):
        first = PostgresSequence(self.dsn, "agent")
        self.assertEqual(first.next(), 1)
        restarted = PostgresSequence(self.dsn, "agent")
        self.assertEqual(restarted.next(), 2)
        instances = [PostgresSequence(self.dsn, "pep") for _ in range(16)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            values = list(pool.map(lambda item: item.next(), instances))
        self.assertEqual(sorted(values), list(range(1, 17)))


    def test_monitor_correlates_three_sources_in_postgres(self):
        digest = "1" * 64
        events = [
            issue_evidence(self.monitor_keys["agent"], source="agent", event_type="INTENT",
                operation_id="monitor-op", request_digest=digest, outcome="PROPOSED", observed_at=100),
            issue_evidence(self.monitor_keys["pep"], source="pep", event_type="AUTHORIZATION",
                operation_id="monitor-op", request_digest=digest, outcome="ALLOW", observed_at=101),
            issue_evidence(self.monitor_keys["resource"], source="resource", event_type="EFFECT",
                operation_id="monitor-op", request_digest=digest, outcome="SUCCEEDED", observed_at=102),
        ]
        for event in events:
            status = self.monitor_store.ingest(event, digest, now=102)
        self.assertEqual(status["state"], "CONSISTENT")
        self.assertFalse(status["quarantined"])
        pending = self.monitor_store.pending_experience_validations()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["event"].source, "resource")
        self.assertEqual(pending[0]["event"].observed_at, 102)
        self.monitor_store.record_experience_validation_attempt("monitor-op", "PENDING_RETRY", now=103)
        restarted = PostgresDurableMonitorStore(self.dsn, self.monitor, 5)
        self.assertEqual(len(restarted.pending_experience_validations()), 1)
        restarted.record_experience_validation_attempt("monitor-op", "VALIDATED", now=104)
        self.assertEqual(restarted.pending_experience_validations(), [])

    def test_monitor_timeout_and_containment_outbox_survive_store_restart(self):
        digest = "2" * 64
        event = issue_evidence(self.monitor_keys["agent"], source="agent", event_type="INTENT",
            operation_id="missing-op", request_digest=digest, outcome="PROPOSED", observed_at=100)
        self.monitor_store.ingest(event, digest, now=100)
        self.assertEqual(self.monitor_store.sweep_timeouts(now=106), ["missing-op"])
        status = self.monitor_store.status("missing-op")
        self.assertEqual(status["reason"], "MISSING_PEP_AND_RESOURCE_EVIDENCE")
        failed = self.monitor_store.record_containment_attempt("missing-op", "DELIVERY_FAILED", now=107)
        self.assertEqual(failed["attempts"], 1)
        applied = self.monitor_store.record_containment_attempt("missing-op", "APPLIED", now=108)
        self.assertEqual(applied["attempts"], 2)
        restarted = PostgresDurableMonitorStore(self.dsn, self.monitor, 5)
        self.assertIsNotNone(restarted.containment_status("missing-op")["delivered_at"])

    def test_postgres_experience_outbox_claims_are_exclusive_and_dead_letter(self):
        request_digest = "e" * 64
        operation_id = "experience-outbox-claim"
        events = [
            issue_evidence(self.monitor_keys["agent"], source="agent",
                event_type="INTENT", operation_id=operation_id,
                request_digest=request_digest, outcome="PROPOSED", observed_at=800),
            issue_evidence(self.monitor_keys["pep"], source="pep",
                event_type="AUTHORIZATION", operation_id=operation_id,
                request_digest=request_digest, outcome="ALLOW", observed_at=801),
            issue_evidence(self.monitor_keys["resource"], source="resource",
                event_type="EFFECT", operation_id=operation_id,
                request_digest=request_digest, outcome="SUCCEEDED", observed_at=802),
        ]
        for event in events:
            status = self.monitor_store.ingest(event, request_digest, now=802)
        self.assertEqual(status["state"], "CONSISTENT")

        stores = [PostgresDurableMonitorStore(self.dsn, self.monitor, 5) for _ in range(2)]
        def claim(index):
            return stores[index].claim_experience_validations(
                f"worker-{index}", now=803, lease_seconds=5, max_attempts=2
            )
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            claimed = list(pool.map(claim, range(2)))
        self.assertEqual(sum(len(batch) for batch in claimed), 1)
        owner = next(batch[0]["lease_owner"] for batch in claimed if batch)
        unleased_ack = self.monitor_store.record_experience_validation_attempt(
            operation_id, "VALIDATED", now=803
        )
        self.assertIsNone(unleased_ack["delivered_at"])
        self.assertEqual(unleased_ack["attempts"], 0)
        failed = self.monitor_store.record_experience_validation_attempt(
            operation_id, "PENDING_RETRY", now=803, worker_id=owner, max_attempts=2
        )
        self.assertEqual(failed["attempts"], 1)
        self.assertEqual(failed["next_attempt_at"], 804)
        self.assertEqual(
            self.monitor_store.claim_experience_validations(
                "too-early", now=803, max_attempts=2
            ), []
        )
        retry = self.monitor_store.claim_experience_validations(
            "worker-retry", now=804, max_attempts=2
        )
        self.assertEqual(len(retry), 1)
        dead = self.monitor_store.record_experience_validation_attempt(
            operation_id, "PENDING_RETRY", now=804,
            worker_id="worker-retry", max_attempts=2,
        )
        self.assertEqual(dead["dead_lettered_at"], 804)
        self.assertEqual(dead["last_error"], "PENDING_RETRY")
        self.assertEqual(self.monitor_store.pending_experience_validations(), [])



    def test_postgres_challenge_authentication_and_replay_protection(self):
        key = self.telemetry_key
        request = sign_challenge_request(
            key, source="agent", operation_id="attested-op",
            issued_at=1000, request_nonce="agent-request-nonce-000001",
        )
        challenge = self.telemetry.issue_authenticated_challenge(request, now=1000)
        event = sign_attested_event(
            key, source="agent", operation_id="attested-op",
            request_digest="3" * 64, sequence_number=1,
            nonce=challenge["nonce"], observed_at=1000,
        )
        self.assertTrue(self.telemetry.verify_and_consume(event, now=1000)["accepted"])
        with self.assertRaisesRegex(ValueError, "already consumed"):
            self.telemetry.verify_and_consume(event, now=1000)
        with self.assertRaisesRegex(ValueError, "request replayed"):
            self.telemetry.issue_authenticated_challenge(request, now=1000)

    def test_postgres_challenge_rate_limit_and_sequence_rollback(self):
        key = self.telemetry_key
        first = sign_challenge_request(
            key, source="agent", operation_id="seq-op-1",
            issued_at=1100, request_nonce="agent-request-nonce-000002",
        )
        challenge = self.telemetry.issue_authenticated_challenge(first, now=1100)
        event = sign_attested_event(
            key, source="agent", operation_id="seq-op-1", request_digest="4"*64,
            sequence_number=2, nonce=challenge["nonce"], observed_at=1100,
        )
        self.telemetry.verify_and_consume(event, now=1100)
        second = sign_challenge_request(
            key, source="agent", operation_id="seq-op-2",
            issued_at=1101, request_nonce="agent-request-nonce-000003",
        )
        challenge2 = self.telemetry.issue_authenticated_challenge(second, now=1101)
        rollback = sign_attested_event(
            key, source="agent", operation_id="seq-op-2", request_digest="5"*64,
            sequence_number=1, nonce=challenge2["nonce"], observed_at=1101,
        )
        with self.assertRaisesRegex(ValueError, "sequence replay or rollback"):
            self.telemetry.verify_and_consume(rollback, now=1101)
        third = sign_challenge_request(
            key, source="agent", operation_id="seq-op-3",
            issued_at=1102, request_nonce="agent-request-nonce-000004",
        )
        with self.assertRaisesRegex(ValueError, "rate limit"):
            self.telemetry.issue_authenticated_challenge(third, now=1102)


    def test_postgres_hardware_attestation_challenge_is_one_use_and_monotonic(self):
        challenge = self.runtime_store.issue_challenge("agent", "runtime-op", 500)
        self.runtime_store.consume_challenge("agent", "runtime-op", challenge["nonce"], 1, 501)
        with self.assertRaisesRegex(Exception, "ALREADY_CONSUMED"):
            self.runtime_store.consume_challenge("agent", "runtime-op", challenge["nonce"], 2, 502)
        next_challenge = self.runtime_store.issue_challenge("agent", "runtime-op-2", 502)
        with self.assertRaisesRegex(Exception, "SEQUENCE_REPLAY_OR_ROLLBACK"):
            self.runtime_store.consume_challenge("agent", "runtime-op-2", next_challenge["nonce"], 1, 503)

    def test_postgres_runtime_integrity_replay_guard_persists_and_rejects_rollback(self):
        guard = self.integrity_replay_guard
        args = dict(verifier_id="attestor-1", agent_id="agent-1",
                    event_id="event-1", sequence_number=7,
                    evidence_digest="a" * 64, now=600)
        guard.consume(**args)
        restarted = PostgresRuntimeIntegrityReplayGuard(self.dsn)
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "REPLAY_OR_SEQUENCE_ROLLBACK"):
            restarted.consume(**args)
        lower = {**args, "event_id": "event-0", "sequence_number": 6}
        with self.assertRaisesRegex(RuntimeIntegrityEvidenceError, "REPLAY_OR_SEQUENCE_ROLLBACK"):
            restarted.consume(**lower)
        higher = {**args, "event_id": "event-8", "sequence_number": 8}
        restarted.consume(**higher)

    def test_postgres_runtime_integrity_replay_guard_is_atomic_across_workers(self):
        guards = [PostgresRuntimeIntegrityReplayGuard(self.dsn) for _ in range(12)]
        def consume(index):
            return guards[index].consume(
                verifier_id="attestor-concurrent", agent_id="agent-concurrent",
                event_id=f"concurrent-event-{index}", sequence_number=1,
                evidence_digest=f"{index:064x}", now=700,
            )
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(lambda i: self._capture_replay_result(consume, i), range(12)))
        self.assertEqual(results.count("accepted"), 1)
        self.assertEqual(results.count("rejected"), 11)

    @staticmethod
    def _capture_replay_result(callback, index):
        try:
            callback(index)
            return "accepted"
        except RuntimeIntegrityEvidenceError as exc:
            if "REPLAY_OR_SEQUENCE_ROLLBACK" not in str(exc):
                raise
            return "rejected"

    def test_concurrent_resource_instances_commit_exactly_once(self):
        instances = [PostgresResourceQuarantine(self.dsn, self.resource_public) for _ in range(12)]
        def write(instance):
            return instance.apply_write("concurrent-op", "f" * 64, {"x": 1}, 300)["status"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(write, instances))
        self.assertEqual(results.count("COMMITTED"), 1)
        self.assertEqual(results.count("REPLAY_REJECTED"), 11)


    def _signed_experience(self, *, event_id="experience-1", observed_at=200):
        payload = {"event_id":event_id,"agent_id":"agent-self-1",
            "operation_id":"operation-self-1","request_digest":"a"*64,
            "outcome":"SUCCEEDED","observed_at":observed_at,
            "validator_id":"validator-1","evidence_digest":"b"*64}
        signature=self.experience_key.sign(canonical(payload))
        return {**payload,"signature":base64.b64encode(signature).decode("ascii")}

    def _self_snapshot(self, *, refs=()):
        return {"identity":"agent-self-1","observed_at":200,"goal_digest":"goal-sha256",
            "capability_claims":["test_execution"],"confidence":0.92,"uncertainty":0.08,
            "limitations":["cannot deploy production"],"anomalies":[],
            "integrity_state":"HEALTHY","experience_refs":list(refs)}

    def test_signed_experience_is_verified_and_persisted(self):
        envelope=self._signed_experience()
        self.assertEqual(self.self_models.record_experience(envelope,now=201),"experience-1")
        self.assertEqual(self.self_models.get_experience("agent-self-1")[0]["outcome"],"SUCCEEDED")
        with self.assertRaisesRegex(ExperienceValidationError,"ALREADY_RECORDED"):
            self.self_models.record_experience(envelope,now=202)
        self.assertTrue(self.self_models.verify_audit_chain())

    def test_invalid_or_stale_experience_signature_is_rejected(self):
        envelope=self._signed_experience()
        envelope["outcome"]="FAILED"
        with self.assertRaisesRegex(ExperienceValidationError,"SIGNATURE_INVALID"):
            self.self_models.record_experience(envelope,now=201)
        stale=self._signed_experience(event_id="stale-experience",observed_at=100)
        with self.assertRaisesRegex(ExperienceValidationError,"STALE_OR_FUTURE"):
            self.self_models.record_experience(stale,now=401)

    def test_self_model_revision_history_and_experience_binding_survive_restart(self):
        event_id=self.self_models.record_experience(self._signed_experience(),now=201)
        first=self.self_models.record_snapshot("agent-self-1",self._self_snapshot(refs=[event_id]),expected_revision=0,now=202)
        self.assertEqual(first["revision"],1)
        updated=self._self_snapshot(refs=[event_id]); updated["confidence"]=0.95
        second=self.self_models.record_snapshot("agent-self-1",updated,expected_revision=1,now=203)
        self.assertEqual(second["revision"],2)
        restarted=PostgresSelfModelStore(self.dsn,ExperienceVerifier({"validator-1":self.experience_public}))
        self.assertEqual(restarted.get_current("agent-self-1")["revision"],2)
        history=restarted.get_history("agent-self-1")
        self.assertEqual([item["revision"] for item in history],[1,2])
        self.assertEqual(history[1]["previous_digest"],history[0]["snapshot_digest"])
        self.assertTrue(restarted.verify_audit_chain())

    def test_self_model_rejects_unvalidated_experience_references(self):
        with self.assertRaisesRegex(SelfModelStoreError,"UNVALIDATED_EXPERIENCE"):
            self.self_models.record_snapshot("agent-self-1",self._self_snapshot(refs=["not-validated"]),expected_revision=0,now=202)

    def test_self_model_optimistic_revision_prevents_lost_update(self):
        self.self_models.record_snapshot("agent-self-1",self._self_snapshot(),expected_revision=0,now=202)
        with self.assertRaisesRegex(SelfModelConflict,"REVISION_CONFLICT"):
            self.self_models.record_snapshot("agent-self-1",self._self_snapshot(),expected_revision=0,now=203)

    def test_self_model_cannot_smuggle_authority_fields_or_future_time(self):
        invalid=self._self_snapshot(); invalid["permissions"]=["deploy"]
        with self.assertRaisesRegex(SelfModelStoreError,"FIELDS_INVALID"):
            self.self_models.record_snapshot("agent-self-1",invalid,expected_revision=0,now=202)
        future=self._self_snapshot(); future["observed_at"]=203
        with self.assertRaisesRegex(SelfModelStoreError,"TIMESTAMP_INVALID"):
            self.self_models.record_snapshot("agent-self-1",future,expected_revision=0,now=202)


if __name__ == "__main__":
    unittest.main()
