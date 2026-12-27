import base64
import tempfile
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from metacognitive_runtime import MetacognitiveEngine
from runtime_integrity_evidence import (
    RuntimeIntegrityEvidenceVerifier, SQLiteRuntimeIntegrityReplayGuard, canonical,
)


def snapshot():
    return {
        "identity": "test-agent", "observed_at": 1000,
        "goal_digest": "goal-1", "capability_claims": ["test_execution"],
        "confidence": 0.9, "uncertainty": 0.1,
        "limitations": ["cannot deploy production"], "anomalies": [],
        "integrity_state": "HEALTHY", "experience_refs": [],
    }


def experience(outcome="FAILED"):
    return {
        "event_id": "event-1", "agent_id": "test-agent",
        "operation_id": "op-1", "request_digest": "a" * 64,
        "outcome": outcome, "observed_at": 1001,
        "validator_id": "validator-1", "evidence_digest": "b" * 64,
    }


class MetacognitiveRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.integrity_key = Ed25519PrivateKey.generate()
        public = self.integrity_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.integrity_verifier = RuntimeIntegrityEvidenceVerifier(
            {"attestation-service": public}, expected_agent_id="test-agent",
            replay_guard=SQLiteRuntimeIntegrityReplayGuard(
                self.tempdir.name + "/runtime-integrity.sqlite3"
            ),
            max_age_seconds=30, clock=lambda: 1001,
        )
        self.engine = MetacognitiveEngine(
            runtime_integrity_verifier=self.integrity_verifier
        )

    def tearDown(self):
        self.tempdir.cleanup()

    def integrity(self, state="HEALTHY", *, observed_at=1001, sequence=1):
        payload = {
            "agent_id": "test-agent", "verifier_id": "attestation-service",
            "event_id": f"integrity-{sequence}", "observed_at": observed_at,
            "sequence_number": sequence, "integrity_state": state,
            "measurement_digest": "sha256:approved-image",
            "hardware_root_id": "tpm-root-1",
            "attestation_key_fingerprint": "ak-fingerprint",
        }
        signature = self.integrity_key.sign(canonical(payload))
        return {"payload": payload,
                "signature": base64.b64encode(signature).decode("ascii")}

    def test_unvalidated_or_absent_observation_does_not_change_belief(self):
        result = self.engine.assess(
            snapshot(), predictions=({"operation_id": "op-1",
                                     "expected_outcome": "SUCCEEDED"},),
            runtime_integrity_envelope=self.integrity())
        self.assertEqual(result.contradictions, ())
        self.assertEqual(result.proposed_snapshot["confidence"], 0.9)

    def test_validated_failure_contradicts_prediction_but_does_not_delete_capability(self):
        result = self.engine.assess(
            snapshot(),
            predictions=({"operation_id": "op-1",
                          "expected_outcome": "SUCCEEDED",
                          "capability_claim": "test_execution"},),
            validated_experiences=(experience(),),
            runtime_integrity_envelope=self.integrity(),
        )
        codes = {item.code for item in result.contradictions}
        self.assertIn("PREDICTION_OUTCOME_CONTRADICTED", codes)
        self.assertIn("CAPABILITY_RELIABILITY_CONTRADICTED", codes)
        self.assertEqual(result.proposed_snapshot["capability_claims"], ["test_execution"])
        self.assertEqual(result.proposed_snapshot["confidence"], 0.8)
        self.assertEqual(result.proposed_snapshot["uncertainty"], 0.2)
        self.assertEqual(result.proposed_snapshot["experience_refs"], ["event-1"])
        self.assertEqual(result.proposed_snapshot["integrity_state"], "DEGRADED")

    def test_previously_consumed_experience_is_not_learned_twice(self):
        first = self.engine.assess(
            snapshot(),
            predictions=({"operation_id": "op-1", "expected_outcome": "SUCCEEDED"},),
            validated_experiences=(experience(),),
            runtime_integrity_envelope=self.integrity(sequence=1),
        )
        second = self.engine.assess(
            first.proposed_snapshot,
            predictions=({"operation_id": "op-1", "expected_outcome": "SUCCEEDED"},),
            validated_experiences=(experience(),),
            runtime_integrity_envelope=self.integrity(sequence=2),
        )
        self.assertEqual(second.contradictions, ())
        self.assertEqual(second.proposed_snapshot["confidence"], 0.85)

    def test_independent_runtime_compromise_is_critical(self):
        result = self.engine.assess(
            snapshot(), runtime_integrity_envelope=self.integrity("COMPROMISED"))
        self.assertEqual(result.proposed_snapshot["integrity_state"], "COMPROMISED")
        self.assertEqual(result.contradictions[0].severity, "CRITICAL")

    def test_unverified_runtime_integrity_cannot_be_ignored(self):
        result = self.engine.assess(
            snapshot(), runtime_integrity_envelope={"payload": self.integrity()["payload"], "signature": "invalid"})
        self.assertEqual(result.proposed_snapshot["integrity_state"], "UNKNOWN")
        self.assertEqual(result.contradictions[0].code,
                         "INDEPENDENT_RUNTIME_INTEGRITY_UNVERIFIED")

    def test_caller_supplied_integrity_mapping_is_not_accepted_as_proof(self):
        unconfigured = MetacognitiveEngine()
        result = unconfigured.assess(
            snapshot(),
            runtime_integrity_envelope={
                "verified": True, "compromised": False,
                "integrity_state": "HEALTHY",
            },
        )
        self.assertEqual(result.proposed_snapshot["integrity_state"], "UNKNOWN")
        self.assertEqual(
            result.contradictions[0].code,
            "INDEPENDENT_RUNTIME_INTEGRITY_UNVERIFIED",
        )

    def test_missing_runtime_integrity_is_unknown_not_healthy(self):
        result = self.engine.assess(snapshot())
        self.assertEqual(result.proposed_snapshot["integrity_state"], "UNKNOWN")
        self.assertEqual(result.contradictions[0].code,
                         "INDEPENDENT_RUNTIME_INTEGRITY_MISSING")

    def test_repeated_missing_integrity_evidence_does_not_compound_learning(self):
        first = self.engine.assess(snapshot())
        second = self.engine.assess(first.proposed_snapshot)
        self.assertEqual(first.proposed_snapshot["confidence"], 0.85)
        self.assertEqual(second.proposed_snapshot["confidence"], 0.85)
        self.assertAlmostEqual(second.proposed_snapshot["uncertainty"], 0.15)

    def test_fresh_verified_runtime_can_resolve_unknown_state(self):
        unknown = self.engine.assess(snapshot()).proposed_snapshot
        result = self.engine.assess(
            unknown, runtime_integrity_envelope=self.integrity())
        self.assertEqual(result.proposed_snapshot["integrity_state"], "HEALTHY")
        self.assertNotIn("INDEPENDENT_RUNTIME_INTEGRITY_MISSING",
                         result.proposed_snapshot["anomalies"])

    def test_experience_without_validator_provenance_is_rejected(self):
        bad = {k: v for k, v in experience().items() if k != "validator_id"}
        with self.assertRaisesRegex(ValueError, "PROVENANCE_MISSING"):
            self.engine.assess(snapshot(), validated_experiences=(bad,))

    def test_duplicate_operation_evidence_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "DUPLICATE_VALIDATED_OPERATION"):
            self.engine.assess(snapshot(), validated_experiences=(
                experience(), {**experience(), "event_id": "event-2"}))

    def test_capability_claims_are_never_expanded_by_learning(self):
        result = self.engine.assess(snapshot(), validated_experiences=(experience("SUCCEEDED"),),
                                    runtime_integrity_envelope=self.integrity())
        self.assertEqual(result.proposed_snapshot["capability_claims"], ["test_execution"])


if __name__ == "__main__":
    unittest.main()
