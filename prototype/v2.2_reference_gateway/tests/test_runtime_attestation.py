import sys
import tempfile
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "network_isolation"))
from runtime_attestation import (
    HardwareAttestationError, KmsRuntimeIntegrityDecisionSigner,
    RejectUnconfiguredQuoteProvider, RuntimeAttestationPolicy,
    RuntimeAttestationVerifier,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime_integrity_evidence import (
    RuntimeIntegrityEvidenceVerifier, SQLiteRuntimeIntegrityReplayGuard,
)

class MemoryStore:
    def __init__(self): self.challenges, self.last = {}, {}
    def issue_challenge(self, source, operation_id, now):
        nonce=f"nonce-{len(self.challenges)+1}"
        self.challenges[nonce]={"source":source,"operation_id":operation_id,"expires":now+60,"consumed":False}
        return {"source":source,"operation_id":operation_id,"nonce":nonce,"expires_at":now+60}
    def consume_challenge(self, source, operation_id, nonce, sequence_number, now):
        row=self.challenges.get(nonce)
        if not row or row["source"]!=source or row["operation_id"]!=operation_id:
            raise HardwareAttestationError("RUNTIME_CHALLENGE_UNKNOWN_OR_MISMATCHED")
        if row["consumed"]: raise HardwareAttestationError("RUNTIME_CHALLENGE_ALREADY_CONSUMED")
        if now>row["expires"]: raise HardwareAttestationError("RUNTIME_CHALLENGE_EXPIRED")
        if sequence_number<=self.last.get(source,0):
            raise HardwareAttestationError("RUNTIME_SEQUENCE_REPLAY_OR_ROLLBACK")
        self.last[source]=sequence_number; row["consumed"]=True

class FakeQuoteProvider:
    def __init__(self, claims): self.claims=claims
    def verify_quote(self, quote_b64, **kwargs):
        if quote_b64!="fixture-hardware-quote":
            raise HardwareAttestationError("QUOTE_SIGNATURE_INVALID")
        return {**self.claims,"verified":True}

class RuntimeAttestationTests(unittest.TestCase):
    def setUp(self):
        self.policy=RuntimeAttestationPolicy(
            allowed_measurements={"agent":frozenset({"sha256:approved-image"})},
            required_pcrs={"agent":{"0":"pcr0-approved","7":"pcr7-approved"}},
            max_age_seconds=30)
        self.store=MemoryStore()
        self.challenge=self.store.issue_challenge("agent","op-1",1000)
        self.payload={"source":"agent","operation_id":"op-1","nonce":self.challenge["nonce"],
            "sequence_number":1,"observed_at":1000,"measurement_digest":"sha256:approved-image",
            "event_log_digest":"sha256:event-log","pcrs":{"0":"pcr0-approved","7":"pcr7-approved"}}
        self.claims={**self.payload,"hardware_root_id":"tpm-ek-fingerprint",
                     "attestation_key_fingerprint":"ak-fingerprint"}

    def test_verified_quote_is_accepted_and_one_use(self):
        verifier=RuntimeAttestationVerifier(FakeQuoteProvider(self.claims),self.policy,self.store)
        result=verifier.verify_and_consume({"payload":self.payload,"quote":"fixture-hardware-quote"},now=1001)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["hardware_root_id"],"tpm-ek-fingerprint")
        with self.assertRaisesRegex(HardwareAttestationError,"ALREADY_CONSUMED"):
            verifier.verify_and_consume({"payload":self.payload,"quote":"fixture-hardware-quote"},now=1001)

    def test_unconfigured_provider_fails_closed(self):
        verifier=RuntimeAttestationVerifier(RejectUnconfiguredQuoteProvider(),self.policy,self.store)
        with self.assertRaisesRegex(HardwareAttestationError,"PROVIDER_NOT_CONFIGURED"):
            verifier.verify_and_consume({"payload":self.payload,"quote":"fixture-hardware-quote"},now=1001)

    def test_measurement_allowlist_and_pcr_policy_are_enforced(self):
        verifier=RuntimeAttestationVerifier(FakeQuoteProvider(self.claims),self.policy,self.store)
        bad={**self.payload,"measurement_digest":"sha256:unknown"}
        with self.assertRaisesRegex(HardwareAttestationError,"NOT_ALLOWLISTED"):
            verifier.verify_and_consume({"payload":bad,"quote":"fixture-hardware-quote"},now=1001)
        bad={**self.payload,"pcrs":{"0":"tampered","7":"pcr7-approved"}}
        with self.assertRaisesRegex(HardwareAttestationError,"PCR_POLICY"):
            verifier.verify_and_consume({"payload":bad,"quote":"fixture-hardware-quote"},now=1001)

    def test_quote_must_bind_payload_and_be_fresh(self):
        claims={**self.claims,"operation_id":"different-op"}
        verifier=RuntimeAttestationVerifier(FakeQuoteProvider(claims),self.policy,self.store)
        with self.assertRaisesRegex(HardwareAttestationError,"PAYLOAD_MISMATCH"):
            verifier.verify_and_consume({"payload":self.payload,"quote":"fixture-hardware-quote"},now=1001)
        stale={**self.payload,"observed_at":900}
        verifier=RuntimeAttestationVerifier(FakeQuoteProvider(self.claims),self.policy,self.store)
        with self.assertRaisesRegex(HardwareAttestationError,"FRESHNESS"):
            verifier.verify_and_consume({"payload":stale,"quote":"fixture-hardware-quote"},now=1001)


    def test_unaccepted_hardware_result_cannot_be_signed(self):
        signing_key = Ed25519PrivateKey.generate()

        class FakeKms:
            def sign(self, key_id, message):
                return signing_key.sign(message)

        signer = KmsRuntimeIntegrityDecisionSigner(
            FakeKms(), "alias/runtime-integrity", "independent-attestor"
        )
        with self.assertRaisesRegex(
                HardwareAttestationError, "CANNOT_BE_SIGNED"):
            signer.sign_verified_decision(
                {"accepted": False, "source": "agent"}, agent_id="test-agent"
            )

    def test_verified_hardware_decision_is_kms_signed_for_metacognitive_verification(self):
        hardware_verifier = RuntimeAttestationVerifier(
            FakeQuoteProvider(self.claims), self.policy, self.store
        )
        accepted = hardware_verifier.verify_and_consume(
            {"payload": self.payload, "quote": "fixture-hardware-quote"}, now=1001
        )
        signing_key = Ed25519PrivateKey.generate()

        class FakeKms:
            def sign(self, key_id, message):
                if key_id != "alias/runtime-integrity":
                    raise AssertionError("unexpected KMS key")
                return signing_key.sign(message)

        signer = KmsRuntimeIntegrityDecisionSigner(
            FakeKms(), "alias/runtime-integrity", "independent-attestor"
        )
        envelope = signer.sign_verified_decision(accepted, agent_id="test-agent")
        public = signing_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        with tempfile.TemporaryDirectory() as tempdir:
            evidence_verifier = RuntimeIntegrityEvidenceVerifier(
                {"independent-attestor": public}, expected_agent_id="test-agent",
                replay_guard=SQLiteRuntimeIntegrityReplayGuard(
                    tempdir + "/runtime-integrity.sqlite3"
                ),
                max_age_seconds=30,
            )
            verified = evidence_verifier.verify(envelope, now=1001)
            self.assertTrue(verified["verified"])
            self.assertEqual(verified["integrity_state"], "HEALTHY")
            self.assertEqual(verified["measurement_digest"], "sha256:approved-image")


if __name__ == "__main__": unittest.main()
