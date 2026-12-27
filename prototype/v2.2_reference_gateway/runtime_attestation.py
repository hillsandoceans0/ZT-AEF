"""Provider-neutral hardware runtime-attestation policy boundary.

A deployment must inject a TPM/Nitro/TEE quote provider that verifies the
hardware quote, attestation chain, nonce and measured-boot/event-log claims.
The default provider rejects all evidence; software signatures are not hardware.
"""
from __future__ import annotations
import base64
import hashlib
import json
import time
from dataclasses import dataclass
from typing import Mapping, Protocol

class HardwareAttestationError(PermissionError):
    pass

class HardwareQuoteProvider(Protocol):
    def verify_quote(self, quote_b64: str, *, source: str, operation_id: str,
                     nonce: str, sequence_number: int, observed_at: int) -> Mapping:
        """Return cryptographically verified quote claims from a hardware root."""

class RejectUnconfiguredQuoteProvider:
    def verify_quote(self, quote_b64: str, **kwargs):
        raise HardwareAttestationError("HARDWARE_QUOTE_PROVIDER_NOT_CONFIGURED")

@dataclass(frozen=True)
class RuntimeAttestationPolicy:
    allowed_measurements: Mapping[str, frozenset[str]]
    required_pcrs: Mapping[str, Mapping[str, str]]
    max_age_seconds: int = 60
    def __post_init__(self):
        if self.max_age_seconds < 1:
            raise ValueError("runtime attestation max age must be positive")
        if not self.allowed_measurements:
            raise ValueError("at least one allowed hardware measurement is required")

class RuntimeAttestationVerifier:
    def __init__(self, provider: HardwareQuoteProvider, policy: RuntimeAttestationPolicy, store):
        self.provider, self.policy, self.store = provider, policy, store

    def issue_challenge(self, source: str, operation_id: str, *, now=None):
        if source not in self.policy.allowed_measurements:
            raise HardwareAttestationError("UNTRUSTED_RUNTIME_SOURCE")
        return self.store.issue_challenge(source, operation_id,
            int(time.time()) if now is None else int(now))

    def verify_and_consume(self, envelope: Mapping, *, now=None):
        now = int(time.time()) if now is None else int(now)
        if not isinstance(envelope, Mapping):
            raise HardwareAttestationError("RUNTIME_ATTESTATION_MALFORMED")
        payload, quote = envelope.get("payload"), envelope.get("quote")
        if not isinstance(payload, Mapping) or not isinstance(quote, str) or not quote:
            raise HardwareAttestationError("RUNTIME_ATTESTATION_MALFORMED")
        required = {"source","operation_id","nonce","sequence_number","observed_at",
                    "measurement_digest","event_log_digest","pcrs"}
        if set(payload) != required:
            raise HardwareAttestationError("RUNTIME_ATTESTATION_FIELDS_INVALID")
        source, operation_id = payload["source"], payload["operation_id"]
        if source not in self.policy.allowed_measurements:
            raise HardwareAttestationError("UNTRUSTED_RUNTIME_SOURCE")
        if (not isinstance(operation_id,str) or not operation_id
            or not isinstance(payload["nonce"],str) or not payload["nonce"]
            or type(payload["sequence_number"]) is not int or payload["sequence_number"] < 1
            or type(payload["observed_at"]) is not int or payload["observed_at"] > now
            or now-payload["observed_at"] > self.policy.max_age_seconds
            or not isinstance(payload["measurement_digest"],str)
            or not isinstance(payload["event_log_digest"],str)
            or not isinstance(payload["pcrs"],dict)):
            raise HardwareAttestationError("RUNTIME_ATTESTATION_FRESHNESS_OR_BINDING_INVALID")
        if payload["measurement_digest"] not in self.policy.allowed_measurements[source]:
            raise HardwareAttestationError("RUNTIME_MEASUREMENT_NOT_ALLOWLISTED")
        for index,digest in self.policy.required_pcrs.get(source,{}).items():
            if payload["pcrs"].get(index) != digest:
                raise HardwareAttestationError("RUNTIME_PCR_POLICY_MISMATCH")
        claims=self.provider.verify_quote(quote,source=source,operation_id=operation_id,
            nonce=payload["nonce"],sequence_number=payload["sequence_number"],
            observed_at=payload["observed_at"])
        if not isinstance(claims,Mapping) or claims.get("verified") is not True:
            raise HardwareAttestationError("HARDWARE_QUOTE_NOT_VERIFIED")
        for field in ("source","operation_id","nonce","sequence_number","observed_at",
                      "measurement_digest","event_log_digest","pcrs"):
            if claims.get(field) != payload.get(field):
                raise HardwareAttestationError("HARDWARE_QUOTE_PAYLOAD_MISMATCH")
        root=claims.get("hardware_root_id")
        ak=claims.get("attestation_key_fingerprint")
        if not isinstance(root,str) or not root or not isinstance(ak,str) or not ak:
            raise HardwareAttestationError("HARDWARE_ROOT_IDENTITY_MISSING")
        self.store.consume_challenge(source,operation_id,payload["nonce"],
                                     payload["sequence_number"],now)
        return {"accepted":True,"source":source,"operation_id":operation_id,
            "measurement_digest":payload["measurement_digest"],
            "event_log_digest":payload["event_log_digest"],"hardware_root_id":root,
            "attestation_key_fingerprint":ak,"sequence_number":payload["sequence_number"],
            "compromised":claims.get("compromised") is True,"verified_at":now}



class KmsRuntimeIntegrityDecisionSigner:
    """Sign a verified hardware-attestation decision for agent-side verification.

    The KMS key must be dedicated to the independent attestation service and
    pinned by public key in RuntimeIntegrityEvidenceVerifier. This class does
    not verify hardware quotes; it only signs accepted verifier results.
    """

    def __init__(self, kms, key_id: str, verifier_id: str):
        if not key_id or not verifier_id:
            raise ValueError("RUNTIME_INTEGRITY_SIGNING_IDENTITY_REQUIRED")
        self.kms = kms
        self.key_id = key_id
        self.verifier_id = verifier_id

    def sign_verified_decision(self, result: Mapping, *, agent_id: str) -> dict:
        if not isinstance(result, Mapping) or result.get("accepted") is not True:
            raise HardwareAttestationError("UNVERIFIED_RUNTIME_DECISION_CANNOT_BE_SIGNED")
        if not isinstance(agent_id, str) or not agent_id:
            raise HardwareAttestationError("RUNTIME_AGENT_ID_REQUIRED")
        measurement = result.get("measurement_digest")
        hardware_root = result.get("hardware_root_id")
        attestation_key = result.get("attestation_key_fingerprint")
        sequence = result.get("sequence_number")
        observed_at = result.get("verified_at")
        if (not isinstance(measurement, str) or not measurement
                or not isinstance(hardware_root, str) or not hardware_root
                or not isinstance(attestation_key, str) or not attestation_key
                or type(sequence) is not int or sequence < 1
                or type(observed_at) is not int):
            raise HardwareAttestationError("RUNTIME_DECISION_FIELDS_INVALID")
        event_material = f"{agent_id}:{result.get('source')}:{result.get('operation_id')}:{sequence}"
        event_id = hashlib.sha256(event_material.encode()).hexdigest()
        payload = {
            "agent_id": agent_id,
            "verifier_id": self.verifier_id,
            "event_id": event_id,
            "observed_at": observed_at,
            "sequence_number": sequence,
            "integrity_state": "COMPROMISED" if result.get("compromised") is True else "HEALTHY",
            "measurement_digest": measurement,
            "hardware_root_id": hardware_root,
            "attestation_key_fingerprint": attestation_key,
        }
        canonical_payload = json.dumps(
            payload, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
        signature = self.kms.sign(self.key_id, canonical_payload)
        return {"payload": payload,
                "signature": base64.b64encode(signature).decode("ascii")}
