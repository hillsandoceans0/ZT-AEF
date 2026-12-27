"""Verify independently signed runtime-integrity decisions before metacognitive use.

This verifies an attestation-service decision, not a raw agent claim. The service
must itself verify a hardware quote, challenge binding, event log and measurement
policy before signing this envelope with a dedicated Ed25519 key.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


class RuntimeIntegrityEvidenceError(PermissionError):
    pass


class RuntimeIntegrityEvidenceVerifier:
    REQUIRED = {
        "agent_id", "verifier_id", "event_id", "observed_at", "sequence_number",
        "integrity_state", "measurement_digest", "hardware_root_id",
        "attestation_key_fingerprint",
    }

    def __init__(self, trusted_verifier_keys: Mapping[str, bytes], *,
                 expected_agent_id: str, max_age_seconds: int = 60,
                 clock=time.time):
        if not trusted_verifier_keys or not expected_agent_id or max_age_seconds < 1:
            raise ValueError("RUNTIME_INTEGRITY_TRUST_POLICY_INVALID")
        self.keys = {}
        for verifier_id, raw_key in trusted_verifier_keys.items():
            if not isinstance(verifier_id, str) or not verifier_id:
                raise ValueError("RUNTIME_INTEGRITY_VERIFIER_ID_INVALID")
            if not isinstance(raw_key, bytes) or len(raw_key) != 32:
                raise ValueError("RUNTIME_INTEGRITY_PUBLIC_KEY_INVALID")
            self.keys[verifier_id] = Ed25519PublicKey.from_public_bytes(raw_key)
        self.expected_agent_id = expected_agent_id
        self.max_age_seconds = max_age_seconds
        self.clock = clock

    def verify(self, envelope: Mapping, *, now: int | None = None) -> dict:
        now = int(self.clock()) if now is None else int(now)
        if not isinstance(envelope, Mapping) or set(envelope) != {"payload", "signature"}:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_ENVELOPE_INVALID")
        payload, signature_b64 = envelope["payload"], envelope["signature"]
        if not isinstance(payload, Mapping) or set(payload) != self.REQUIRED:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_PAYLOAD_INVALID")
        verifier_id = payload.get("verifier_id")
        key = self.keys.get(verifier_id) if isinstance(verifier_id, str) else None
        if key is None:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_VERIFIER_UNTRUSTED")
        if payload.get("agent_id") != self.expected_agent_id:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_AGENT_MISMATCH")
        if (not isinstance(payload.get("event_id"), str) or not payload["event_id"]
                or type(payload.get("observed_at")) is not int
                or type(payload.get("sequence_number")) is not int
                or payload["sequence_number"] < 1
                or not isinstance(payload.get("measurement_digest"), str)
                or not payload["measurement_digest"]
                or not isinstance(payload.get("hardware_root_id"), str)
                or not payload["hardware_root_id"]
                or not isinstance(payload.get("attestation_key_fingerprint"), str)
                or not payload["attestation_key_fingerprint"]
                or payload.get("integrity_state") not in {"HEALTHY", "COMPROMISED", "UNKNOWN"}):
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_PAYLOAD_INVALID")
        if payload["observed_at"] > now or now - payload["observed_at"] > self.max_age_seconds:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_EVIDENCE_STALE")
        if not isinstance(signature_b64, str) or not signature_b64:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_SIGNATURE_MISSING")
        try:
            signature = base64.b64decode(signature_b64, validate=True)
            key.verify(signature, canonical(dict(payload)))
        except (ValueError, InvalidSignature) as exc:
            raise RuntimeIntegrityEvidenceError("RUNTIME_INTEGRITY_SIGNATURE_INVALID") from exc
        digest = hashlib.sha256(canonical(dict(payload))).hexdigest()
        return {
            "verified": True,
            "compromised": payload["integrity_state"] == "COMPROMISED",
            "integrity_state": payload["integrity_state"],
            "event_id": payload["event_id"],
            "observed_at": payload["observed_at"],
            "sequence_number": payload["sequence_number"],
            "measurement_digest": payload["measurement_digest"],
            "hardware_root_id": payload["hardware_root_id"],
            "attestation_key_fingerprint": payload["attestation_key_fingerprint"],
            "evidence_digest": digest,
            "verifier_id": verifier_id,
        }
