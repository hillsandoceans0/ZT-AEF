"""Request-bound approval protocol using Ed25519 test identities.

The deterministic private keys used by the Docker harness are public test fixtures.
Ed25519 proves possession of a registered private key; it does not by itself prove
the real-world identity of a person. Production needs authenticated enrollment,
key custody, revocation, and an auditable identity provider.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def decode_key(value: str | bytes) -> bytes:
    try:
        raw = value if isinstance(value, bytes) else base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError("INVALID_KEY_ENCODING") from exc
    if len(raw) != 32:
        raise ValueError("INVALID_ED25519_KEY_LENGTH")
    return raw


def sign_payload(private_key: bytes, value: Any) -> str:
    key = Ed25519PrivateKey.from_private_bytes(decode_key(private_key))
    return base64.b64encode(key.sign(canonical(value))).decode("ascii")


def verify_payload(public_key: bytes, value: Any, signature: str) -> bool:
    if not isinstance(signature, str):
        return False
    try:
        raw_signature = base64.b64decode(signature, validate=True)
        Ed25519PublicKey.from_public_bytes(decode_key(public_key)).verify(
            raw_signature, canonical(value))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


@dataclass(frozen=True)
class Approval:
    approver_id: str
    key_id: str
    request_digest: str
    decision: str
    approved_at: int
    expires_at: int
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "approver_id": self.approver_id,
            "key_id": self.key_id,
            "request_digest": self.request_digest,
            "decision": self.decision,
            "approved_at": self.approved_at,
            "expires_at": self.expires_at,
        }


@dataclass(frozen=True)
class ApprovalPolicy:
    version: str
    approver_ids: frozenset[str]
    board_ids: frozenset[str]
    thresholds: Mapping[str, tuple[int, int]]

    def validate(self, request: Mapping[str, Any], approvals: tuple[Approval, ...],
                 approver_public_keys: Mapping[str, bytes], *, now: int) -> tuple[str, ...]:
        if request.get("policy_version") != self.version:
            raise PermissionError("POLICY_VERSION_MISMATCH")
        tier = request.get("impact_tier")
        if tier not in self.thresholds:
            raise PermissionError("UNKNOWN_IMPACT_TIER")
        if not isinstance(request.get("operation_id"), str) or not request["operation_id"]:
            raise PermissionError("MISSING_OPERATION_ID")
        request_hash = digest(request)
        ids = [a.approver_id for a in approvals]
        if len(ids) != len(set(ids)):
            raise PermissionError("DUPLICATE_APPROVER")
        if any(i not in self.approver_ids for i in ids):
            raise PermissionError("UNAUTHORIZED_APPROVER")
        for approval in approvals:
            key = approver_public_keys.get(approval.approver_id)
            if key is None or not verify_payload(key, approval.payload(), approval.signature):
                raise PermissionError("INVALID_APPROVER_SIGNATURE")
            if approval.decision != "APPROVE":
                raise PermissionError("APPROVAL_NOT_GRANTED")
            if approval.request_digest != request_hash:
                raise PermissionError("APPROVAL_REQUEST_MISMATCH")
            if not approval.approved_at <= now < approval.expires_at:
                raise PermissionError("APPROVAL_EXPIRED_OR_NOT_YET_VALID")
        minimum, board_minimum = self.thresholds[tier]
        if len(ids) < minimum:
            raise PermissionError("INSUFFICIENT_HUMAN_APPROVALS")
        if sum(i in self.board_ids for i in ids) < board_minimum:
            raise PermissionError("INSUFFICIENT_BOARD_APPROVALS")
        return tuple(sorted(ids))


def sign_approval(approver_id: str, request: Mapping[str, Any], private_key: bytes,
                  *, now: int, ttl: int = 300, decision: str = "APPROVE",
                  key_id: str = "v1") -> Approval:
    """Test harness signer; production must bind signing to an authenticated human action."""
    payload = {
        "approver_id": approver_id,
        "key_id": key_id,
        "request_digest": digest(request),
        "decision": decision,
        "approved_at": now,
        "expires_at": now + ttl,
    }
    return Approval(**payload, signature=sign_payload(private_key, payload))


def issue_resource_artifact(request: Mapping[str, Any], approver_ids: tuple[str, ...],
                            issuer_private_key: bytes, *, now: int, ttl: int = 120) -> dict[str, Any]:
    required = ("operation_id", "audience", "policy_version")
    if any(not isinstance(request.get(k), str) or not request[k] for k in required):
        raise PermissionError("INCOMPLETE_REQUEST_BINDING")
    payload = {
        "issuer": "ztaef-demo-approval-authority",
        "audience": request["audience"],
        "operation_id": request["operation_id"],
        "request_digest": digest(request),
        "policy_version": request["policy_version"],
        "approver_ids": list(approver_ids),
        "issued_at": now,
        "expires_at": min(int(request.get("expires_at", now + ttl)), now + ttl),
    }
    return {"payload": payload, "signature": sign_payload(issuer_private_key, payload)}


def verify_dynamic_resource_artifact(artifact, request, issuer_public_key: bytes, *, now=None,
                                     expected_audience="demo-resource",
                                     expected_issuer="ztaef-demo-approval-authority"):
    import time
    if not isinstance(artifact, Mapping):
        raise PermissionError("MALFORMED_AUTHORIZATION")
    payload, signature = artifact.get("payload"), artifact.get("signature")
    if not isinstance(payload, Mapping) or not isinstance(signature, str):
        raise PermissionError("MALFORMED_AUTHORIZATION")
    if not verify_payload(issuer_public_key, payload, signature):
        raise PermissionError("INVALID_AUTHORIZATION_SIGNATURE")
    if payload.get("issuer") != expected_issuer:
        raise PermissionError("UNTRUSTED_ISSUER")
    if payload.get("audience") != expected_audience or request.get("audience") != expected_audience:
        raise PermissionError("AUDIENCE_MISMATCH")
    if payload.get("operation_id") != request.get("operation_id"):
        raise PermissionError("OPERATION_MISMATCH")
    if payload.get("request_digest") != digest(request):
        raise PermissionError("REQUEST_DIGEST_MISMATCH")
    if payload.get("policy_version") != request.get("policy_version"):
        raise PermissionError("POLICY_VERSION_MISMATCH")
    expiry, issued = payload.get("expires_at"), payload.get("issued_at")
    current = int(time.time()) if now is None else now
    if not isinstance(expiry, int) or not isinstance(issued, int) or not issued <= current < expiry:
        raise PermissionError("AUTHORIZATION_EXPIRED_OR_NOT_YET_VALID")
    return dict(payload)
