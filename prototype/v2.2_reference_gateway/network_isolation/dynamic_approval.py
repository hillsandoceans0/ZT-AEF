"""Request-bound approval protocol for the network-isolation prototype.

HMAC keys are test fixtures. This module is a protocol/test step, not a
production human-identity system or an asymmetric non-repudiation design.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any, Mapping


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def mac(key: bytes, value: Any) -> str:
    return hmac.new(key, canonical(value), hashlib.sha256).hexdigest()


def valid_mac(key: bytes, value: Any, signature: str) -> bool:
    return isinstance(signature, str) and hmac.compare_digest(mac(key, value), signature)


class ApprovalDenied(PermissionError):
    pass


@dataclass(frozen=True)
class Approval:
    approver_id: str
    request_digest: str
    decision: str
    approved_at: int
    expires_at: int
    signature: str

    def payload(self) -> dict[str, Any]:
        return {
            "approver_id": self.approver_id,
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
                 approver_keys: Mapping[str, bytes], *, now: int) -> tuple[str, ...]:
        if request.get("policy_version") != self.version:
            raise ApprovalDenied("POLICY_VERSION_MISMATCH")
        tier = request.get("impact_tier")
        if tier not in self.thresholds:
            raise ApprovalDenied("UNKNOWN_IMPACT_TIER")
        if not isinstance(request.get("operation_id"), str) or not request["operation_id"]:
            raise ApprovalDenied("MISSING_OPERATION_ID")
        request_hash = digest(request)
        ids = [a.approver_id for a in approvals]
        if len(ids) != len(set(ids)):
            raise ApprovalDenied("DUPLICATE_APPROVER")
        if any(i not in self.approver_ids for i in ids):
            raise ApprovalDenied("UNAUTHORIZED_APPROVER")
        for approval in approvals:
            key = approver_keys.get(approval.approver_id)
            if key is None or not valid_mac(key, approval.payload(), approval.signature):
                raise ApprovalDenied("INVALID_APPROVER_SIGNATURE")
            if approval.decision != "APPROVE":
                raise ApprovalDenied("APPROVAL_NOT_GRANTED")
            if approval.request_digest != request_hash:
                raise ApprovalDenied("APPROVAL_REQUEST_MISMATCH")
            if not approval.approved_at <= now < approval.expires_at:
                raise ApprovalDenied("APPROVAL_EXPIRED_OR_NOT_YET_VALID")
        minimum, board_minimum = self.thresholds[tier]
        if len(ids) < minimum:
            raise ApprovalDenied("INSUFFICIENT_HUMAN_APPROVALS")
        if sum(i in self.board_ids for i in ids) < board_minimum:
            raise ApprovalDenied("INSUFFICIENT_BOARD_APPROVALS")
        return tuple(sorted(ids))


def sign_approval(approver_id: str, request: Mapping[str, Any], key: bytes,
                  *, now: int, ttl: int = 300, decision: str = "APPROVE") -> Approval:
    """Test-fixture signer. Production must bind this to a human-authenticated action."""
    payload = {
        "approver_id": approver_id,
        "request_digest": digest(request),
        "decision": decision,
        "approved_at": now,
        "expires_at": now + ttl,
    }
    return Approval(**payload, signature=mac(key, payload))


def issue_resource_artifact(request: Mapping[str, Any], approver_ids: tuple[str, ...],
                            issuer_key: bytes, *, now: int, ttl: int = 120) -> dict[str, Any]:
    """Create a short-lived artifact; issuer_key must not be provisioned to the gateway."""
    required = ("operation_id", "audience", "policy_version")
    if any(not isinstance(request.get(k), str) or not request[k] for k in required):
        raise ApprovalDenied("INCOMPLETE_REQUEST_BINDING")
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
    return {"payload": payload, "signature": mac(issuer_key, payload)}


def verify_dynamic_resource_artifact(artifact, request, key: bytes, *, now=None,
                                     expected_audience="demo-resource",
                                     expected_issuer="ztaef-demo-approval-authority"):
    """Resource-side verification; caller supplies a key unavailable to gateway."""
    import time
    if not isinstance(artifact, Mapping):
        raise ApprovalDenied("MALFORMED_AUTHORIZATION")
    payload, signature = artifact.get("payload"), artifact.get("signature")
    if not isinstance(payload, Mapping) or not isinstance(signature, str):
        raise ApprovalDenied("MALFORMED_AUTHORIZATION")
    if not valid_mac(key, payload, signature):
        raise ApprovalDenied("INVALID_AUTHORIZATION_SIGNATURE")
    if payload.get("issuer") != expected_issuer:
        raise ApprovalDenied("UNTRUSTED_ISSUER")
    if payload.get("audience") != expected_audience or request.get("audience") != expected_audience:
        raise ApprovalDenied("AUDIENCE_MISMATCH")
    if payload.get("operation_id") != request.get("operation_id"):
        raise ApprovalDenied("OPERATION_MISMATCH")
    if payload.get("request_digest") != digest(request):
        raise ApprovalDenied("REQUEST_DIGEST_MISMATCH")
    if payload.get("policy_version") != request.get("policy_version"):
        raise ApprovalDenied("POLICY_VERSION_MISMATCH")
    expiry = payload.get("expires_at")
    issued = payload.get("issued_at")
    current = int(time.time()) if now is None else now
    if not isinstance(expiry, int) or not isinstance(issued, int) or not issued <= current < expiry:
        raise ApprovalDenied("AUTHORIZATION_EXPIRED_OR_NOT_YET_VALID")
    return dict(payload)
