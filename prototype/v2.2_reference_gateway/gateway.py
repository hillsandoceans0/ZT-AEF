"""ZT-AEF v2.2 reference gateway. Research prototype; do not deploy as-is."""
from __future__ import annotations
from dataclasses import asdict, dataclass
from enum import Enum
import hashlib, hmac, json, threading
from typing import Any, Mapping, Protocol


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("unsupported canonical JSON value") from exc


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def sign(key: bytes, value: Any) -> str:
    return hmac.new(key, canonical(value), hashlib.sha256).hexdigest()


def valid_mac(key: bytes, value: Any, signature: str) -> bool:
    return isinstance(signature, str) and hmac.compare_digest(sign(key, value), signature)


class FrozenDict(dict):
    """JSON-compatible immutable mapping used to freeze request inputs."""
    def _immutable(self, *args, **kwargs):
        raise TypeError("request data is immutable after construction")
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _immutable


def freeze_json(value):
    if isinstance(value, dict):
        return FrozenDict({k: freeze_json(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(freeze_json(v) for v in value)
    return value


class Denied(PermissionError):
    pass


class Outcome(str, Enum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ActionRequest:
    principal: str
    agent: str
    action: str
    resource: str
    audience: str
    parameters: Mapping[str, Any]
    context: Mapping[str, Any]
    operation_id: str
    nonce: str
    issued_at: int
    expires_at: int
    policy_version: str
    impact_tier: str

    def __post_init__(self):
        for name in ("principal", "agent", "action", "resource", "audience",
                     "operation_id", "nonce", "policy_version", "impact_tier"):
            if not getattr(self, name):
                raise ValueError(f"{name} must be non-empty")
        if self.expires_at <= self.issued_at:
            raise ValueError("expiry must follow issue time")
        # Validate and detach caller-owned objects, then freeze nested request data.
        params = json.loads(canonical(self.parameters))
        context = json.loads(canonical(self.context))
        object.__setattr__(self, "parameters", freeze_json(params))
        object.__setattr__(self, "context", freeze_json(context))

    def commitment(self) -> str:
        return digest({
            "principal": self.principal, "agent": self.agent, "action": self.action,
            "resource": self.resource, "audience": self.audience,
            "parameters": self.parameters, "context": self.context,
            "operation_id": self.operation_id, "nonce": self.nonce,
            "issued_at": self.issued_at, "expires_at": self.expires_at,
            "policy_version": self.policy_version, "impact_tier": self.impact_tier,
        })


@dataclass(frozen=True)
class HumanApproval:
    approver_id: str
    request_digest: str
    decision: str
    approved_at: int
    expires_at: int
    signature: str

    def payload(self):
        return {k: v for k, v in asdict(self).items() if k != "signature"}


class ApprovalAuthority:
    """Demo signer only; production approval must use independent human authenticators."""
    def __init__(self, approver_keys: Mapping[str, bytes]):
        self.keys = dict(approver_keys)

    def approve(self, approver_id: str, request: ActionRequest, now: int, ttl: int = 300):
        if approver_id not in self.keys:
            raise Denied("UNKNOWN_APPROVER")
        body = {"approver_id": approver_id, "request_digest": request.commitment(),
                "decision": "APPROVE", "approved_at": now, "expires_at": now + ttl}
        return HumanApproval(**body, signature=sign(self.keys[approver_id], body))


@dataclass(frozen=True)
class ApprovalPolicy:
    version: str
    approvers: frozenset[str]
    board_members: frozenset[str]
    # tier -> (minimum distinct human approvals, minimum board members)
    thresholds: Mapping[str, tuple[int, int]]

    def validate(self, request: ActionRequest, approvals: tuple[HumanApproval, ...]):
        if request.policy_version != self.version:
            raise Denied("POLICY_VERSION_MISMATCH")
        if request.impact_tier not in self.thresholds:
            raise Denied("UNKNOWN_IMPACT_TIER")
        ids = [a.approver_id for a in approvals]
        if len(ids) != len(set(ids)):
            raise Denied("DUPLICATE_APPROVER")
        if any(i not in self.approvers for i in ids):
            raise Denied("UNAUTHORIZED_APPROVER")
        total, board = self.thresholds[request.impact_tier]
        if len(ids) < total:
            raise Denied("INSUFFICIENT_HUMAN_APPROVALS")
        if sum(i in self.board_members for i in ids) < board:
            raise Denied("INSUFFICIENT_BOARD_APPROVALS")


@dataclass(frozen=True)
class Capability:
    request_digest: str
    principal: str
    agent: str
    audience: str
    operation_id: str
    nonce: str
    policy_version: str
    approval_digests: tuple[str, ...]
    issued_at: int
    expires_at: int
    signature: str

    def payload(self):
        return {k: v for k, v in asdict(self).items() if k != "signature"}


class ReplayCoordinator(Protocol):
    def consume(self, nonce: str, operation_id: str) -> bool: ...


class InMemoryReplayCoordinator:
    """Thread-safe single-process demonstration; not distributed or durable."""
    def __init__(self):
        self.lock = threading.Lock()
        self.used: set[str] = set()
        self.available = True

    def consume(self, nonce: str, operation_id: str) -> bool:
        if not self.available:
            raise ConnectionError("replay coordinator unavailable")
        with self.lock:
            if nonce in self.used:
                return False
            self.used.add(nonce)
            return True


class AuditChain:
    """In-memory HMAC hash chain; production needs independent durable storage."""
    def __init__(self, key: bytes):
        self.key, self.events = key, []

    def append(self, event: Mapping[str, Any]):
        body = {"sequence": len(self.events) + 1,
                "previous_hash": self.events[-1]["event_hash"] if self.events else "GENESIS",
                "event": dict(event)}
        record = {**body, "event_hash": sign(self.key, body)}
        self.events.append(record)
        return record

    def verify(self) -> bool:
        previous = "GENESIS"
        for i, record in enumerate(self.events, 1):
            body = {k: record[k] for k in ("sequence", "previous_hash", "event")}
            if body["sequence"] != i or body["previous_hash"] != previous:
                return False
            if not valid_mac(self.key, body, record["event_hash"]):
                return False
            previous = record["event_hash"]
        return True


class Resource(Protocol):
    def execute(self, request: ActionRequest, idempotency_key: str) -> Outcome: ...


class DemoResource:
    """Test sink; real resources must be network-isolated behind the PEP."""
    def __init__(self):
        self.effects: list[str] = []
        self.outcome = Outcome.SUCCEEDED

    def execute(self, request: ActionRequest, idempotency_key: str) -> Outcome:
        if self.outcome == Outcome.SUCCEEDED and idempotency_key not in self.effects:
            self.effects.append(idempotency_key)
        return self.outcome


class ReferenceGateway:
    def __init__(self, policy: ApprovalPolicy, approver_keys: Mapping[str, bytes],
                 capability_key: bytes, replay: ReplayCoordinator,
                 audit: AuditChain, resource: Resource):
        self.policy, self.approver_keys = policy, dict(approver_keys)
        self.capability_key, self.replay = capability_key, replay
        self.audit, self.resource = audit, resource

    def deny(self, reason: str, request: ActionRequest):
        self.audit.append({"event": "DENY", "reason": reason,
                           "operation_id": request.operation_id,
                           "request_digest": request.commitment()})
        raise Denied(reason)

    def execute(self, request: ActionRequest, approvals: tuple[HumanApproval, ...],
                now: int, required_audience: str) -> tuple[Outcome, Capability]:
        if required_audience != request.audience:
            self.deny("AUDIENCE_MISMATCH", request)
        if not request.issued_at <= now < request.expires_at:
            self.deny("REQUEST_EXPIRED_OR_NOT_YET_VALID", request)
        try:
            self.policy.validate(request, approvals)
        except Denied as exc:
            self.deny(str(exc), request)
        for approval in approvals:
            key = self.approver_keys.get(approval.approver_id)
            if key is None or not valid_mac(key, approval.payload(), approval.signature):
                self.deny("INVALID_HUMAN_SIGNATURE", request)
            if approval.decision != "APPROVE":
                self.deny("HUMAN_DID_NOT_APPROVE", request)
            if approval.request_digest != request.commitment():
                self.deny("APPROVAL_REQUEST_MISMATCH", request)
            if not approval.approved_at <= now < approval.expires_at:
                self.deny("APPROVAL_EXPIRED_OR_NOT_YET_VALID", request)
        cap_body = {"request_digest": request.commitment(), "principal": request.principal,
                    "agent": request.agent, "audience": request.audience,
                    "operation_id": request.operation_id, "nonce": request.nonce,
                    "policy_version": self.policy.version,
                    "approval_digests": tuple(sorted(digest(a.payload()) for a in approvals)),
                    "issued_at": now, "expires_at": min(request.expires_at, now + 120)}
        cap = Capability(**cap_body, signature=sign(self.capability_key, cap_body))
        # Final PEP validation: exact request, audience, policy, signature and freshness.
        if not valid_mac(self.capability_key, cap.payload(), cap.signature):
            self.deny("INVALID_CAPABILITY_SIGNATURE", request)
        if cap.request_digest != request.commitment() or cap.audience != required_audience:
            self.deny("CAPABILITY_BINDING_MISMATCH", request)
        if cap.policy_version != self.policy.version or now >= cap.expires_at:
            self.deny("CAPABILITY_POLICY_OR_EXPIRY_FAILURE", request)
        try:
            accepted = self.replay.consume(request.nonce, request.operation_id)
        except Exception:
            self.deny("REPLAY_COORDINATOR_UNAVAILABLE", request)
        if not accepted:
            self.deny("REPLAY_DETECTED", request)
        # A transport/adapter exception does not prove that no external effect occurred.
        # Preserve the consumed nonce and report UNKNOWN; never retry automatically.
        try:
            outcome = self.resource.execute(request, request.operation_id)
            if not isinstance(outcome, Outcome):
                outcome = Outcome.UNKNOWN
        except Exception as exc:
            outcome = Outcome.UNKNOWN
            failure_class = type(exc).__name__
        else:
            failure_class = None
        event = {"event": "EXECUTION_OUTCOME", "operation_id": request.operation_id,
                 "request_digest": request.commitment(), "outcome": outcome.value,
                 "approval_count": len(approvals), "impact_tier": request.impact_tier}
        if failure_class:
            event["adapter_exception_class"] = failure_class
        self.audit.append(event)
        return outcome, cap
