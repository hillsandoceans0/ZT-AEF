"""Integrated ZT-AEF veto + request-binding + shared replay gateway prototype.

Research harness only. It models the boundary between a Python Bayesian veto
and abstract request/PEP/replay semantics; it is not a production PEP.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
from datetime import datetime
from hashlib import sha256
import json
from typing import Dict, Any

from veto_calibration import VetoCalibration, PREDICATES

@dataclass(frozen=True)
class ActionRequest:
    principal: str
    action: str
    resource: str
    recipient: str
    parameters: str
    context: str
    nonce: str
    expiry: str
    policy_version: str

    def canonical(self) -> str:
        # Deterministic prototype serialization; not a signed canonical format.
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    def digest(self) -> str:
        return sha256(self.canonical().encode("utf-8")).hexdigest()

@dataclass
class AuthorizationAudit:
    decision: str
    request_digest: str
    request_evidence: Dict[str, bool]
    reliability: Dict[str, Dict[str, Any]]
    posterior: Dict[str, Dict[str, float]]
    evidence_events: Dict[str, list]
    vetoes: list
    gateway_result: str

class IntegratedGateway:
    """Fail-closed policy gate followed by exact-request PEP and atomic replay set."""
    def __init__(self, calibration: VetoCalibration):
        self.calibration = calibration
        self.shared_used_nonces: set[str] = set()
        self.executed: list[dict] = []

    def _evidence_snapshot(self):
        return {
            p: [{"event_id": e.event_id, "success": e.success,
                 "observed_at": e.observed_at.isoformat(),
                 "dependence_group": e.dependence_group, "source": e.source}
                for e in c.evidence.values()]
            for p, c in self.calibration.controls.items()
        }

    def authorize_and_execute(self, request: ActionRequest,
                              request_evidence: Dict[str, bool], now: datetime,
                              mutate_after_authorization: Dict[str, str] | None = None):
        evaluation = self.calibration.evaluate(request_evidence, now)
        bound = request
        if evaluation["decision"] != "ALLOW":
            return self._audit("VETO", request, request_evidence, evaluation,
                               "NOT_REACHED", "VETOED_BEFORE_GATEWAY")
        capability_digest = bound.digest()
        actual = bound
        if mutate_after_authorization:
            fields = asdict(actual)
            for key, value in mutate_after_authorization.items():
                if key not in fields:
                    raise ValueError(f"Unknown request field: {key}")
                fields[key] = value
            actual = ActionRequest(**fields)
        if actual.digest() != capability_digest:
            return self._audit("VETO", bound, request_evidence, evaluation,
                               "REQUEST_BINDING_MISMATCH", "DENIED")
        # Single-process set models atomicity only within this harness.
        if actual.nonce in self.shared_used_nonces:
            return self._audit("VETO", bound, request_evidence, evaluation,
                               "REPLAY_DETECTED", "DENIED")
        self.shared_used_nonces.add(actual.nonce)
        self.executed.append({"request_digest": actual.digest(), "nonce": actual.nonce})
        return self._audit("ALLOW", bound, request_evidence, evaluation,
                           "EXECUTED", "EXECUTED")

    def _audit(self, decision, request, req_evidence, evaluation, pep, gateway_result):
        vetoes = list(evaluation["vetoes"])
        if pep not in ("EXECUTED", "NOT_REACHED"):
            vetoes.append(pep)
        audit = AuthorizationAudit(
            decision=decision, request_digest=request.digest(),
            request_evidence=dict(req_evidence),
            reliability=evaluation["reliability"],
            posterior={p: {"alpha": v["alpha"], "beta": v["beta"]}
                       for p, v in evaluation["reliability"].items()},
            evidence_events=self._evidence_snapshot(),
            vetoes=vetoes, gateway_result=gateway_result)
        return asdict(audit)
