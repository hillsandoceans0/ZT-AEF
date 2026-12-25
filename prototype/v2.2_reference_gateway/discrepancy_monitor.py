"""Research-only discrepancy monitor for ZT-AEF.

This component compares independently reported intent, PEP authorization, and
resource effects. HMAC is a test fixture, not production identity or nonrepudiation.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
import hashlib
import hmac
import json
from typing import Mapping


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def mac(key: bytes, value: Mapping) -> str:
    return hmac.new(key, canonical(value), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class Evidence:
    source: str
    event_type: str
    operation_id: str
    request_digest: str
    outcome: str
    observed_at: int
    signature: str

    def payload(self):
        return {k: v for k, v in asdict(self).items() if k != "signature"}


def issue_evidence(key: bytes, *, source: str, event_type: str,
                   operation_id: str, request_digest: str,
                   outcome: str, observed_at: int) -> Evidence:
    body = {"source": source, "event_type": event_type,
            "operation_id": operation_id, "request_digest": request_digest,
            "outcome": outcome, "observed_at": observed_at}
    return Evidence(**body, signature=mac(key, body))


@dataclass(frozen=True)
class Finding:
    operation_id: str
    reason: str
    sources: tuple[str, ...]


class DiscrepancyMonitor:
    """Fail-closed demo monitor; trusted source keys are provisioned out-of-band."""
    REQUIRED = {"agent": ("INTENT", "PROPOSED"),
                "pep": ("AUTHORIZATION", "ALLOW"),
                "resource": ("EFFECT", "SUCCEEDED")}

    def __init__(self, source_keys: Mapping[str, bytes], max_age_seconds: int = 30):
        self.source_keys = dict(source_keys)
        self.max_age_seconds = max_age_seconds
        self.quarantined_scopes: set[str] = set()
        self.findings: list[Finding] = []

    def _finding(self, operation_id, reason, events):
        finding = Finding(operation_id, reason,
                          tuple(sorted({e.source for e in events})))
        self.findings.append(finding)
        # The operation/resource scope is quarantined pending independent review.
        self.quarantined_scopes.add(operation_id)
        return finding

    def evaluate(self, operation_id: str, expected_digest: str,
                 events: tuple[Evidence, ...], now: int) -> Finding | None:
        # Duplicate sources/events are ambiguous; never choose a convenient record.
        by_source = {}
        for event in events:
            if event.operation_id != operation_id:
                return self._finding(operation_id, "OPERATION_ID_MISMATCH", events)
            if event.source in by_source:
                return self._finding(operation_id, "DUPLICATE_SOURCE_EVIDENCE", events)
            by_source[event.source] = event
            key = self.source_keys.get(event.source)
            if key is None or not hmac.compare_digest(mac(key, event.payload()), event.signature):
                return self._finding(operation_id, "UNTRUSTED_OR_TAMPERED_EVIDENCE", events)
            if event.observed_at > now or now - event.observed_at > self.max_age_seconds:
                return self._finding(operation_id, "STALE_OR_FUTURE_EVIDENCE", events)
            if event.request_digest != expected_digest:
                return self._finding(operation_id, "REQUEST_DIGEST_DISAGREEMENT", events)

        for source, expected in self.REQUIRED.items():
            event = by_source.get(source)
            if event is None:
                return self._finding(operation_id, "MISSING_" + source.upper() + "_EVIDENCE", events)
            if (event.event_type, event.outcome) != expected:
                return self._finding(operation_id, "UNEXPECTED_" + source.upper() + "_STATE", events)

        return None

    def clear_quarantine(self, operation_id: str, *, independently_reconciled: bool):
        if not independently_reconciled:
            raise PermissionError("independent reconciliation is required")
        self.quarantined_scopes.discard(operation_id)
