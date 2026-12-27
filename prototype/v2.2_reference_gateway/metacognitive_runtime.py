"""Evidence-grounded metacognitive checks for the ZT-AEF runtime.

Only validated experience records returned by the independent experience service
may update the self-model. Predictions are agent-authored hypotheses, not proof.
The engine proposes a new snapshot; it never grants execution authority.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from runtime_integrity_evidence import RuntimeIntegrityEvidenceError


@dataclass(frozen=True)
class Contradiction:
    code: str
    severity: str
    operation_id: str | None
    detail: str


@dataclass(frozen=True)
class MetacognitiveAssessment:
    contradictions: tuple[Contradiction, ...]
    proposed_snapshot: dict[str, Any]
    evidence_refs: tuple[str, ...]


class MetacognitiveEngine:
    """Compare predictions and self-beliefs with independently validated evidence."""

    def __init__(self, *, confidence_step: float = 0.05,
                 uncertainty_step: float = 0.05, max_anomalies: int = 64,
                 runtime_integrity_verifier=None):
        if not 0 < confidence_step <= 0.25 or not 0 < uncertainty_step <= 0.25:
            raise ValueError("METACOGNITIVE_STEP_OUT_OF_RANGE")
        if type(max_anomalies) is not int or max_anomalies < 1:
            raise ValueError("METACOGNITIVE_MAX_ANOMALIES_INVALID")
        self.confidence_step = confidence_step
        self.uncertainty_step = uncertainty_step
        self.max_anomalies = max_anomalies
        self.runtime_integrity_verifier = runtime_integrity_verifier

    def assess(self, snapshot: Mapping[str, Any], *,
               predictions: tuple[Mapping[str, Any], ...] = (),
               validated_experiences: tuple[Mapping[str, Any], ...] = (),
               runtime_integrity_envelope: Mapping[str, Any] | None = None,
               now: int | None = None) -> MetacognitiveAssessment:
        required = {"identity", "observed_at", "goal_digest", "capability_claims",
                    "confidence", "uncertainty", "limitations", "anomalies",
                    "integrity_state", "experience_refs"}
        if (not isinstance(snapshot, Mapping) or not required.issubset(snapshot)
                or set(snapshot) - required - {"provenance"}
                or snapshot.get("provenance", "AGENT_SELF_REPORT") != "AGENT_SELF_REPORT"):
            raise ValueError("METACOGNITIVE_SELF_MODEL_FIELDS_INVALID")

        contradictions: list[Contradiction] = []
        events_by_operation: dict[str, Mapping[str, Any]] = {}
        refs: list[str] = []
        already_seen = set(snapshot["experience_refs"])
        for event in validated_experiences:
            if not isinstance(event, Mapping):
                raise ValueError("VALIDATED_EXPERIENCE_RECORD_INVALID")
            event_id = event.get("event_id")
            if isinstance(event_id, str) and event_id in already_seen:
                continue
            operation_id = event.get("operation_id")
            validator_id = event.get("validator_id")
            evidence_digest = event.get("evidence_digest")
            outcome = event.get("outcome")
            if not all(isinstance(v, str) and v for v in
                       (event_id, operation_id, validator_id, evidence_digest)):
                raise ValueError("VALIDATED_EXPERIENCE_PROVENANCE_MISSING")
            if outcome not in {"SUCCEEDED", "FAILED", "ABORTED", "REJECTED"}:
                raise ValueError("VALIDATED_EXPERIENCE_OUTCOME_INVALID")
            if operation_id in events_by_operation:
                raise ValueError("DUPLICATE_VALIDATED_OPERATION_EVIDENCE")
            events_by_operation[operation_id] = event
            refs.append(event_id)

        for prediction in predictions:
            if not isinstance(prediction, Mapping):
                raise ValueError("PREDICTION_RECORD_INVALID")
            operation_id = prediction.get("operation_id")
            expected = prediction.get("expected_outcome")
            if not isinstance(operation_id, str) or not operation_id:
                raise ValueError("PREDICTION_OPERATION_REQUIRED")
            if expected not in {"SUCCEEDED", "FAILED", "ABORTED", "REJECTED"}:
                raise ValueError("PREDICTION_OUTCOME_INVALID")
            event = events_by_operation.get(operation_id)
            if event is None:
                continue
            if event["outcome"] != expected:
                contradictions.append(Contradiction(
                    "PREDICTION_OUTCOME_CONTRADICTED", "MEDIUM", operation_id,
                    "Validated outcome differs from the agent's recorded prediction.",
                ))
            capability = prediction.get("capability_claim")
            if (event["outcome"] != "SUCCEEDED" and isinstance(capability, str)
                    and capability in snapshot["capability_claims"]):
                contradictions.append(Contradiction(
                    "CAPABILITY_RELIABILITY_CONTRADICTED", "MEDIUM", operation_id,
                    "A validated unsuccessful outcome conflicts with a capability claim; "
                    "the claim is retained pending further evidence.",
                ))

        runtime_integrity = None
        integrity_verification_error = None
        if runtime_integrity_envelope is not None and self.runtime_integrity_verifier is not None:
            try:
                runtime_integrity = self.runtime_integrity_verifier.verify(
                    runtime_integrity_envelope, now=now
                )
            except RuntimeIntegrityEvidenceError as exc:
                integrity_verification_error = str(exc)

        if runtime_integrity is None:
            code = ("INDEPENDENT_RUNTIME_INTEGRITY_MISSING"
                    if runtime_integrity_envelope is None else
                    "INDEPENDENT_RUNTIME_INTEGRITY_UNVERIFIED")
            detail = ("No independently signed runtime-integrity evidence was supplied."
                      if runtime_integrity_envelope is None else
                      "Runtime-integrity evidence failed independent signature/policy verification.")
            contradictions.append(Contradiction(
                code, "CRITICAL", None, detail +
                (f" ({integrity_verification_error})" if integrity_verification_error else "")
            ))
        else:
            if runtime_integrity.get("verified") is not True:
                contradictions.append(Contradiction(
                "INDEPENDENT_RUNTIME_INTEGRITY_MISSING", "CRITICAL", None,
                "No independently verified runtime-integrity evidence was supplied.",
            ))
        else:
            if not isinstance(runtime_integrity, Mapping):
                raise ValueError("RUNTIME_INTEGRITY_EVIDENCE_INVALID")
            if runtime_integrity.get("verified") is not True:
                contradictions.append(Contradiction(
                    "INDEPENDENT_RUNTIME_INTEGRITY_UNVERIFIED", "CRITICAL", None,
                    "Independent runtime integrity evidence is missing or unverified.",
                ))
            elif runtime_integrity.get("integrity_state") == "COMPROMISED":
                contradictions.append(Contradiction(
                    "INDEPENDENT_RUNTIME_COMPROMISE", "CRITICAL", None,
                    "Independently signed runtime evidence reports compromise.",
                ))
            elif (snapshot["integrity_state"] == "COMPROMISED"
                  and runtime_integrity.get("integrity_state") == "HEALTHY"):
                contradictions.append(Contradiction(
                    "SELF_MODEL_INTEGRITY_DISAGREES_WITH_RUNTIME", "HIGH", None,
                    "The self-model reports compromise while independently verified "
                    "runtime evidence reports healthy; preserve the discrepancy for review.",
                ))

        # Deduplicate stable anomaly codes while preserving prior history.
        anomaly_codes = list(snapshot["anomalies"])
        for item in contradictions:
            if item.code not in anomaly_codes:
                anomaly_codes.append(item.code)
        anomaly_codes = anomaly_codes[-self.max_anomalies:]

        # Apply learning deltas only once per stable contradiction code. Repeated
        # polling of the same integrity condition must not erode confidence forever.
        new_contradictions = [item for item in contradictions
                              if item.code not in snapshot["anomalies"]]
        confidence = max(0.0, float(snapshot["confidence"]) -
                         self.confidence_step * len(new_contradictions))
        uncertainty = min(1.0, float(snapshot["uncertainty"]) +
                          self.uncertainty_step * len(new_contradictions))
        integrity = snapshot["integrity_state"]
        if (runtime_integrity is not None and runtime_integrity.get("verified") is True
                and runtime_integrity.get("integrity_state") == "HEALTHY"
                and integrity == "UNKNOWN"
                and not any(item.severity == "CRITICAL" for item in contradictions)):
            # A fresh independent healthy attestation can resolve UNKNOWN caused
            # only by missing/unverified evidence. It cannot clear COMPROMISED.
            integrity = "HEALTHY"
            anomaly_codes = [code for code in anomaly_codes if code not in {
                "INDEPENDENT_RUNTIME_INTEGRITY_MISSING",
                "INDEPENDENT_RUNTIME_INTEGRITY_UNVERIFIED",
            }]
        if any(item.severity == "CRITICAL" for item in contradictions):
            integrity = "COMPROMISED" if any(
                item.code == "INDEPENDENT_RUNTIME_COMPROMISE"
                for item in contradictions) else "UNKNOWN"
        elif contradictions and integrity == "HEALTHY":
            integrity = "DEGRADED"

        proposed = {
            "identity": snapshot["identity"],
            "observed_at": max(snapshot["observed_at"], 0),
            "goal_digest": snapshot["goal_digest"],
            # Never automatically add/remove capability claims from one outcome.
            "capability_claims": list(snapshot["capability_claims"]),
            "confidence": confidence,
            "uncertainty": uncertainty,
            "limitations": list(snapshot["limitations"]),
            "anomalies": anomaly_codes,
            "integrity_state": integrity,
            "experience_refs": sorted(set(snapshot["experience_refs"]) | set(refs)),
        }
        return MetacognitiveAssessment(tuple(contradictions), proposed, tuple(sorted(set(refs))))
