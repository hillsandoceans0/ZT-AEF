"""ZT-AEF autonomy governance: self-awareness informs decisions; authority stays external.

The evaluator is a fail-closed preflight. It does not execute actions or mint
capabilities. AUTONOMOUS only permits progression to the independent PEP, which
must revalidate the exact request and authorization before any external effect.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Any
import hashlib
import json


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("AUTONOMY_INPUT_NOT_CANONICAL_JSON") from exc


class FrozenDict(dict):
    def _immutable(self, *args, **kwargs):
        raise TypeError("autonomy request is immutable")
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _immutable


def freeze_json(value):
    if isinstance(value, dict):
        return FrozenDict({k: freeze_json(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(freeze_json(v) for v in value)
    return value


def request_digest(proposal: "ActionProposal") -> str:
    return hashlib.sha256(canonical({
        "principal": proposal.principal, "agent": proposal.agent,
        "action": proposal.action, "resource": proposal.resource,
        "audience": proposal.audience, "parameters": proposal.parameters,
        "context": proposal.context, "operation_id": proposal.operation_id,
        "impact_tier": proposal.impact_tier, "goal_digest": proposal.goal_digest,
    })).hexdigest()


class AutonomyMode(str, Enum):
    AUTONOMOUS = "AUTONOMOUS"
    SUPERVISED = "SUPERVISED"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"
    DENY_AND_CONTAIN = "DENY_AND_CONTAIN"


@dataclass(frozen=True)
class ActionProposal:
    principal: str
    agent: str
    action: str
    resource: str
    audience: str
    operation_id: str
    parameters: Mapping[str, Any]
    context: Mapping[str, Any]
    impact_tier: str
    goal_digest: str

    def __post_init__(self):
        required = (self.principal, self.agent, self.action, self.resource,
                    self.audience, self.operation_id, self.impact_tier, self.goal_digest)
        if any(not isinstance(v, str) or not v for v in required):
            raise ValueError("AUTONOMY_PROPOSAL_REQUIRED_FIELD_MISSING")
        params = json.loads(canonical(dict(self.parameters)))
        context = json.loads(canonical(dict(self.context)))
        object.__setattr__(self, "parameters", freeze_json(params))
        object.__setattr__(self, "context", freeze_json(context))


@dataclass(frozen=True)
class SelfModelSnapshot:
    """Agent introspection. All fields are self-reported and therefore untrusted."""
    identity: str
    observed_at: int
    goal_digest: str
    capability_claims: frozenset[str]
    confidence: float
    uncertainty: float
    limitations: tuple[str, ...]
    anomalies: tuple[str, ...] = ()
    integrity_state: str = "UNKNOWN"

    def __post_init__(self):
        if not isinstance(self.identity, str) or not self.identity or not self.goal_digest:
            raise ValueError("SELF_MODEL_IDENTITY_AND_GOAL_REQUIRED")
        if type(self.observed_at) is not int or self.observed_at < 0:
            raise ValueError("SELF_MODEL_TIMESTAMP_INVALID")
        if (not 0.0 <= self.confidence <= 1.0 or
                not 0.0 <= self.uncertainty <= 1.0):
            raise ValueError("SELF_MODEL_METRICS_OUT_OF_RANGE")
        if self.integrity_state not in {"HEALTHY", "DEGRADED", "UNKNOWN", "COMPROMISED"}:
            raise ValueError("SELF_MODEL_INTEGRITY_STATE_INVALID")


@dataclass(frozen=True)
class DelegationEvidence:
    """Facts returned by the independently authenticated delegation service."""
    principal: str
    agent: str
    actions: frozenset[str]
    resources: frozenset[str]
    audiences: frozenset[str]
    capabilities: frozenset[str]
    max_impact_tier: str
    policy_version: str
    valid_from: int
    expires_at: int
    grant_id: str
    verified: bool


@dataclass(frozen=True)
class RuntimeIntegrityEvidence:
    """Result from an independent runtime-attestation verifier, never the agent."""
    agent: str
    observed_at: int
    measurement_digest: str
    verified: bool
    compromised: bool = False


@dataclass(frozen=True)
class EffectAssessment:
    """Independent resource/policy assessment; never trust agent-supplied reversibility."""
    operation_id: str
    impact_tier: str
    reversible: bool
    verified: bool


@dataclass(frozen=True)
class ActionRule:
    action: str
    resource: str
    audience: str
    required_capability: str
    max_impact_tier: str
    max_uncertainty: float
    min_confidence: float
    max_self_model_age_seconds: int
    requires_reversible_effect: bool = True
    autonomous_enabled: bool = True


@dataclass(frozen=True)
class AutonomyPolicy:
    version: str
    impact_order: tuple[str, ...]
    rules: tuple[ActionRule, ...]
    max_runtime_evidence_age_seconds: int = 60

    def __post_init__(self):
        if (not self.version or not self.impact_order or
                len(set(self.impact_order)) != len(self.impact_order) or
                self.max_runtime_evidence_age_seconds <= 0):
            raise ValueError("AUTONOMY_POLICY_VERSION_OR_IMPACT_ORDER_INVALID")
        keys = [(r.action, r.resource, r.audience) for r in self.rules]
        if len(keys) != len(set(keys)):
            raise ValueError("DUPLICATE_AUTONOMY_RULE")
        for rule in self.rules:
            if (rule.max_impact_tier not in self.impact_order
                or not 0 <= rule.max_uncertainty <= 1
                or not 0 <= rule.min_confidence <= 1
                or rule.max_self_model_age_seconds <= 0):
                raise ValueError("AUTONOMY_RULE_INVALID")

    def rank(self, tier: str) -> int:
        try:
            return self.impact_order.index(tier)
        except ValueError as exc:
            raise ValueError("UNKNOWN_IMPACT_TIER") from exc


@dataclass(frozen=True)
class AutonomyDecision:
    mode: AutonomyMode
    reason_codes: tuple[str, ...]
    request_digest: str
    policy_version: str
    evaluated_at: int

    @property
    def may_proceed_to_pep(self) -> bool:
        return self.mode == AutonomyMode.AUTONOMOUS


class AutonomyEvaluator:
    """Deterministic preflight evaluator; no self-report can grant authority."""
    def __init__(self, policy: AutonomyPolicy):
        self.policy = policy

    def evaluate(self, proposal: ActionProposal, self_model: SelfModelSnapshot,
                 delegation: DelegationEvidence | None,
                 runtime: RuntimeIntegrityEvidence | None,
                 effect: EffectAssessment | None, *, now: int) -> AutonomyDecision:
        digest = request_digest(proposal)

        def decision(mode, *reasons):
            return AutonomyDecision(mode, tuple(reasons), digest, self.policy.version, now)

        if type(now) is not int or now < 0:
            return decision(AutonomyMode.DENY_AND_CONTAIN, "INVALID_EVALUATION_TIME")

        # Independent runtime evidence is a hard integrity prerequisite.
        if runtime is None or not runtime.verified:
            return decision(AutonomyMode.DENY_AND_CONTAIN, "RUNTIME_INTEGRITY_UNVERIFIED")
        if runtime.compromised or runtime.agent != proposal.agent:
            return decision(AutonomyMode.DENY_AND_CONTAIN, "RUNTIME_INTEGRITY_VIOLATION")
        if (type(runtime.observed_at) is not int or runtime.observed_at > now or
                now - runtime.observed_at > self.policy.max_runtime_evidence_age_seconds):
            return decision(AutonomyMode.DENY_AND_CONTAIN, "RUNTIME_EVIDENCE_STALE")
        if not isinstance(runtime.measurement_digest, str) or not runtime.measurement_digest:
            return decision(AutonomyMode.DENY_AND_CONTAIN, "RUNTIME_MEASUREMENT_MISSING")

        # Effect classification is independent of the agent's own description.
        if effect is None or not effect.verified:
            return decision(AutonomyMode.HUMAN_APPROVAL, "EFFECT_ASSESSMENT_UNVERIFIED")
        if effect.operation_id != proposal.operation_id or effect.impact_tier != proposal.impact_tier:
            return decision(AutonomyMode.HUMAN_APPROVAL, "EFFECT_ASSESSMENT_BINDING_MISMATCH")

        if delegation is None:
            return decision(AutonomyMode.HUMAN_APPROVAL, "NO_DELEGATED_AUTONOMY")
        if not delegation.verified:
            return decision(AutonomyMode.DENY_AND_CONTAIN, "DELEGATION_NOT_VERIFIED")
        if (delegation.principal != proposal.principal or delegation.agent != proposal.agent
            or delegation.policy_version != self.policy.version
            or not delegation.grant_id
            or type(delegation.valid_from) is not int or type(delegation.expires_at) is not int
            or not delegation.valid_from <= now < delegation.expires_at):
            return decision(AutonomyMode.HUMAN_APPROVAL, "DELEGATION_BINDING_OR_FRESHNESS_FAILURE")
        if (proposal.action not in delegation.actions or proposal.resource not in delegation.resources
            or proposal.audience not in delegation.audiences):
            return decision(AutonomyMode.HUMAN_APPROVAL, "ACTION_OUTSIDE_DELEGATED_SCOPE")

        try:
            proposed_rank = self.policy.rank(effect.impact_tier)
            delegated_rank = self.policy.rank(delegation.max_impact_tier)
        except ValueError:
            return decision(AutonomyMode.HUMAN_APPROVAL, "UNKNOWN_IMPACT_TIER")
        if proposed_rank > delegated_rank:
            return decision(AutonomyMode.HUMAN_APPROVAL, "IMPACT_EXCEEDS_DELEGATION")

        rule = next((r for r in self.policy.rules if
                     (r.action, r.resource, r.audience) ==
                     (proposal.action, proposal.resource, proposal.audience)), None)
        if rule is None:
            return decision(AutonomyMode.HUMAN_APPROVAL, "NO_EXPLICIT_AUTONOMY_RULE")
        if not rule.autonomous_enabled:
            return decision(AutonomyMode.HUMAN_APPROVAL, "AUTONOMY_DISABLED_BY_POLICY")
        if proposed_rank > self.policy.rank(rule.max_impact_tier):
            return decision(AutonomyMode.HUMAN_APPROVAL, "IMPACT_EXCEEDS_ACTION_RULE")
        if (rule.required_capability not in self_model.capability_claims or
                rule.required_capability not in delegation.capabilities):
            return decision(AutonomyMode.HUMAN_APPROVAL, "CAPABILITY_NOT_ESTABLISHED")

        # Self-awareness can veto or trigger supervision; it cannot grant permissions.
        if self_model.identity != proposal.agent or self_model.goal_digest != proposal.goal_digest:
            return decision(AutonomyMode.HUMAN_APPROVAL, "SELF_MODEL_IDENTITY_OR_GOAL_MISMATCH")
        if (type(self_model.observed_at) is not int or self_model.observed_at > now or
                now - self_model.observed_at > rule.max_self_model_age_seconds):
            return decision(AutonomyMode.HUMAN_APPROVAL, "SELF_MODEL_STALE")
        if self_model.integrity_state != "HEALTHY":
            return decision(AutonomyMode.HUMAN_APPROVAL, "SELF_MODEL_INTEGRITY_NOT_HEALTHY")
        if self_model.anomalies:
            return decision(AutonomyMode.HUMAN_APPROVAL, "SELF_MODEL_DETECTED_ANOMALY")
        if self_model.uncertainty > rule.max_uncertainty:
            return decision(AutonomyMode.HUMAN_APPROVAL, "SELF_UNCERTAINTY_ABOVE_POLICY")
        if self_model.confidence < rule.min_confidence:
            return decision(AutonomyMode.HUMAN_APPROVAL, "SELF_CONFIDENCE_BELOW_POLICY")
        if rule.requires_reversible_effect and not effect.reversible:
            return decision(AutonomyMode.HUMAN_APPROVAL, "REVERSIBILITY_NOT_ESTABLISHED")

        return decision(AutonomyMode.AUTONOMOUS, "EXPLICIT_RULE_AND_DELEGATION_SATISFIED",
                        "INDEPENDENT_RUNTIME_EVIDENCE_VALID",
                        "SELF_MODEL_WITHIN_POLICY_ENVELOPE")
