"""ZT-AEF veto calibration reference model.

This is a research prototype, not a production authorization service.
It separates (1) calibrated control reliability from (2) per-request
session legitimacy. A request is vetoed unless both gates pass.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from math import exp, lgamma, log, isfinite
from typing import Dict, Set, Tuple

PREDICATES = ("ID", "POP", "ATT", "FRESH", "POLICY", "AUDIENCE", "GATEWAY", "RISK_OK")


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction for regularized incomplete beta (Numerical Recipes)."""
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    if abs(d) < 1e-300:
        d = 1e-300
    d = 1.0 / d
    h = d
    for m in range(1, 401):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < 1e-300: d = 1e-300
        c = 1.0 + aa / c
        if abs(c) < 1e-300: c = 1e-300
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < 1e-300: d = 1e-300
        c = 1.0 + aa / c
        if abs(c) < 1e-300: c = 1e-300
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 3e-14:
            break
    return h


def regularized_beta(x: float, a: float, b: float) -> float:
    if not (isfinite(a) and isfinite(b) and a > 0 and b > 0):
        raise ValueError("Beta parameters must be finite and positive")
    if not isfinite(x):
        raise ValueError("x must be finite")
    if x <= 0: return 0.0
    if x >= 1: return 1.0
    from math import log1p
    bt = exp(lgamma(a+b)-lgamma(a)-lgamma(b)+a*log(x)+b*log1p(-x))
    if x < (a+1)/(a+b+2):
        return bt * _betacf(a,b,x) / a
    return 1.0 - bt * _betacf(b,a,1-x) / b


def beta_quantile(p: float, a: float, b: float) -> float:
    if not isfinite(p) or not 0 < p < 1:
        raise ValueError("p must be finite and strictly between 0 and 1")
    if not (isfinite(a) and isfinite(b) and a > 0 and b > 0):
        raise ValueError("Beta parameters must be finite and positive")
    lo, hi = 0.0, 1.0
    for _ in range(100):
        mid = (lo+hi)/2
        if regularized_beta(mid,a,b) < p: lo = mid
        else: hi = mid
    return (lo+hi)/2


@dataclass(frozen=True)
class Evidence:
    event_id: str
    control: str
    success: bool
    observed_at: datetime
    dependence_group: str
    source: str

    def __post_init__(self):
        if not self.event_id or not self.dependence_group or not self.source:
            raise ValueError("Evidence needs event_id, dependence_group and source")
        if self.control not in PREDICATES:
            raise ValueError(f"Unknown control: {self.control}")
        if not isinstance(self.success, bool):
            raise ValueError("success must be a boolean")
        if self.observed_at.tzinfo is None or self.observed_at.utcoffset() is None:
            raise ValueError("observed_at must be timezone-aware")


@dataclass
class BetaControl:
    alpha_prior: float = 1.0
    beta_prior: float = 1.0
    evidence: Dict[str, Evidence] = field(default_factory=dict)

    def __post_init__(self):
        if not isfinite(self.alpha_prior) or not isfinite(self.beta_prior):
            raise ValueError("Beta prior parameters must be finite")
        if self.alpha_prior <= 0 or self.beta_prior <= 0:
            raise ValueError("Beta prior parameters must be positive")

    @property
    def alpha(self) -> float:
        return self.alpha_prior + sum(e.success for e in self.evidence.values())

    @property
    def beta(self) -> float:
        return self.beta_prior + sum(not e.success for e in self.evidence.values())

    def lower_bound(self, credibility: float = 0.95) -> float:
        return beta_quantile(1.0-credibility, self.alpha, self.beta)


@dataclass
class VetoCalibration:
    """Reliability gate + request gate. Fail-closed on missing/stale evidence."""
    threshold: float
    max_evidence_age_seconds: float
    credibility: float = 0.95
    controls: Dict[str, BetaControl] = field(default_factory=dict)
    seen_event_ids: Set[str] = field(default_factory=set)

    def __post_init__(self):
        if not isfinite(self.threshold) or not 0 < self.threshold < 1: raise ValueError("threshold must be finite and in (0,1)")
        if not isfinite(self.max_evidence_age_seconds) or self.max_evidence_age_seconds <= 0: raise ValueError("max evidence age must be finite and positive")
        if not isfinite(self.credibility) or not 0 < self.credibility < 1: raise ValueError("credibility must be finite and in (0,1)")
        for name in PREDICATES:
            self.controls.setdefault(name, BetaControl())

    def ingest(self, evidence: Evidence) -> None:
        if evidence.event_id in self.seen_event_ids:
            raise ValueError("duplicate evidence event_id")
        control = self.controls[evidence.control]
        # One observation per dependence group per control: correlated duplicates
        # cannot artificially inflate confidence.
        if any(e.dependence_group == evidence.dependence_group for e in control.evidence.values()):
            raise ValueError("dependent evidence already counted for this control")
        control.evidence[evidence.event_id] = evidence
        self.seen_event_ids.add(evidence.event_id)

    @staticmethod
    def _validate_now(now: datetime) -> None:
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be a timezone-aware datetime")

    def reliability(self, control: str, now: datetime) -> Tuple[float, bool, str]:
        self._validate_now(now)
        if control not in self.controls: return 0.0, False, "unknown_control"
        observations = list(self.controls[control].evidence.values())
        if not observations: return 0.0, False, "no_evidence"
        if any(e.observed_at > now for e in observations):
            return 0.0, False, "future_dated_evidence"
        fresh = [e for e in observations
                 if (now-e.observed_at).total_seconds() <= self.max_evidence_age_seconds]
        if not fresh: return 0.0, False, "stale_evidence"
        alpha = self.controls[control].alpha_prior + sum(e.success for e in fresh)
        beta = self.controls[control].beta_prior + sum(not e.success for e in fresh)
        lcb = beta_quantile(1.0-self.credibility, alpha, beta)
        return lcb, True, "current"

    def effective_posterior(self, control: str, now: datetime) -> Tuple[float, float]:
        """Beta parameters from fresh evidence only; prior retained."""
        self._validate_now(now)
        if control not in self.controls:
            raise KeyError(control)
        c = self.controls[control]
        fresh = [e for e in c.evidence.values()
                 if e.observed_at <= now and
                 (now-e.observed_at).total_seconds() <= self.max_evidence_age_seconds]
        return (c.alpha_prior + sum(e.success for e in fresh),
                c.beta_prior + sum(not e.success for e in fresh))

    def evaluate(self, request_evidence: Dict[str, bool], now: datetime) -> dict:
        self._validate_now(now)
        if not isinstance(request_evidence, dict):
            raise ValueError("request_evidence must be a dictionary")
        missing = [p for p in PREDICATES if p not in request_evidence]
        failed = [p for p in PREDICATES if request_evidence.get(p) is not True]
        reliability = {}
        vetoes = []
        for p in PREDICATES:
            lcb, current, status = self.reliability(p, now)
            alpha, beta = self.effective_posterior(p, now)
            reliability[p] = {"lcb": round(lcb, 6), "current": current,
                              "status": status, "alpha": alpha, "beta": beta}
            if not current: vetoes.append(f"RELIABILITY_{p}_{status.upper()}")
            elif lcb < self.threshold: vetoes.append(f"RELIABILITY_{p}_BELOW_THRESHOLD")
        if missing: vetoes.append("REQUEST_EVIDENCE_INCOMPLETE")
        if failed: vetoes.extend(f"SESSION_{p}_NOT_TRUE" for p in failed)
        return {
            "decision": "ALLOW" if not vetoes else "VETO",
            "vetoes": vetoes,
            "missing_predicates": missing,
            "failed_predicates": failed,
            "reliability": reliability,
            "threshold": self.threshold,
            "credibility": self.credibility,
            "policy": "ALLOW only if every reliability LCB meets threshold and all eight request predicates are exactly True",
        }
