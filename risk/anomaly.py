"""Behavioural anomaly scoring over an agent's recent authorization history.

A single request can look harmless while the *sequence* is not: a compromised
agent walking every file in scope, hammering denied resources, or repeatedly
drifting away from its task. The detector turns the agent's recent decisions into
features and an explainable score. A score over the quarantine threshold
quarantines the agent: every request is denied until an administrator releases
it (or the quarantine times out).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AnomalyConfig:
    window_seconds: int = 300
    max_requests: int = 40          # burst
    max_distinct_resources: int = 8  # enumeration / scraping
    min_denies: int = 5              # probing
    deny_ratio: float = 0.5
    max_drift: int = 3               # repeated off-task requests


@dataclass
class AnomalyScore:
    score: float
    features: dict[str, Any]
    signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"score": round(self.score, 3), "features": self.features, "signals": list(self.signals)}


def score_history(history: list[dict[str, Any]], cfg: AnomalyConfig | None = None,
                  pending: dict[str, Any] | None = None) -> AnomalyScore:
    """``history``: recent decisions of one agent (dicts with decision, resource, reasons).

    ``pending`` is the request being judged now; it counts towards the features.
    """
    cfg = cfg or AnomalyConfig()
    rows = list(history) + ([pending] if pending else [])
    total = len(rows)
    denies = sum(1 for r in rows if r.get("decision") == "deny")
    resources = {r.get("resource") for r in rows if r.get("resource")}
    drift = sum(1 for r in rows if "intent_drift" in str(r.get("reasons") or ""))
    features = {
        "requests": total, "denies": denies, "distinct_resources": len(resources), "intent_drift": drift,
        "deny_ratio": round(denies / total, 2) if total else 0.0, "window_seconds": cfg.window_seconds,
    }
    score = 0.0
    signals: list[str] = []
    if total > cfg.max_requests:
        score += 0.4
        signals.append("request_burst")
    if len(resources) > cfg.max_distinct_resources:
        score += 0.4
        signals.append("resource_enumeration")
    if denies >= cfg.min_denies and total and denies / total >= cfg.deny_ratio:
        score += 0.4
        signals.append("repeated_denials")
    if drift >= cfg.max_drift:
        score += 0.45
        signals.append("repeated_intent_drift")
    return AnomalyScore(min(score, 1.0), features, signals)
