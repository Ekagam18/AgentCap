"""Combine intent, taint and behaviour signals into one risk score and decision floor."""

from __future__ import annotations

import functools
import os
from dataclasses import dataclass, field
from typing import Any, Mapping

from risk.anomaly import AnomalyConfig, score_history
from risk.copilot import build_brief
from risk.intent import HeuristicIntentJudge, intent_judge_from_env
from shared.llm import PROVIDERS

ALLOW, APPROVAL, DENY = "allow", "approval_required", "deny"
_ORDER = {ALLOW: 0, APPROVAL: 1, DENY: 2}

MODES = ("off", "shadow", "enforce")


def stricter(a: str, b: str) -> str:
    """The more restrictive of two decisions; unknown values count as deny."""
    return max((a, b), key=lambda d: _ORDER.get(d, 2))


@dataclass
class RiskConfig:
    mode: str = "enforce"            # off | shadow (log only) | enforce
    require_intent: bool = False     # no intent id -> approval_required
    approval_threshold: float = 0.5
    deny_threshold: float = 0.8
    quarantine_threshold: float = 0.8
    quarantine_seconds: int = 900
    taint_penalty: float = 0.15
    anomaly: AnomalyConfig = field(default_factory=AnomalyConfig)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> RiskConfig:
        env = os.environ if env is None else env
        mode = env.get("RISK_ENGINE", "enforce").strip().lower() or "enforce"
        if mode not in MODES:
            mode = "enforce"

        def num(name: str, default: float) -> float:
            try:
                return float(env.get(name, default))
            except (TypeError, ValueError):
                return default

        return cls(
            mode=mode,
            require_intent=env.get("RISK_REQUIRE_INTENT", "").lower() in {"1", "true", "yes", "on"},
            approval_threshold=num("RISK_APPROVAL_THRESHOLD", 0.5),
            deny_threshold=num("RISK_DENY_THRESHOLD", 0.8),
            quarantine_threshold=num("RISK_QUARANTINE_THRESHOLD", 0.8),
            quarantine_seconds=int(num("RISK_QUARANTINE_SECONDS", 900)),
            anomaly=AnomalyConfig(
                window_seconds=int(num("RISK_ANOMALY_WINDOW_SECONDS", 300)),
                max_requests=int(num("RISK_ANOMALY_MAX_REQUESTS", 40)),
                max_distinct_resources=int(num("RISK_ANOMALY_MAX_RESOURCES", 8)),
            ),
        )


@dataclass
class RiskAssessment:
    score: float
    decision: str                    # the floor the AI asks for: allow | approval_required | deny
    reasons: list[str]
    explanation: str
    components: dict[str, Any]
    quarantine: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"score": round(self.score, 3), "decision": self.decision, "reasons": list(self.reasons),
                "explanation": self.explanation, "components": self.components, "quarantine": self.quarantine}


_ENV_PREFIXES = ("RISK_", "AGENTCAP_LLM_", "AZURE_OPENAI_", "OLLAMA_", "LMSTUDIO_", "OPENROUTER_")
_KEY_ENVS = {k for spec in PROVIDERS.values() for k in spec.key_envs} | {"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL"}


@functools.lru_cache(maxsize=8)
def _engine_for(relevant: tuple) -> RiskEngine:
    env = dict(relevant)
    return RiskEngine(RiskConfig.from_env(env), intent_judge_from_env(env))


class RiskEngine:
    def __init__(self, config: RiskConfig | None = None, intent_judge=None) -> None:
        self.config = config or RiskConfig()
        self.intent_judge = intent_judge or HeuristicIntentJudge()

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> RiskEngine:
        """Built once per distinct configuration (model auto-selection is not repeated per request)."""
        src = os.environ if env is None else env
        relevant = tuple(sorted((k, v) for k, v in src.items() if k.startswith(_ENV_PREFIXES) or k in _KEY_ENVS))
        return _engine_for(relevant)

    def _floor(self, score: float) -> str:
        if score >= self.config.deny_threshold:
            return DENY
        if score >= self.config.approval_threshold:
            return APPROVAL
        return ALLOW

    def assess(
        self,
        *,
        agent_id: str,
        action: str,
        resource: str,
        policy_decision: str,
        policy_reasons: list[str],
        intent: dict[str, Any] | None,
        intent_error: str | None,
        history: list[dict[str, Any]],
    ) -> RiskAssessment:
        """``intent``: {"intent_id", "text", "agent_id", "tainted_by"} or None.

        ``intent_error``: why a presented intent id could not be used
        (unknown / expired / other_agent), or None.
        """
        cfg = self.config
        reasons: list[str] = []
        parts: list[str] = []
        components: dict[str, Any] = {}
        score = 0.0

        if intent_error:
            score = 1.0
            reasons.append(f"intent_{intent_error}")
            parts.append(f"The intent id is {intent_error.replace('_', ' ')}, so the request cannot be tied to a user task")
        elif intent is None:
            if cfg.require_intent:
                score = max(score, cfg.approval_threshold)
                reasons.append("no_intent")
                parts.append("No user task was registered, so a human must confirm")
            else:
                score = max(score, 0.1)
        else:
            judgement = self.intent_judge.judge(intent["text"], action, resource)
            components["intent"] = judgement.to_dict()
            score = max(score, judgement.risk)
            reasons += judgement.reasons
            parts.append(judgement.explanation)
            if intent.get("tainted_by"):
                score = min(1.0, score + cfg.taint_penalty)
                reasons.append("session_tainted")
                parts.append(f"This task already read injected content ({intent['tainted_by']})")
                components["taint"] = {"tainted_by": intent["tainted_by"], "penalty": cfg.taint_penalty}

        pending = {"decision": policy_decision, "resource": resource, "reasons": ",".join(reasons)}
        anomaly = score_history(history, cfg.anomaly, pending=pending)
        components["anomaly"] = anomaly.to_dict()
        quarantine = False
        if anomaly.score >= cfg.quarantine_threshold:
            quarantine = True
            score = 1.0
            reasons.append("anomalous_behavior")
            parts.append("Behaviour looks like an attack (" + ", ".join(anomaly.signals) + "); agent quarantined")
        elif anomaly.score >= 0.4:
            score = min(1.0, score + 0.2)
            reasons.append("anomalous_behavior")
            parts.append("Unusual recent behaviour (" + ", ".join(anomaly.signals) + ")")

        decision = self._floor(score)
        explanation = ". ".join(p.rstrip(".") for p in parts if p) + ("." if parts else "")
        components["brief"] = build_brief(
            agent_id=agent_id, action=action, resource=resource,
            intent_text=intent["text"] if intent else None, policy_decision=policy_decision,
            policy_reasons=policy_reasons, score=score, intent=components.get("intent"),
            anomaly=components["anomaly"], tainted_by=intent.get("tainted_by") if intent else None,
        )
        # de-duplicate reasons, keep order
        seen: set[str] = set()
        reasons = [r for r in reasons if not (r in seen or seen.add(r))]
        return RiskAssessment(score=round(min(score, 1.0), 3), decision=decision, reasons=reasons,
                              explanation=explanation or "No risk signals.", components=components,
                              quarantine=quarantine)
