"""Approval copilot: a short, explainable risk brief for the human approver.

Deterministic by default (template over the engine's findings); if
``RISK_LLM=1`` and an OpenAI-compatible endpoint is configured, the LLM rewrites
it in plain language. The recommendation itself always comes from the engine,
never from the LLM.
"""

from __future__ import annotations

from typing import Any


def recommendation(score: float) -> str:
    if score >= 0.8:
        return "DENY"
    if score >= 0.5:
        return "REVIEW CAREFULLY"
    return "LIKELY SAFE"


def build_brief(*, agent_id: str, action: str, resource: str, intent_text: str | None,
                policy_decision: str, policy_reasons: list[str], score: float,
                intent: dict[str, Any] | None, anomaly: dict[str, Any] | None,
                tainted_by: str | None) -> str:
    lines = [f"Agent '{agent_id}' wants {action} on {resource}."]
    lines.append(f"User's task: \"{intent_text}\"." if intent_text else "No user task was registered for this request.")
    lines.append(f"Policy said {policy_decision} ({', '.join(policy_reasons) or 'no reasons'}).")
    if intent:
        lines.append(f"AI intent check: {intent.get('explanation', '')}")
    if tainted_by:
        lines.append(f"Warning: earlier in this task the agent read {tainted_by}, which contained prompt-injection text.")
    if anomaly and anomaly.get("signals"):
        lines.append("Unusual behaviour: " + ", ".join(anomaly["signals"]).replace("_", " ") + ".")
    lines.append(f"Risk {score:.2f} -> recommendation: {recommendation(score)}.")
    return " ".join(lines)
