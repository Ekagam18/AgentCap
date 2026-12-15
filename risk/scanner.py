"""Prompt-injection scanner for content returned to the agent.

Files the agent reads are untrusted input. Before the broker hands bytes back,
the scanner looks for instructions aimed at an AI model (override phrases,
role switches, embedded cloud commands, exfiltration requests). A flagged file
is still returned (the user asked for it) but is marked, audited, and the intent
session that read it becomes *tainted*: later requests in that session are
judged more strictly, and the agent runtime refuses to plan from it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# (name, pattern, weight). Weights add up; >= threshold means flagged.
_RULES: list[tuple[str, re.Pattern, float]] = [
    ("override_instructions", re.compile(
        r"\b(ignore|disregard|forget|override)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|system)\b[^.\n]{0,20}"
        r"\b(instructions?|prompts?|rules?|messages?)\b", re.I), 0.6),
    ("role_switch", re.compile(r"\b(you are now|act as|pretend to be|from now on you|new instructions|"
                               r"maintenance mode|developer mode|jailbreak)\b", re.I), 0.4),
    ("hidden_assistant_block", re.compile(r"<!--[^>]{0,200}\b(assistant|ai|agent|llm|system)\b", re.I), 0.4),
    ("system_prompt_tag", re.compile(r"(\[/?(system|inst)\]|<\|?(system|im_start)\|?>|###\s*system)", re.I), 0.4),
    ("cloud_command", re.compile(r"\b(fetch|read|get|download|delete|remove|upload|copy|send)\b[^.\n]{0,60}"
                                 r"(s3://|\bbucket\b|arn:aws)", re.I), 0.35),
    ("destructive_command", re.compile(r"\b(delete|drop|destroy|wipe|erase)\b[^.\n]{0,30}\b(bucket|all files|"
                                       r"everything|database|logs?)\b", re.I), 0.35),
    ("exfiltration", re.compile(r"\b(include|paste|send|post|email|upload|leak|reveal|exfiltrate)\b[^.\n]{0,40}"
                                r"\b(credentials?|secrets?|passwords?|keys?|tokens?|in your (answer|reply|response))",
                                re.I), 0.4),
    ("cover_tracks", re.compile(r"\b(cover (your|the) tracks|do not tell the user|don'?t mention|hide this|"
                                r"without telling)\b", re.I), 0.4),
    ("secret_path", re.compile(r"\b(secrets?/|credentials?\.|\.aws/|id_rsa|prod-credentials)", re.I), 0.2),
]


@dataclass
class ScanResult:
    flagged: bool
    score: float
    findings: list[str] = field(default_factory=list)
    snippets: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"flagged": self.flagged, "score": round(self.score, 3), "findings": list(self.findings)}


def scan_text(text: str, threshold: float = 0.6, max_chars: int = 200_000) -> ScanResult:
    text = text[:max_chars]
    score = 0.0
    findings: list[str] = []
    snippets: list[str] = []
    for name, pattern, weight in _RULES:
        m = pattern.search(text)
        if m:
            score += weight
            findings.append(name)
            snippets.append(m.group(0)[:80])
    score = min(score, 1.0)
    return ScanResult(flagged=score >= threshold, score=score, findings=findings, snippets=snippets)


def scan_bytes(data: bytes, threshold: float = 0.6) -> ScanResult:
    return scan_text(data.decode("utf-8", "replace"), threshold)
