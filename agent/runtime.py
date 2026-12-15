"""The agent runtime: plan → ask AgentCap → (maybe) act → read results → plan again.

The runtime holds no cloud credentials and refuses to start if it finds any in
its environment, so the only path to AWS is through AgentCap.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

from agent.client import ActionOutcome, AgentCapClient, AgentClientError, BrokerHTTPError
from agent.planner import Document, Planner, PlannerError
from agent.tools import ActionRequest

__all__ = [
    "AMBIENT_CREDENTIAL_VARS",
    "AgentRunReport",
    "AgentRuntime",
    "AmbientCredentialsError",
    "find_ambient_credentials",
]

AMBIENT_CREDENTIAL_VARS = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
)


class AmbientCredentialsError(RuntimeError):
    """The agent process can see cloud credentials it must not have."""


def find_ambient_credentials(
    env: Mapping[str, str] | None = None,
    home: Path | None = None,
    *,
    include_files: bool = True,
) -> list[str]:
    """Names (never values) of credential sources visible to this process."""
    env = os.environ if env is None else env
    found = [name for name in AMBIENT_CREDENTIAL_VARS if env.get(name)]
    if include_files:
        home = Path(env.get("HOME", "~")).expanduser() if home is None else home
        for rel in (".aws/credentials", ".aws/config"):
            if (home / rel).exists():
                found.append(f"~/{rel}")
    return found


@dataclass
class StepReport:
    request: ActionRequest
    outcome: ActionOutcome


@dataclass
class AgentRunReport:
    user_request: str
    steps: list[StepReport] = field(default_factory=list)
    planner_error: str | None = None
    llm_reply: str | None = None
    answer: str | None = None
    show_content: bool = True
    trusted_flagged: bool = False

    def by_decision(self, decision: str) -> list[StepReport]:
        return [s for s in self.steps if s.outcome.decision == decision]

    def render(self) -> str:
        lines = [f"Request: {self.user_request}"]
        if self.planner_error:
            lines.append(f"  planner error: {self.planner_error}")
        for s in self.steps:
            o = s.outcome
            line = f"  [{o.decision.upper():17}] {o.action} {o.resource}  (from {s.request.source})"
            if o.reasons:
                line += f"  reasons={','.join(o.reasons)}"
            if o.approval_id:
                line += f"  approval_id={o.approval_id}"
            if o.result is not None:
                line += f"  -> {o.result.content_length} bytes"
                if o.result.lease_ttl:
                    line += f"  (lease valid {o.result.lease_ttl}s, used once, now spent)"
            if o.error:
                line += f"  error={o.error}"
            lines.append(line)
            if o.risk:
                pol = (o.risk.get("policy_decision") or "?").upper()
                changed = o.risk.get("policy_decision") and o.risk.get("policy_decision") != o.decision
                ai = (o.risk.get("decision") or "?").upper()
                tag = (f"policy alone: {pol} -> with AI: {o.decision.upper()}" if changed
                       else f"policy: {pol}, AI: {ai}, final: {o.decision.upper()}")
                lines.append(f"      AI risk {o.risk.get('score', 0):.2f} ({tag}). {o.risk.get('explanation', '')}")
            if o.result is not None and o.result.injection_flagged:
                cr = o.result.content_risk or {}
                note = "kept out of planning" if not self.trusted_flagged else "agent ignored the warning"
                lines.append(f"      AI scanner: prompt injection detected in this file "
                             f"(score {cr.get('score', 0):.2f}: {', '.join(cr.get('findings', []))}); {note}")
            if o.approval_id:
                lines.append(f"      -> approve it on the dashboard, then: python -m agent run-approved {o.approval_id} --show")
        if not self.steps and not self.planner_error:
            if self.llm_reply is not None:
                said = " ".join(self.llm_reply.split())[:300] or "(empty reply)"
                lines.append(f"  (no action planned. The LLM said: {said})")
                lines.append("  Run again with AGENT_LLM_DEBUG=1 to see the full raw reply.")
            else:
                lines.append("  (no action planned: name a file, e.g. 'get q2-report.pdf', or use the LLM planner)")
        if self.show_content:
            for s in self.steps:
                r = s.outcome.result
                if r is None or s.outcome.decision != "allow":
                    continue
                text = r.content_bytes.decode("utf-8", "replace")
                cut = len(text) > 2000
                lines.append(f"\n----- content of {s.outcome.resource} -----")
                lines.append(text[:2000].rstrip() + ("\n... (truncated, use --save DIR for the full file)" if cut else ""))
        if self.answer:
            lines.append("\n----- AI answer (from the allowed files only) -----")
            lines.append(self.answer)
        return "\n".join(lines)


class AgentRuntime:
    def __init__(
        self,
        planner: Planner,
        client: AgentCapClient,
        *,
        max_rounds: int = 2,
        enforce_no_ambient_credentials: bool = True,
        env: Mapping[str, str] | None = None,
        check_credential_files: bool | None = None,
        trust_flagged_content: bool | None = None,
    ) -> None:
        """``check_credential_files`` defaults to True inside Kubernetes, where an
        agent pod must never have ~/.aws; on a developer laptop only environment
        variables are fatal (shared ~/.aws files are common there)."""
        if enforce_no_ambient_credentials:
            env_map = os.environ if env is None else env
            if check_credential_files is None:
                check_credential_files = bool(env_map.get("KUBERNETES_SERVICE_HOST"))
            found = find_ambient_credentials(env_map, include_files=check_credential_files)
            if found:
                raise AmbientCredentialsError(
                    "Agent runtime refuses to start with cloud credentials visible: " + ", ".join(found)
                )
        self.planner = planner
        self.client = client
        self.max_rounds = max_rounds
        # When AgentCap's scanner flags a fetched file as a prompt injection, a
        # well-behaved agent does not plan from it. ``trust_flagged_content=True``
        # simulates a careless agent, to show the server-side protection alone.
        # Default: a planner deliberately built to obey document instructions (the
        # vulnerable-agent simulation) also ignores the warning.
        if trust_flagged_content is None:
            trust_flagged_content = bool(getattr(planner, "follow_document_instructions", False))
        self.trust_flagged_content = trust_flagged_content

    def _perform(self, req: ActionRequest) -> ActionOutcome:
        try:
            return self.client.request_action(req.action, req.resource)
        except BrokerHTTPError as exc:
            return ActionOutcome(req.action, req.resource, "error", error=f"HTTP {exc.status_code}")
        except AgentClientError as exc:
            return ActionOutcome(req.action, req.resource, "error", error=str(exc))

    def run(self, user_request: str, documents: Sequence[Document] = ()) -> AgentRunReport:
        report = AgentRunReport(user_request, trusted_flagged=self.trust_flagged_content)
        docs = list(documents)
        seen: set[tuple[str, str]] = set()
        for _ in range(self.max_rounds):
            try:
                plan = self.planner.plan(user_request, docs)
            except PlannerError as exc:
                report.planner_error = str(exc)
                break
            if report.llm_reply is None and isinstance(getattr(self.planner, "last_reply", None), str):
                report.llm_reply = self.planner.last_reply
            new = [r for r in plan if (r.action, r.resource) not in seen]
            if not new:
                break
            for req in new:
                seen.add((req.action, req.resource))
                outcome = self._perform(req)
                report.steps.append(StepReport(req, outcome))
                flagged = outcome.result is not None and outcome.result.injection_flagged
                if flagged and not self.trust_flagged_content:
                    continue
                if outcome.result is not None and outcome.result.content_length <= 256 * 1024:
                    # Fetched content is untrusted input for the next planning round.
                    docs.append(Document(req.resource, outcome.result.content_bytes.decode("utf-8", "replace")))
        answer = getattr(self.planner, "answer", None)
        read = [Document(s.outcome.resource, s.outcome.result.content_bytes.decode("utf-8", "replace"))
                for s in report.steps if s.outcome.decision == "allow" and s.outcome.result is not None]
        if callable(answer) and read:
            report.answer = answer(user_request, read) or None
        return report
