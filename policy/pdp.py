"""Policy Decision Point client: OPA over HTTP with a fail-closed fallback.

``OPA_URL`` set
    POST ``{OPA_URL}/v1/data/agentcap/authz/decision``. Any transport error,
    non-200 status, or malformed result is treated as "OPA unavailable".
``OPA_FALLBACK``
    ``python`` (default): evaluate the embedded mirror in ``policy.engine``,
    which is itself default-deny. ``deny``: refuse everything while OPA is down.
``OPA_URL`` unset
    Embedded evaluation only (laptop and unit-test mode).
"""

from __future__ import annotations

import logging
import os
from typing import Any, Mapping

import httpx

from policy.engine import DECISIONS, DECISION_DENY, Decision, PolicyConfig, evaluate

__all__ = ["PolicyDecisionPoint"]

logger = logging.getLogger(__name__)

OPA_DECISION_PATH = "/v1/data/agentcap/authz/decision"


class PolicyDecisionPoint:
    def __init__(
        self,
        config: PolicyConfig,
        *,
        opa_url: str | None = None,
        fallback: str = "python",
        timeout: float = 2.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if fallback not in {"python", "deny"}:
            raise ValueError("OPA_FALLBACK must be 'python' or 'deny'")
        self.config = config
        self.opa_url = opa_url.rstrip("/") if opa_url else None
        self.fallback = fallback
        self._http = (
            httpx.Client(timeout=timeout, transport=transport, trust_env=False) if self.opa_url else None
        )

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None, **kwargs: Any) -> PolicyDecisionPoint:
        env = os.environ if env is None else env
        return cls(
            PolicyConfig.from_env(env),
            opa_url=(env.get("OPA_URL") or "").strip() or None,
            fallback=(env.get("OPA_FALLBACK") or "python").strip().lower(),
            **kwargs,
        )

    def build_input(self, action: str, resource: str, agent_id: str | None, workload: Mapping | None) -> dict:
        return {
            "action": action,
            "resource": resource,
            "agent_id": agent_id,
            "workload": dict(workload) if workload else None,
            "config": self.config.to_input(),
        }

    def _query_opa(self, payload: dict) -> Decision:
        assert self._http is not None
        response = self._http.post(f"{self.opa_url}{OPA_DECISION_PATH}", json={"input": payload})
        if response.status_code != 200:
            raise RuntimeError(f"OPA returned HTTP {response.status_code}")
        result = response.json().get("result")
        if not isinstance(result, dict):
            raise RuntimeError("OPA returned no decision")
        decision = result.get("decision")
        reasons = result.get("reasons", [])
        if decision not in DECISIONS or not isinstance(reasons, list) or not all(
            isinstance(r, str) for r in reasons
        ):
            raise RuntimeError("OPA returned a malformed decision")
        return Decision(decision, tuple(reasons), engine="opa")

    def evaluate(
        self,
        action: str,
        resource: str,
        *,
        agent_id: str | None = None,
        workload: Mapping | None = None,
    ) -> Decision:
        if self.opa_url:
            try:
                return self._query_opa(self.build_input(action, resource, agent_id, workload))
            except Exception as exc:  # any OPA problem → fail closed below
                logger.warning("OPA unavailable, using fallback: %s", type(exc).__name__)
                if self.fallback == "deny":
                    return Decision(DECISION_DENY, ("pdp_unavailable",), engine="fail-closed")
                d = evaluate(action, resource, self.config)
                return Decision(d.decision, d.reasons, engine="python-fallback")
        return evaluate(action, resource, self.config)
