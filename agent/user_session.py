"""The *user side* of AgentCap: register the human's task before the agent runs.

In production this call is made by the chat front-end or API that receives the
human's request, with a key the agent never sees (``USER_API_KEY`` on the
broker). The agent only receives the opaque intent id, so an agent hijacked by a
prompt injection cannot change what the user asked for.
"""

from __future__ import annotations

import os
from typing import Any

import httpx


class IntentRegistrationError(RuntimeError):
    pass


def register_intent(text: str, *, agent_id: str, broker_url: str, user_key: str, verify: Any = True,
                    ttl_seconds: int = 1800, transport: httpx.BaseTransport | None = None) -> str:
    try:
        with httpx.Client(base_url=broker_url.rstrip("/"), verify=verify, timeout=10, transport=transport,
                          trust_env=False) as http:
            r = http.post("/intents", json={"agent_id": agent_id, "text": text[:1000], "ttl_seconds": ttl_seconds},
                          headers={"X-User-Key": user_key})
    except httpx.HTTPError as exc:
        raise IntentRegistrationError(f"could not reach the broker to register the task ({type(exc).__name__})") from None
    if r.status_code != 201:
        raise IntentRegistrationError(f"intent registration refused (HTTP {r.status_code})")
    intent_id = r.json().get("intent_id")
    if not isinstance(intent_id, str) or not intent_id:
        raise IntentRegistrationError("broker returned no intent id")
    return intent_id


def intent_from_env(text: str, env: dict[str, str] | None = None) -> str | None:
    """AGENT_INTENT_ID wins; otherwise register with AGENTCAP_USER_KEY at AGENTCAP_INTENT_URL."""
    env = dict(os.environ if env is None else env)
    if env.get("AGENT_INTENT_ID"):
        return env["AGENT_INTENT_ID"]
    key, url = env.get("AGENTCAP_USER_KEY"), env.get("AGENTCAP_INTENT_URL")
    if not key or not url:
        return None
    return register_intent(text, agent_id=env.get("AGENT_ID", "agent-1"), broker_url=url, user_key=key)
