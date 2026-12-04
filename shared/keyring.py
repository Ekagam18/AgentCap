"""Multi-agent API key ring with rotation support.

The original broker accepted a single ``AGENT_API_KEY`` bound to ``AGENT_ID``.
This module keeps that mode working and adds a key ring where every agent can
hold several keys at once (so a key can be rotated without downtime) and can be
restricted to specific Kubernetes workloads (``namespace/serviceaccount``).

Configuration, first match wins:

* ``AGENT_KEYS_FILE``: path to a JSON key ring (see ``docs/key-management.md``).
* ``AGENT_KEYS``: the same JSON inline, or the short form
  ``agent-1:key-a,agent-1:key-b,agent-2:key-c``.
* ``AGENT_API_KEY`` + ``AGENT_ID``: legacy single-agent mode.

Key ring entries may store ``sha256`` digests instead of plaintext keys, so the
file mounted into the gateway never has to contain a usable secret.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

__all__ = [
    "AgentKey",
    "AgentKeyRing",
    "KeyRingConfigError",
    "digest_key",
]

MIN_KEY_LENGTH = 16


class KeyRingConfigError(ValueError):
    """The key ring configuration is malformed."""


def digest_key(key: str) -> str:
    """Return the hex SHA-256 digest used to store and compare agent keys."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _parse_time(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise KeyRingConfigError("not_after must be an ISO-8601 time or epoch seconds")
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
        except ValueError:
            raise KeyRingConfigError(f"Invalid not_after time: {value!r}") from None
    raise KeyRingConfigError("not_after must be an ISO-8601 time or epoch seconds")


@dataclass(frozen=True, slots=True)
class AgentKey:
    agent_id: str
    key_id: str
    digest: str = field(repr=False)
    not_after: float | None = None
    workloads: tuple[str, ...] = ()

    def is_active(self, now: float) -> bool:
        return self.not_after is None or now < self.not_after

    def allows_workload(self, service_account_ref: str | None) -> bool:
        """True when the key is not workload-restricted or the workload matches."""
        if not self.workloads:
            return True
        return service_account_ref is not None and service_account_ref in self.workloads


class AgentKeyRing:
    """Authenticate presented agent keys against every configured key."""

    def __init__(self, keys: list[AgentKey], *, legacy: bool = False) -> None:
        if not keys:
            raise KeyRingConfigError("Key ring must contain at least one key")
        self._keys = tuple(keys)
        self.legacy = legacy

    @property
    def agent_ids(self) -> frozenset[str]:
        return frozenset(k.agent_id for k in self._keys)

    def keys_for(self, agent_id: str) -> tuple[AgentKey, ...]:
        return tuple(k for k in self._keys if k.agent_id == agent_id)

    def authenticate(self, presented: str | None, now: float | None = None) -> AgentKey | None:
        """Return the matching active key or None.

        Every configured digest is compared with ``hmac.compare_digest`` so the
        time taken does not reveal which key, if any, was close.
        """
        if not isinstance(presented, str) or not presented:
            return None
        now = time.time() if now is None else now
        presented_digest = digest_key(presented)
        match: AgentKey | None = None
        for key in self._keys:
            if hmac.compare_digest(presented_digest, key.digest) and match is None:
                match = key
        if match is None or not match.is_active(now):
            return None
        return match

    # -- construction ------------------------------------------------------

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> AgentKeyRing:
        agents = data.get("agents") if isinstance(data, Mapping) else None
        if not isinstance(agents, list) or not agents:
            raise KeyRingConfigError("Key ring JSON must contain a non-empty 'agents' list")
        keys: list[AgentKey] = []
        for agent in agents:
            if not isinstance(agent, Mapping):
                raise KeyRingConfigError("Each agent entry must be an object")
            agent_id = agent.get("agent_id")
            if not isinstance(agent_id, str) or not agent_id.strip():
                raise KeyRingConfigError("agent_id must be a non-empty string")
            workloads = agent.get("workloads", [])
            if not isinstance(workloads, list) or not all(
                isinstance(w, str) and w.count("/") == 1 for w in workloads
            ):
                raise KeyRingConfigError("workloads must be a list of 'namespace/serviceaccount'")
            agent_keys = agent.get("keys")
            if not isinstance(agent_keys, list) or not agent_keys:
                raise KeyRingConfigError(f"Agent {agent_id!r} must have at least one key")
            for index, entry in enumerate(agent_keys):
                if not isinstance(entry, Mapping):
                    raise KeyRingConfigError("Each key entry must be an object")
                kid = entry.get("kid") or f"key-{index}"
                if "sha256" in entry:
                    digest = str(entry["sha256"]).lower()
                    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                        raise KeyRingConfigError("sha256 must be a 64-character hex digest")
                elif "key" in entry:
                    plaintext = entry["key"]
                    if not isinstance(plaintext, str) or len(plaintext) < MIN_KEY_LENGTH:
                        raise KeyRingConfigError(
                            f"Agent keys must be at least {MIN_KEY_LENGTH} characters"
                        )
                    digest = digest_key(plaintext)
                else:
                    raise KeyRingConfigError("Key entry needs 'sha256' or 'key'")
                keys.append(
                    AgentKey(
                        agent_id=agent_id.strip(),
                        key_id=str(kid),
                        digest=digest,
                        not_after=_parse_time(entry.get("not_after")),
                        workloads=tuple(workloads),
                    )
                )
        return cls(keys)

    @classmethod
    def from_short_form(cls, raw: str) -> AgentKeyRing:
        keys: list[AgentKey] = []
        for index, item in enumerate(part.strip() for part in raw.split(",")):
            if not item:
                continue
            agent_id, sep, key = item.partition(":")
            if not sep or not agent_id.strip() or len(key) < MIN_KEY_LENGTH:
                raise KeyRingConfigError(
                    "AGENT_KEYS short form is 'agent-id:key,...' with keys of 16+ characters"
                )
            keys.append(AgentKey(agent_id.strip(), f"key-{index}", digest_key(key)))
        return cls(keys)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> AgentKeyRing | None:
        """Build the key ring from the environment; None when nothing is configured."""
        env = os.environ if env is None else env
        path = (env.get("AGENT_KEYS_FILE") or "").strip()
        if path:
            try:
                data = json.loads(Path(path).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise KeyRingConfigError(
                    f"AGENT_KEYS_FILE could not be read ({type(exc).__name__})"
                ) from None
            return cls.from_mapping(data)

        inline = (env.get("AGENT_KEYS") or "").strip()
        if inline:
            if inline.startswith("{"):
                try:
                    return cls.from_mapping(json.loads(inline))
                except json.JSONDecodeError:
                    raise KeyRingConfigError("AGENT_KEYS is not valid JSON") from None
            return cls.from_short_form(inline)

        legacy_key = env.get("AGENT_API_KEY")
        if legacy_key:
            agent_id = env.get("AGENT_ID", "agent-default")
            return cls([AgentKey(agent_id, "legacy", digest_key(legacy_key))], legacy=True)
        return None
