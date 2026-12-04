"""Lease replay-state backends: SQLite (default) or Redis.

``LEASE_STORE=sqlite``
    Leases live in the broker's SQLite database. Issue and consume are single
    transactions that include their audit events (the original behaviour).
``LEASE_STORE=redis`` + ``REDIS_URL``
    Lease records live in Redis with a native TTL; consumption is one atomic Lua
    script that checks the binding (agent, workload, lease id, token format) and
    deletes the key, so a lease can be spent at most once across any number of
    broker replicas. Tasks, approvals, and the audit trail stay in SQLite.
    Issue writes Redis inside the SQLite transaction, so a Redis failure rolls
    the task claim back. If the consume audit write fails after Redis deleted
    the key, the lease is burned and execution does not happen (fail closed).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Mapping, Protocol

from broker.database import (
    TOKEN_FORMAT_OPAQUE,
    TOKEN_FORMAT_SIGNED,
    consume_lease,
    issue_lease_record_for_task,
    record_audit_event,
)

__all__ = [
    "LeaseStore",
    "LeaseStoreConfigError",
    "RedisLeaseStore",
    "SQLiteLeaseStore",
    "lease_store_from_env",
]


class LeaseStoreConfigError(RuntimeError):
    """LEASE_STORE / REDIS_URL are misconfigured."""


class LeaseStore(Protocol):
    name: str

    def issue(self, task_id: str, agent_id: str, action: str, resource: str, *, ttl_seconds: float,
              workload_id: str | None, token_format: str, db_path: Any) -> dict: ...

    def consume(self, token: str, *, db_path: Any, agent_id: str | None, workload_id: str | None,
                lease_id: str | None, token_format: str | None) -> dict | None: ...


class SQLiteLeaseStore:
    name = "sqlite"

    def issue(self, task_id, agent_id, action, resource, *, ttl_seconds, workload_id, token_format, db_path):
        return issue_lease_record_for_task(
            task_id, agent_id, action, resource,
            ttl_seconds=ttl_seconds, db_path=db_path,
            workload_id=workload_id, token_format=token_format,
        )

    def consume(self, token, *, db_path, agent_id, workload_id, lease_id, token_format):
        return consume_lease(
            token, db_path=db_path, agent_id=agent_id,
            workload_id=workload_id, lease_id=lease_id, token_format=token_format,
        )


# KEYS[1] = lease key; ARGV = agent_id, workload_id, lease_id, token_format, now
_CONSUME_LUA = """
local raw = redis.call('GET', KEYS[1])
if not raw then return false end
local rec = cjson.decode(raw)
if ARGV[1] ~= '' and rec['agent_id'] ~= ARGV[1] then return false end
if ARGV[2] ~= '' and rec['workload_id'] ~= ARGV[2] then return false end
if ARGV[3] ~= '' and rec['lease_id'] ~= ARGV[3] then return false end
if ARGV[4] == 'signed' and rec['token_format'] ~= 'signed' then return false end
if ARGV[4] == 'opaque' and rec['token_format'] == 'signed' then return false end
if tonumber(rec['expires_at']) <= tonumber(ARGV[5]) then return false end
redis.call('DEL', KEYS[1])
return raw
"""


class RedisLeaseStore:
    name = "redis"

    def __init__(self, client: Any, prefix: str = "agentcap:lease:") -> None:
        self._redis = client
        self._prefix = prefix
        self._consume = client.register_script(_CONSUME_LUA)

    def _key(self, token_hash: str) -> str:
        return f"{self._prefix}{token_hash}"

    def issue(self, task_id, agent_id, action, resource, *, ttl_seconds, workload_id, token_format, db_path):
        def write_redis(record: dict) -> None:
            value = json.dumps(
                {
                    "lease_id": record["lease_id"],
                    "task_id": task_id,
                    "action": action,
                    "resource": resource,
                    "expires_at": record["expires_at"],
                    "agent_id": agent_id,
                    # cjson decodes JSON null as a sentinel, so store "" instead.
                    "workload_id": workload_id or "",
                    "token_format": token_format,
                },
                separators=(",", ":"),
            )
            ttl_ms = max(1, int(ttl_seconds * 1000))
            if not self._redis.set(self._key(record["token_hash"]), value, nx=True, px=ttl_ms):
                raise RuntimeError("Lease key already exists in Redis")

        return issue_lease_record_for_task(
            task_id, agent_id, action, resource,
            ttl_seconds=ttl_seconds, db_path=db_path,
            workload_id=workload_id, token_format=token_format,
            after_insert=write_redis,
        )

    def consume(self, token, *, db_path, agent_id, workload_id, lease_id, token_format):
        if not isinstance(token, str) or not token:
            return None
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        raw = self._consume(
            keys=[self._key(token_hash)],
            args=[
                agent_id or "",
                workload_id or "",
                lease_id or "",
                token_format or "",
                repr(time.time()),
            ],
        )
        if not raw:
            return None
        rec = json.loads(raw)
        row = {
            "lease_id": rec["lease_id"],
            "task_id": rec["task_id"],
            "action": rec["action"],
            "resource": rec["resource"],
            "expires_at": rec["expires_at"],
            "agent_id": rec["agent_id"],
        }
        # The key is already gone: if this audit write fails the lease stays
        # burned and the caller fails closed without executing.
        record_audit_event(
            event_type="lease_consumed",
            outcome="success",
            task_id=row["task_id"],
            action=row["action"],
            resource=row["resource"],
            lease_id=row["lease_id"],
            db_path=db_path,
            agent_id=row["agent_id"],
        )
        return row


_SQLITE = SQLiteLeaseStore()
_redis_stores: dict[str, RedisLeaseStore] = {}


def lease_store_from_env(env: Mapping[str, str] | None = None) -> LeaseStore:
    env = os.environ if env is None else env
    kind = (env.get("LEASE_STORE") or "sqlite").strip().lower()
    if kind == "sqlite":
        return _SQLITE
    if kind == "redis":
        url = (env.get("REDIS_URL") or "").strip()
        if not url:
            raise LeaseStoreConfigError("LEASE_STORE=redis requires REDIS_URL")
        if url not in _redis_stores:
            import redis  # imported lazily so SQLite-only installs need no Redis client

            _redis_stores[url] = RedisLeaseStore(redis.Redis.from_url(url, socket_timeout=2.0))
        return _redis_stores[url]
    raise LeaseStoreConfigError(f"Unknown LEASE_STORE {kind!r}")


# Re-exported for callers that pick formats explicitly.
TOKEN_FORMATS = (TOKEN_FORMAT_OPAQUE, TOKEN_FORMAT_SIGNED)
