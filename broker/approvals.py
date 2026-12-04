"""Policy decision log and the human approval workflow for high-risk requests.

When the PDP answers ``approval_required`` the broker stores a pending approval.
An administrator approves or denies it through the admin API. Approving an
action the broker can execute (``s3:GetObject`` inside the configured scope)
creates an approved task bound to the requesting agent; the agent then obtains
a normal one-action lease for it. Approving an action the broker cannot execute
(the executor is read-only by design) is recorded but yields no task, so no
credentials are ever minted for it.
"""

from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from broker.audit_chain import DECISION_FIELDS, compute_chain_hash, previous_chain_hash
from broker.database import (
    APPROVAL_APPROVED,
    APPROVAL_DENIED,
    APPROVAL_EXPIRED,
    APPROVAL_PENDING,
    AWS_KEY_PATTERN,
    DEFAULT_DB,
    SAFE_DETAIL_PATTERN,
    TASK_APPROVED,
    _insert_audit_event,
    connect,
)
from policy.checks import ALLOWED_ACTION, PolicyViolationError, parse_and_validate_s3_uri

__all__ = [
    "ApprovalError",
    "create_approval",
    "decide_approval",
    "get_approval",
    "list_approvals",
    "list_decisions",
    "record_decision",
    "sanitize_text",
]

DEFAULT_APPROVAL_TTL_SECONDS = 3600
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class ApprovalError(Exception):
    """``reason`` is one of not_found, not_pending, expired, invalid."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def sanitize_text(value: Any, max_len: int = 1024) -> str | None:
    """Make untrusted request text safe to store: no control chars, no AWS keys, bounded."""
    if value is None:
        return None
    text = value if isinstance(value, str) else f"<{type(value).__name__}>"
    text = _CONTROL.sub("?", text)
    text = AWS_KEY_PATTERN.sub("[redacted-aws-key]", text)
    return text[:max_len]


def _audit_scope(action: str, resource: str) -> tuple[str | None, str | None, str]:
    """Audit rows only carry action/resource that pass the strict audit validators."""
    audit_action = action if action == ALLOWED_ACTION else None
    try:
        parse_and_validate_s3_uri(resource)
        audit_resource = resource if "#" not in resource and not _CONTROL.search(resource) else None
    except (PolicyViolationError, ValueError):
        audit_resource = None
    detail = action if isinstance(action, str) and SAFE_DETAIL_PATTERN.fullmatch(action) else "unlisted_action"
    return audit_action, audit_resource, detail


def _insert_decision(conn, **fields: Any) -> dict:
    now = time.time()
    record = {
        "decision_id": f"dec_{secrets.token_urlsafe(16)}",
        "timestamp": now,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        **fields,
    }
    chain_hash = compute_chain_hash(previous_chain_hash(conn, "decision_log"), record, DECISION_FIELDS)
    conn.execute(
        f"INSERT INTO decision_log ({', '.join(DECISION_FIELDS)}, chain_hash) "
        f"VALUES ({', '.join('?' for _ in DECISION_FIELDS)}, ?)",
        tuple(record[f] for f in DECISION_FIELDS) + (chain_hash,),
    )
    record["chain_hash"] = chain_hash
    return record


def record_decision(
    *,
    agent_id: str | None,
    workload_id: str | None,
    action: Any,
    resource: Any,
    decision: str,
    reasons: Iterable[str],
    engine: str,
    approval_id: str | None = None,
    db_path: Any = DEFAULT_DB,
    conn=None,
) -> dict:
    """Append one authorization decision to the hash-chained decision log."""
    fields = dict(
        agent_id=sanitize_text(agent_id, 128),
        workload_id=sanitize_text(workload_id, 256),
        action=sanitize_text(action, 128),
        resource=sanitize_text(resource, 1024),
        decision=sanitize_text(decision, 32),
        reasons=sanitize_text(",".join(reasons), 512),
        engine=sanitize_text(engine, 32),
        approval_id=approval_id,
    )
    if conn is not None:
        return _insert_decision(conn, **fields)
    with connect(db_path) as c:
        c.execute("BEGIN IMMEDIATE")
        return _insert_decision(c, **fields)


def create_approval(
    *,
    agent_id: str,
    workload_id: str | None,
    action: str,
    resource: str,
    reasons: Iterable[str],
    engine: str,
    ttl_seconds: float = DEFAULT_APPROVAL_TTL_SECONDS,
    db_path: Any = DEFAULT_DB,
) -> dict:
    """Store a pending approval plus its decision-log and audit entries atomically."""
    reasons = list(reasons)
    approval_id = f"apr_{secrets.token_urlsafe(16)}"
    now = time.time()
    clean_action = sanitize_text(action, 128) or ""
    clean_resource = sanitize_text(resource, 1024) or ""
    with connect(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            INSERT INTO approvals (approval_id, agent_id, workload_id, action, resource, reasons,
                                   created_at, expires_at, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (approval_id, agent_id, workload_id, clean_action, clean_resource,
             ",".join(reasons), now, now + ttl_seconds, APPROVAL_PENDING),
        )
        _insert_decision(
            conn,
            agent_id=agent_id, workload_id=workload_id, action=clean_action,
            resource=clean_resource, decision="approval_required",
            reasons=",".join(reasons), engine=engine, approval_id=approval_id,
        )
        audit_action, audit_resource, detail = _audit_scope(action, resource)
        _insert_audit_event(
            conn, "approval_requested", None, audit_action, audit_resource, "pending",
            agent_id=agent_id, detail=detail,
        )
    return get_approval(approval_id, db_path=db_path)


def _row_to_dict(row) -> dict:
    d = dict(row)
    d["reasons"] = [r for r in (d.get("reasons") or "").split(",") if r]
    if d["status"] == APPROVAL_PENDING and d["expires_at"] <= time.time():
        d["status"] = APPROVAL_EXPIRED
    return d


def get_approval(approval_id: str, db_path: Any = DEFAULT_DB) -> dict | None:
    if not approval_id:
        return None
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
    return _row_to_dict(row) if row else None


def list_approvals(status: str | None = None, db_path: Any = DEFAULT_DB, limit: int = 100) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM approvals ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    items = [_row_to_dict(r) for r in rows]
    return [i for i in items if status is None or i["status"] == status]


def list_decisions(db_path: Any = DEFAULT_DB, limit: int = 100) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM decision_log ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def decide_approval(
    approval_id: str,
    *,
    approve: bool,
    decided_by: str,
    is_executable: Callable[[str, str], bool],
    task_ttl_seconds: float,
    db_path: Any = DEFAULT_DB,
) -> dict:
    """Approve or deny a pending request. Returns the updated approval.

    On approval of an executable request a task is created in the same
    transaction and its id stored on the approval.
    """
    with connect(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)).fetchone()
        if row is None:
            raise ApprovalError("not_found", "Approval not found")
        if row["status"] != APPROVAL_PENDING:
            raise ApprovalError("not_pending", f"Approval is already {row['status']}")
        now = time.time()
        if row["expires_at"] <= now:
            conn.execute(
                "UPDATE approvals SET status = ?, decided_at = ? WHERE approval_id = ? AND status = ?",
                (APPROVAL_EXPIRED, now, approval_id, APPROVAL_PENDING),
            )
            conn.commit()
            raise ApprovalError("expired", "Approval request has expired")

        action, resource, agent_id = row["action"], row["resource"], row["agent_id"]
        audit_action, audit_resource, detail = _audit_scope(action, resource)
        task_id = None
        if approve:
            if is_executable(action, resource):
                task_id = f"task_{secrets.token_urlsafe(16)}"
                conn.execute(
                    """INSERT INTO tasks (task_id, agent_id, action, resource, created_at, expires_at, status)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (task_id, agent_id, action, resource, now, now + task_ttl_seconds, TASK_APPROVED),
                )
                _insert_audit_event(
                    conn, "task_registered", task_id, action, resource, "success", agent_id=agent_id,
                )
                outcome = "approved"
            else:
                outcome = "not_executable"
            new_status = APPROVAL_APPROVED
            event_type = "approval_granted"
        else:
            new_status = APPROVAL_DENIED
            event_type = "approval_denied"
            outcome = "denied"

        conn.execute(
            "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, task_id = ? "
            "WHERE approval_id = ? AND status = ?",
            (new_status, now, decided_by, task_id, approval_id, APPROVAL_PENDING),
        )
        _insert_audit_event(
            conn, event_type, task_id, audit_action, audit_resource, outcome,
            agent_id=agent_id, detail=detail,
        )
    result = get_approval(approval_id, db_path=db_path)
    result["executable"] = task_id is not None if approve else False
    return result
