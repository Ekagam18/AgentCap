"""Persistence for the AI Risk Engine: user intents, lease->intent links,
agent quarantines and the hash-chained risk assessment log."""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

from broker.approvals import sanitize_text
from broker.audit_chain import RISK_FIELDS, compute_chain_hash, previous_chain_hash
from broker.database import DEFAULT_DB, _insert_audit_event, connect

DEFAULT_INTENT_TTL_SECONDS = 1800
MAX_INTENT_CHARS = 1000


# --- intents --------------------------------------------------------------------


def create_intent(*, agent_id: str, text: str, created_by: str, ttl_seconds: int = DEFAULT_INTENT_TTL_SECONDS,
                  db_path: Any = DEFAULT_DB) -> dict:
    intent_id = f"int_{secrets.token_urlsafe(16)}"
    now = time.time()
    clean = sanitize_text(text, MAX_INTENT_CHARS) or ""
    with connect(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO intents (intent_id, agent_id, text, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?)",
            (intent_id, agent_id, clean, created_by, now, now + ttl_seconds),
        )
        _insert_audit_event(conn, "intent_registered", None, None, None, "registered", agent_id=agent_id,
                            detail=intent_id[:64])
    return {"intent_id": intent_id, "agent_id": agent_id, "text": clean, "created_at": now,
            "expires_at": now + ttl_seconds}


def get_intent(intent_id: str, db_path: Any = DEFAULT_DB) -> dict | None:
    if not intent_id or len(intent_id) > 128:
        return None
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM intents WHERE intent_id = ?", (intent_id,)).fetchone()
    return dict(row) if row else None


def resolve_intent(intent_id: str | None, agent_id: str, db_path: Any = DEFAULT_DB) -> tuple[dict | None, str | None]:
    """(intent, error). error is None, 'unknown', 'expired' or 'other_agent'."""
    if not intent_id:
        return None, None
    intent = get_intent(intent_id, db_path)
    if intent is None:
        return None, "unknown"
    if intent["expires_at"] <= time.time():
        return None, "expired"
    if intent["agent_id"] != agent_id:
        return None, "other_agent"
    return intent, None


def link_lease(lease_id: str, intent_id: str, db_path: Any = DEFAULT_DB) -> None:
    with connect(db_path) as conn:
        conn.execute("INSERT OR REPLACE INTO lease_intents (lease_id, intent_id) VALUES (?, ?)", (lease_id, intent_id))
        conn.commit()


def intent_for_lease(lease_id: str | None, db_path: Any = DEFAULT_DB) -> str | None:
    if not lease_id:
        return None
    with connect(db_path) as conn:
        row = conn.execute("SELECT intent_id FROM lease_intents WHERE lease_id = ?", (lease_id,)).fetchone()
    return row[0] if row else None


def taint_intent(intent_id: str, source: str, db_path: Any = DEFAULT_DB) -> None:
    with connect(db_path) as conn:
        conn.execute("UPDATE intents SET tainted_by = COALESCE(tainted_by, ?) WHERE intent_id = ?",
                     (source[:256], intent_id))
        conn.commit()


def list_intents(db_path: Any = DEFAULT_DB, limit: int = 20) -> list[dict]:
    with connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM intents ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


# --- quarantine -----------------------------------------------------------------


def active_quarantine(agent_id: str, db_path: Any = DEFAULT_DB) -> dict | None:
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM quarantines WHERE agent_id = ? AND released_at IS NULL AND until > ?",
            (agent_id, time.time()),
        ).fetchone()
    return dict(row) if row else None


def quarantine_agent(agent_id: str, reason: str, seconds: int, db_path: Any = DEFAULT_DB) -> None:
    now = time.time()
    with connect(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT OR REPLACE INTO quarantines (agent_id, reason, since, until, released_at) VALUES (?,?,?,?,NULL)",
            (agent_id, reason[:256], now, now + seconds),
        )
        _insert_audit_event(conn, "agent_quarantined", None, None, None, "quarantined", agent_id=agent_id,
                            detail="anomalous_behavior")


def release_agent(agent_id: str, db_path: Any = DEFAULT_DB) -> bool:
    with connect(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute("UPDATE quarantines SET released_at = ? WHERE agent_id = ? AND released_at IS NULL",
                           (time.time(), agent_id))
        if cur.rowcount:
            _insert_audit_event(conn, "agent_released", None, None, None, "released", agent_id=agent_id)
        return bool(cur.rowcount)


def list_quarantines(db_path: Any = DEFAULT_DB) -> list[dict]:
    now = time.time()
    with connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM quarantines ORDER BY since DESC LIMIT 20").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["active"] = d["released_at"] is None and d["until"] > now
        out.append(d)
    return out


# --- history and assessment log ----------------------------------------------------


def recent_history(agent_id: str, window_seconds: int, db_path: Any = DEFAULT_DB) -> list[dict]:
    """The agent's recent decisions, with AI reasons merged in, for anomaly scoring."""
    since = time.time() - window_seconds
    with connect(db_path) as conn:
        # An administrator's release starts a fresh window, so the agent is not
        # re-quarantined for behaviour that was already reviewed.
        released = conn.execute(
            "SELECT MAX(released_at) FROM quarantines WHERE agent_id = ?", (agent_id,)
        ).fetchone()[0]
        if released:
            since = max(since, released)
        rows = conn.execute(
            "SELECT decision, resource, reasons FROM decision_log WHERE agent_id = ? AND timestamp >= ? "
            "ORDER BY rowid DESC LIMIT 500",
            (agent_id, since),
        ).fetchall()
    return [dict(r) for r in rows]


def record_assessment(*, agent_id: str, intent_id: str | None, action: str, resource: str, policy_decision: str,
                      risk: dict, final_decision: str, mode: str, approval_id: str | None, latency_ms: float,
                      db_path: Any = DEFAULT_DB) -> dict:
    record = {
        "assessment_id": f"rsk_{secrets.token_urlsafe(16)}",
        "timestamp": time.time(),
        "agent_id": sanitize_text(agent_id, 128),
        "intent_id": intent_id,
        "action": sanitize_text(action, 128),
        "resource": sanitize_text(resource, 1024),
        "policy_decision": policy_decision,
        "risk_decision": risk.get("decision"),
        "final_decision": final_decision,
        "mode": mode,
        "risk_score": float(risk.get("score", 0.0)),
        "reasons": ",".join(risk.get("reasons", [])),
        "explanation": sanitize_text(risk.get("explanation", ""), 1024),
        "components": sanitize_text(json.dumps(risk.get("components", {}), sort_keys=True), 8000),
        "approval_id": approval_id,
        "latency_ms": round(latency_ms, 3),
    }
    with connect(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        chain = compute_chain_hash(previous_chain_hash(conn, "risk_assessments"), record, RISK_FIELDS)
        conn.execute(
            f"INSERT INTO risk_assessments ({', '.join(RISK_FIELDS)}, chain_hash) "
            f"VALUES ({', '.join('?' for _ in RISK_FIELDS)}, ?)",
            tuple(record[f] for f in RISK_FIELDS) + (chain,),
        )
    record["chain_hash"] = chain
    return record


def list_assessments(db_path: Any = DEFAULT_DB, limit: int = 50, agent_id: str | None = None) -> list[dict]:
    with connect(db_path) as conn:
        if agent_id:
            rows = conn.execute("SELECT * FROM risk_assessments WHERE agent_id = ? ORDER BY rowid DESC LIMIT ?",
                                (agent_id, limit)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM risk_assessments ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["components"] = json.loads(d["components"] or "{}")
        except ValueError:
            d["components"] = {}
        d["reasons"] = [x for x in (d["reasons"] or "").split(",") if x]
        out.append(d)
    return out


def assessment_for_approval(approval_id: str, db_path: Any = DEFAULT_DB) -> dict | None:
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM risk_assessments WHERE approval_id = ? ORDER BY rowid DESC LIMIT 1",
                           (approval_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    try:
        d["components"] = json.loads(d["components"] or "{}")
    except ValueError:
        d["components"] = {}
    return d
