"""Hash-chained, tamper-evident audit trail.

Every row inserted into ``audit_events`` and ``decision_log`` stores
``chain_hash = SHA-256(previous_chain_hash || canonical_json(row))``. The SQLite
append-only triggers stop ordinary UPDATE/DELETE statements; the chain makes any
out-of-band edit (someone rewriting the database file directly) detectable,
because every later hash stops matching.

An attacker with write access to the file could recompute the whole chain, so
the head hash is also anchored outside the database: each audit event is
written to the structured log stream with its ``chain_hash`` (ship it to
CloudWatch / Loki), and ``export_jsonl`` writes a self-verifying JSONL copy
that can be stored in write-once storage such as S3 Object Lock.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable

__all__ = [
    "AUDIT_FIELDS",
    "DECISION_FIELDS",
    "GENESIS",
    "ChainVerification",
    "compute_chain_hash",
    "export_jsonl",
    "verify_jsonl",
    "verify_table",
]

GENESIS = "0" * 64

AUDIT_FIELDS = (
    "event_id",
    "timestamp",
    "timestamp_utc",
    "event_type",
    "task_id",
    "action",
    "resource",
    "outcome",
    "lease_id",
    "agent_id",
    "detail",
)

DECISION_FIELDS = (
    "decision_id",
    "timestamp",
    "timestamp_utc",
    "agent_id",
    "workload_id",
    "action",
    "resource",
    "decision",
    "reasons",
    "engine",
    "approval_id",
)

RISK_FIELDS = (
    "assessment_id",
    "timestamp",
    "agent_id",
    "intent_id",
    "action",
    "resource",
    "policy_decision",
    "risk_decision",
    "final_decision",
    "mode",
    "risk_score",
    "reasons",
    "explanation",
    "components",
    "approval_id",
    "latency_ms",
)

TABLE_FIELDS = {"audit_events": AUDIT_FIELDS, "decision_log": DECISION_FIELDS, "risk_assessments": RISK_FIELDS}


def canonical(record: dict[str, Any], fields: Iterable[str]) -> str:
    return json.dumps({f: record.get(f) for f in fields}, sort_keys=True, separators=(",", ":"))


def compute_chain_hash(previous: str | None, record: dict[str, Any], fields: Iterable[str]) -> str:
    prev = previous or GENESIS
    return hashlib.sha256((prev + canonical(record, fields)).encode("utf-8")).hexdigest()


def previous_chain_hash(conn: sqlite3.Connection, table: str) -> str:
    row = conn.execute(
        f"SELECT chain_hash FROM {table} WHERE chain_hash IS NOT NULL ORDER BY rowid DESC LIMIT 1"
    ).fetchone()
    return row[0] if row else GENESIS


class ChainVerification(dict):
    """{"ok": bool, "table": str, "checked": int, "legacy_unchained": int,
    "head": str, "first_bad_row": int | None, "error": str | None}"""

    @property
    def ok(self) -> bool:
        return bool(self["ok"])


def verify_table(conn: sqlite3.Connection, table: str) -> ChainVerification:
    fields = TABLE_FIELDS[table]
    cols = ", ".join(fields)
    cursor = conn.execute(f"SELECT rowid, {cols}, chain_hash FROM {table} ORDER BY rowid ASC")
    prev = GENESIS
    checked = legacy = 0
    started = False
    for row in cursor:
        rowid, *values, stored = tuple(row)
        record = dict(zip(fields, values))
        if stored is None:
            if started:
                return ChainVerification(
                    ok=False, table=table, checked=checked, legacy_unchained=legacy,
                    head=prev, first_bad_row=rowid, error="unchained_row_after_chain_start",
                )
            legacy += 1
            continue
        started = True
        expected = compute_chain_hash(prev, record, fields)
        if expected != stored:
            return ChainVerification(
                ok=False, table=table, checked=checked, legacy_unchained=legacy,
                head=prev, first_bad_row=rowid, error="hash_mismatch",
            )
        prev = stored
        checked += 1
    return ChainVerification(
        ok=True, table=table, checked=checked, legacy_unchained=legacy,
        head=prev, first_bad_row=None, error=None,
    )


def export_jsonl(conn: sqlite3.Connection, destination: str | Path, table: str = "audit_events") -> dict:
    """Write one JSON object per row, each carrying its chain hash, plus a trailer."""
    fields = TABLE_FIELDS[table]
    cols = ", ".join(fields)
    path = Path(destination)
    count = 0
    head = GENESIS
    with path.open("x", encoding="utf-8") as out:
        for row in conn.execute(f"SELECT {cols}, chain_hash FROM {table} ORDER BY rowid ASC"):
            *values, chain_hash = tuple(row)
            record = dict(zip(fields, values))
            record["chain_hash"] = chain_hash
            out.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            if chain_hash:
                head = chain_hash
            count += 1
        out.write(json.dumps({"_trailer": True, "table": table, "rows": count, "head": head}) + "\n")
    return {"path": str(path), "rows": count, "head": head, "table": table}


def verify_jsonl(source: str | Path) -> ChainVerification:
    """Verify an exported JSONL file independently of the database."""
    lines = Path(source).read_text(encoding="utf-8").splitlines()
    if not lines:
        return ChainVerification(ok=False, table="?", checked=0, legacy_unchained=0, head=GENESIS,
                                 first_bad_row=None, error="empty_file")
    trailer = json.loads(lines[-1])
    table = trailer.get("table", "audit_events")
    fields = TABLE_FIELDS[table]
    prev = GENESIS
    checked = legacy = 0
    started = False
    for index, line in enumerate(lines[:-1], start=1):
        record = json.loads(line)
        stored = record.get("chain_hash")
        if stored is None:
            if started:
                return ChainVerification(ok=False, table=table, checked=checked, legacy_unchained=legacy,
                                         head=prev, first_bad_row=index, error="unchained_row_after_chain_start")
            legacy += 1
            continue
        started = True
        if compute_chain_hash(prev, record, fields) != stored:
            return ChainVerification(ok=False, table=table, checked=checked, legacy_unchained=legacy,
                                     head=prev, first_bad_row=index, error="hash_mismatch")
        prev = stored
        checked += 1
    if trailer.get("rows") != len(lines) - 1 or trailer.get("head") != prev:
        return ChainVerification(ok=False, table=table, checked=checked, legacy_unchained=legacy,
                                 head=prev, first_bad_row=None, error="trailer_mismatch")
    return ChainVerification(ok=True, table=table, checked=checked, legacy_unchained=legacy,
                             head=prev, first_bad_row=None, error=None)
