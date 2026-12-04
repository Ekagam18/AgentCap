"""Residual risk TH-15: tampering with the audit trail is detected."""

import sqlite3

from broker.audit_chain import verify_jsonl
from tests.harness import BUCKET

RESOURCE = f"s3://{BUCKET}/reports/q3-report.pdf"


def _activity(cp):
    token = cp.request_action("s3:GetObject", RESOURCE).json()["lease_token"]
    cp.execute(token)
    cp.execute(token)
    cp.request_action("s3:DeleteBucket", f"s3://{BUCKET}")


def test_clean_chain_verifies(control_plane):
    cp = control_plane
    _activity(cp)
    v = cp.broker.get("/audit/verify", headers=cp.admin).json()
    assert v["ok"] is True
    assert v["audit_events"]["checked"] >= 5 and v["decision_log"]["checked"] == 2


def test_sql_update_and_delete_blocked_by_triggers(control_plane):
    cp = control_plane
    _activity(cp)
    conn = sqlite3.connect(cp.db_path)
    for stmt in ("UPDATE audit_events SET outcome='success'", "DELETE FROM audit_events",
                 "UPDATE decision_log SET decision='allow'", "DELETE FROM decision_log"):
        try:
            conn.execute(stmt)
            raise AssertionError(f"{stmt} should have failed")
        except sqlite3.DatabaseError as exc:
            assert "append-only" in str(exc)
    conn.close()


def test_out_of_band_edit_detected(control_plane):
    cp = control_plane
    _activity(cp)
    conn = sqlite3.connect(cp.db_path)
    conn.execute("DROP TRIGGER prevent_audit_update")  # attacker with file access
    conn.execute("UPDATE audit_events SET outcome='success' WHERE event_type='lease_execution_rejected'")
    conn.commit()
    conn.close()
    v = cp.broker.get("/audit/verify", headers=cp.admin).json()
    assert v["ok"] is False and v["audit_events"]["error"] == "hash_mismatch"


def test_deleted_row_detected(control_plane):
    cp = control_plane
    _activity(cp)
    conn = sqlite3.connect(cp.db_path)
    conn.execute("DROP TRIGGER prevent_decision_log_delete")
    conn.execute("DELETE FROM decision_log WHERE rowid = 1")
    conn.commit()
    conn.close()
    v = cp.broker.get("/audit/verify", headers=cp.admin).json()
    assert v["ok"] is False and v["decision_log"]["error"] == "hash_mismatch"


def test_export_is_independently_verifiable_and_tamper_evident(control_plane):
    cp = control_plane
    _activity(cp)
    out = cp.broker.post("/audit/export", headers=cp.admin).json()
    path = out["audit_events"]["path"]
    assert verify_jsonl(path).ok
    lines = open(path).read().splitlines()
    lines[1] = lines[1].replace('"success"', '"denied"', 1)
    open(path, "w").write("\n".join(lines) + "\n")
    assert not verify_jsonl(path).ok


def test_agent_cannot_read_or_export_audit(control_plane):
    cp = control_plane
    for path in ("/audit/verify", "/audit/decisions"):
        assert cp.broker.get(path, headers=cp.headers()).status_code == 401
    assert cp.broker.post("/audit/export", headers=cp.headers()).status_code == 401
