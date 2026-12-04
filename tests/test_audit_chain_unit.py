"""Hash-chain behaviour at the database layer, including legacy (pre-chain) rows."""

import sqlite3

from broker.audit_chain import GENESIS, compute_chain_hash, verify_table, AUDIT_FIELDS
from broker.database import connect, get_audit_events, record_audit_event


def test_chain_links_every_event(tmp_path):
    db = tmp_path / "a.db"
    for _ in range(3):
        record_audit_event("lease_denied", "denied", task_id="t", db_path=db, detail="x")
    with connect(db) as conn:
        rows = conn.execute("SELECT * FROM audit_events ORDER BY rowid").fetchall()
        prev = GENESIS
        for r in rows:
            assert r["chain_hash"] == compute_chain_hash(prev, dict(r), AUDIT_FIELDS)
            prev = r["chain_hash"]
        assert verify_table(conn, "audit_events").ok


def test_legacy_rows_before_chain_are_tolerated(tmp_path):
    db = tmp_path / "legacy.db"
    raw = sqlite3.connect(db)
    raw.execute("""CREATE TABLE audit_events (event_id TEXT PRIMARY KEY, timestamp REAL NOT NULL,
        timestamp_utc TEXT NOT NULL, event_type TEXT NOT NULL, task_id TEXT, action TEXT, resource TEXT,
        outcome TEXT NOT NULL, lease_id TEXT, agent_id TEXT, detail TEXT)""")
    raw.execute("INSERT INTO audit_events VALUES ('old',1,'t','lease_denied','t',NULL,NULL,'denied',NULL,NULL,NULL)")
    raw.commit()
    raw.close()
    record_audit_event("lease_denied", "denied", task_id="t2", db_path=db)
    assert len(get_audit_events(db_path=db)) == 2
    with connect(db) as conn:
        v = verify_table(conn, "audit_events")
    assert v.ok and v["legacy_unchained"] == 1 and v["checked"] == 1


def test_unchained_row_after_chain_start_is_flagged(tmp_path):
    db = tmp_path / "x.db"
    record_audit_event("lease_denied", "denied", db_path=db)
    raw = sqlite3.connect(db)
    raw.execute("INSERT INTO audit_events (event_id,timestamp,timestamp_utc,event_type,outcome) "
                "VALUES ('forged',1,'t','lease_issued','success')")
    raw.commit()
    raw.close()
    with connect(db) as conn:
        assert verify_table(conn, "audit_events")["error"] == "unchained_row_after_chain_start"
