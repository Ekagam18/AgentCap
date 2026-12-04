#!/usr/bin/env python3
"""Verify or export the hash-chained audit trail directly from the broker database.

    python scripts/audit_tool.py verify [--db broker/agentcap.db]
    python scripts/audit_tool.py export --out audit-export/ [--db ...]
    python scripts/audit_tool.py verify-file audit-export/audit_events-*.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from broker.audit_chain import export_jsonl, verify_jsonl, verify_table  # noqa: E402
from broker.database import DEFAULT_DB, connect  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--db", type=Path, default=DEFAULT_DB)
    e = sub.add_parser("export")
    e.add_argument("--db", type=Path, default=DEFAULT_DB)
    e.add_argument("--out", type=Path, required=True)
    f = sub.add_parser("verify-file")
    f.add_argument("files", nargs="+", type=Path)
    args = p.parse_args()

    if args.cmd == "verify":
        with connect(args.db) as conn:
            res = {t: dict(verify_table(conn, t)) for t in ("audit_events", "decision_log")}
        print(json.dumps(res, indent=2))
        return 0 if all(r["ok"] for r in res.values()) else 1
    if args.cmd == "export":
        args.out.mkdir(parents=True, exist_ok=True)
        stamp = int(time.time())
        with connect(args.db) as conn:
            for t in ("audit_events", "decision_log"):
                print(json.dumps(export_jsonl(conn, args.out / f"{t}-{stamp}.jsonl", t)))
        return 0
    ok = True
    for path in args.files:
        r = verify_jsonl(path)
        ok &= r.ok
        print(path, json.dumps(dict(r)))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
