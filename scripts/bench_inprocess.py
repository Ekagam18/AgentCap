#!/usr/bin/env python3
"""Measure end-to-end authorization latency in-process (gateway + broker + moto).

    python scripts/bench_inprocess.py [N]

Numbers exclude real network and real AWS; they show AgentCap's own overhead.
"""

from __future__ import annotations

import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class _Env:
    def __init__(self):
        import os

        self._os = os
        self.saved = {}

    def setenv(self, k, v):
        self.saved.setdefault(k, self._os.environ.get(k))
        self._os.environ[k] = v

    def delenv(self, k, raising=False):
        self.saved.setdefault(k, self._os.environ.get(k))
        self._os.environ.pop(k, None)


def main() -> int:
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    import boto3
    from fastapi.testclient import TestClient
    from moto import mock_aws

    import broker.main as broker_main
    import gateway.main as gateway_main
    from tests.harness import BUCKET, OBJECTS, ControlPlane, configure_env

    tmp = Path(tempfile.mkdtemp())
    db, key = configure_env(_Env(), tmp)
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket=BUCKET)
        for k, body in OBJECTS.items():
            s3.put_object(Bucket=BUCKET, Key=k, Body=body)
        with TestClient(broker_main.app) as b:
            gateway_main.app.dependency_overrides[gateway_main.get_broker_client] = lambda: b
            with TestClient(gateway_main.app) as g:
                cp = ControlPlane(g, b, db, s3, tmp, key)
                res = f"s3://{BUCKET}/reports/q3-report.pdf"
                auth, execu, deny = [], [], []
                for _ in range(n):
                    t0 = time.perf_counter()
                    r = cp.request_action("s3:GetObject", res)
                    t1 = time.perf_counter()
                    cp.execute(r.json()["lease_token"])
                    t2 = time.perf_counter()
                    cp.request_action("s3:GetObject", f"s3://{BUCKET}/secrets/x")
                    t3 = time.perf_counter()
                    auth.append(t1 - t0)
                    execu.append(t2 - t1)
                    deny.append(t3 - t2)

    def fmt(xs):
        xs = sorted(xs)
        return f"p50={statistics.median(xs) * 1000:.1f} ms  p95={xs[int(len(xs) * 0.95) - 1] * 1000:.1f} ms"

    print(f"n={n}")
    print(f"authorize+issue lease (allow): {fmt(auth)}")
    print(f"execute lease (STS+S3 via moto): {fmt(execu)}")
    print(f"deny decision:                 {fmt(deny)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
