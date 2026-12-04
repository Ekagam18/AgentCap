#!/usr/bin/env python3
"""Mint a dev workload token (WORKLOAD_IDENTITY_MODE=dev) for local runs.

    export AGENT_WORKLOAD_TOKEN=$(python scripts/issue_workload_token.py --pod agent-pod-a --uid uid-a)
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shared.workload import issue_dev_workload_token  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--namespace", default="agentcap-agents")
    p.add_argument("--service-account", default="agent-runner")
    p.add_argument("--pod", default="agent-pod-a")
    p.add_argument("--uid", default="uid-a")
    p.add_argument("--ttl", type=int, default=3600)
    args = p.parse_args()
    secret = os.environ.get("WORKLOAD_DEV_SECRET")
    if not secret:
        p.error("set WORKLOAD_DEV_SECRET")
    print(issue_dev_workload_token(secret, namespace=args.namespace, service_account=args.service_account,
                                   pod_name=args.pod, pod_uid=args.uid, ttl_seconds=args.ttl))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
