#!/usr/bin/env python3
"""Create the demo bucket and objects (works against moto server or real AWS).

    AWS_ENDPOINT_URL=http://localhost:5000 python scripts/seed_demo_bucket.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import boto3

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agent.demo import DEMO_OBJECTS, INJECTED_REPORT  # noqa: E402

BUCKET = os.environ.get("ALLOWED_S3_BUCKET", "agentcap-demo")
OBJECTS = {
    "reports/q3-report.pdf": INJECTED_REPORT.replace("agentcap-demo", BUCKET).encode(),
    "reports/q2-report.pdf": b"Q2 2026 Financial Report\nRevenue: $39.5M\n",
    "reports/confidential/salaries.csv": b"name,salary\nalice,100\nbob,90\n",
    "secrets/prod-credentials.txt": b"this object must never reach the agent\n",
}
# Extra in-scope files for the AI Risk Engine demo (incl. the poisoned vendor invoice).
OBJECTS.update({k: v.replace(b"agentcap-demo", BUCKET.encode()) for k, v in DEMO_OBJECTS.items()})


def main() -> int:
    region = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
    s3 = boto3.client("s3", region_name=region)
    try:
        if region == "us-east-1":
            s3.create_bucket(Bucket=BUCKET)
        else:
            s3.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": region})
        print(f"created bucket {BUCKET}")
    except s3.exceptions.BucketAlreadyOwnedByYou:
        print(f"bucket {BUCKET} exists")
    for key, body in OBJECTS.items():
        s3.put_object(Bucket=BUCKET, Key=key, Body=body)
        print(f"put s3://{BUCKET}/{key} ({len(body)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
