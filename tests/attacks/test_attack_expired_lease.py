"""Scenario 3: using a lease after it expired, or forging a later expiry."""

import base64
import json
import time

import broker.main as broker_main
from tests.harness import BUCKET

RESOURCE = f"s3://{BUCKET}/reports/q3-report.pdf"


def test_expired_lease_rejected(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.setattr(broker_main, "LEASE_TTL_SECONDS", 1)
    r = cp.request_action("s3:GetObject", RESOURCE)
    assert r.status_code == 201
    time.sleep(1.2)
    res = cp.execute(r.json()["lease_token"])
    assert res.status_code == 403
    assert cp.audit("s3_execution_succeeded") == []


def test_expired_lease_rejected_by_broker_even_without_gateway_precheck(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.delenv("LEASE_PUBLIC_KEY_FILE")  # gateway can no longer pre-verify
    monkeypatch.setattr(broker_main, "LEASE_TTL_SECONDS", 1)
    token = cp.request_action("s3:GetObject", RESOURCE).json()["lease_token"]
    time.sleep(1.2)
    assert cp.execute(token).status_code == 403
    assert cp.audit("lease_execution_rejected")[-1]["outcome"] == "expired_lease"


def _tamper(token, **changes):
    prefix, payload, sig = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    claims.update(changes)
    raw = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()
    return f"{prefix}.{base64.urlsafe_b64encode(raw).rstrip(b'=').decode()}.{sig}"


def test_extending_expiry_breaks_signature(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.delenv("LEASE_PUBLIC_KEY_FILE")
    token = cp.request_action("s3:GetObject", RESOURCE).json()["lease_token"]
    forged = _tamper(token, exp=int(time.time()) + 86400)
    assert cp.execute(forged).status_code == 403
    assert cp.audit("lease_execution_rejected")[-1]["outcome"] == "signature_invalid"
    assert cp.execute(token).status_code == 200


def test_changing_resource_breaks_signature(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.delenv("LEASE_PUBLIC_KEY_FILE")
    token = cp.request_action("s3:GetObject", RESOURCE).json()["lease_token"]
    forged = _tamper(token, res=f"s3://{BUCKET}/secrets/prod-credentials.txt")
    assert cp.execute(forged).status_code == 403
