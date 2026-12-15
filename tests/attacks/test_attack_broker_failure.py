"""Scenario 7: broker / dependency failures never hand out credentials."""

import httpx
from botocore.exceptions import ClientError

import broker.main as broker_main
import gateway.main as gateway_main
from tests.harness import BUCKET

RESOURCE = f"s3://{BUCKET}/reports/q3-report.pdf"
CRED_MARKERS = ("AccessKeyId", "SecretAccessKey", "SessionToken", "ASIA", "AKIA")


def _no_creds(response):
    text = response.text
    assert not any(m in text for m in CRED_MARKERS)


def test_broker_unreachable_fails_closed(control_plane):
    cp = control_plane
    dead = httpx.Client(base_url="http://127.0.0.1:9", timeout=0.5, trust_env=False)
    gateway_main.app.dependency_overrides[gateway_main.get_broker_client] = lambda: dead
    try:
        allow = cp.request_action("s3:GetObject", RESOURCE)
        assert allow.status_code == 503 and "lease_token" not in allow.text
        deny = cp.request_action("s3:DeleteBucket", f"s3://{BUCKET}")
        assert deny.status_code == 403  # a denial never turns into anything else
        assert cp.gateway.get("/ready").status_code == 503
    finally:
        dead.close()


def test_sts_failure_returns_no_credentials_and_burns_lease(control_plane):
    cp = control_plane

    class FailingSTS:
        def assume_role(self, **kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "arn:aws:iam::123:role/x"}}, "AssumeRole")

    broker_main.app.dependency_overrides[broker_main.get_sts_client] = lambda: FailingSTS()
    token = cp.request_action("s3:GetObject", RESOURCE).json()["lease_token"]
    res = cp.execute(token)
    assert res.status_code == 502
    assert res.json() == {"detail": "S3 service execution failed"}
    _no_creds(res)
    failed = cp.audit("s3_execution_failed")[-1]
    assert failed["outcome"] == "S3ServiceError" and failed["detail"] == "AccessDenied"
    broker_main.app.dependency_overrides.pop(broker_main.get_sts_client)
    assert cp.execute(token).status_code == 403  # no retry with the same lease


def test_storage_failure_during_authorization_issues_nothing(control_plane, monkeypatch):
    import sqlite3

    cp = control_plane

    def broken(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(broker_main, "create_task", broken)
    r = cp.request_action("s3:GetObject", RESOURCE)
    assert r.status_code == 503 and "lease_token" not in r.text


def test_missing_signing_key_in_production_issues_nothing(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.setenv("AGENTCAP_ENV", "production")
    monkeypatch.delenv("LEASE_SIGNING_KEY")
    r = cp.request_action("s3:GetObject", RESOURCE)
    assert r.status_code == 500 and "lease_token" not in r.text
    assert cp.audit("lease_issued") == []


def test_opa_down_falls_back_to_embedded_policy(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.setenv("OPA_URL", "http://127.0.0.1:9")
    assert cp.request_action("s3:GetObject", RESOURCE).status_code == 201
    assert cp.request_action("s3:GetObject", f"s3://{BUCKET}/secrets/x").status_code == 403
    engines = {d["engine"] for d in cp.decisions()}
    assert engines == {"python-fallback+broker"}


def test_opa_down_with_deny_fallback_refuses_everything(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.setenv("OPA_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("OPA_FALLBACK", "deny")
    r = cp.request_action("s3:GetObject", RESOURCE)
    assert r.status_code == 403 and "pdp_unavailable" in r.json()["reasons"]


def test_gateway_misconfiguration_fails_closed(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.delenv("GATEWAY_SHARED_SECRET")
    r = cp.request_action("s3:GetObject", RESOURCE)
    assert r.status_code == 500 and "lease_token" not in r.text


def test_successful_execution_never_returns_credentials(control_plane):
    cp = control_plane
    token = cp.request_action("s3:GetObject", RESOURCE).json()["lease_token"]
    res = cp.execute(token)
    assert res.status_code == 200
    _no_creds(res)
    assert set(res.json()) == {"content_base64", "content_length", "content_type", "etag", "content_risk"}
