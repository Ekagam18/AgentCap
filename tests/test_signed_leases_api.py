"""Broker direct API: signed tokens by default, opaque compatibility mode, signing-key handling."""

import base64

import pytest
from fastapi.testclient import TestClient

import broker.main as broker_main
from broker.database import consume_lease, issue_lease, get_audit_events
from broker.tasks import create_task

ADMIN = "admin-key-0123456789"
AGENT = "agent-key-0123456789"
RES = "s3://agentcap-demo/reports/q3.txt"


class FakeS3:
    def get_object(self, Bucket, Key):
        import io

        return {"Body": io.BytesIO(b"hello"), "ContentType": "text/plain", "ETag": '"e"'}


@pytest.fixture
def client(tmp_path, monkeypatch):
    for k in ("AGENT_KEYS", "AGENT_KEYS_FILE", "LEASE_SIGNING_KEY", "LEASE_SIGNING_KEY_FILE", "LEASE_TOKEN_FORMAT",
              "LEASE_REQUIRE_SIGNED", "BROKER_REQUIRE_GATEWAY", "AGENTCAP_ENV", "AWS_ROLE_ARN", "LEASE_STORE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("ADMIN_API_KEY", ADMIN)
    monkeypatch.setenv("AGENT_API_KEY", AGENT)
    monkeypatch.setenv("AGENT_ID", "agent-1")
    monkeypatch.setenv("ALLOWED_S3_BUCKET", "agentcap-demo")
    monkeypatch.setenv("ALLOWED_S3_PREFIX", "reports/")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "db.sqlite"))
    broker_main.app.dependency_overrides[broker_main.get_s3_client] = lambda: FakeS3()
    with TestClient(broker_main.app) as c:
        yield c, tmp_path / "db.sqlite"
    broker_main.app.dependency_overrides.clear()


def _lease(c):
    task = c.post("/tasks", json={"action": "s3:GetObject", "resource": RES}, headers={"X-Admin-Key": ADMIN}).json()
    r = c.post("/leases", json={"task_id": task["task_id"], "action": "s3:GetObject", "resource": RES},
               headers={"X-Agent-Key": AGENT})
    assert r.status_code == 201
    return r.json()["lease_token"]


def _exec(c, token):
    return c.post("/leases/execute", json={"lease_token": token}, headers={"X-Agent-Key": AGENT})


def test_default_tokens_are_signed_and_single_use(client):
    c, _ = client
    token = _lease(c)
    assert token.startswith("acl1.") and len(token) < 1024
    assert _exec(c, token).status_code == 200
    assert _exec(c, token).status_code == 403


def test_opaque_mode_still_supported(client, monkeypatch):
    c, _ = client
    monkeypatch.setenv("LEASE_TOKEN_FORMAT", "opaque")
    token = _lease(c)
    assert not token.startswith("acl1.") and len(token) == 43
    assert _exec(c, token).status_code == 200


def test_require_signed_refuses_opaque_leases(client, monkeypatch):
    c, db = client
    token = issue_lease("t1", "s3:GetObject", RES, db_path=db, agent_id="agent-1")
    monkeypatch.setenv("LEASE_REQUIRE_SIGNED", "true")
    r = _exec(c, token)
    assert r.status_code == 403
    assert get_audit_events(event_type="lease_execution_rejected", db_path=db)[-1]["outcome"] == "signature_invalid"
    monkeypatch.delenv("LEASE_REQUIRE_SIGNED")
    assert _exec(c, token).status_code == 200


def test_nonce_of_signed_lease_cannot_be_spent_as_opaque(client):
    import json

    c, db = client
    token = _lease(c)
    nonce = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))["nonce"]
    assert _exec(c, nonce).status_code == 403
    assert consume_lease(nonce, db_path=db, token_format="opaque") is None
    assert _exec(c, token).status_code == 200


def test_bad_lease_token_format_config(client, monkeypatch):
    c, _ = client
    monkeypatch.setenv("LEASE_TOKEN_FORMAT", "jwt")
    task = c.post("/tasks", json={"action": "s3:GetObject", "resource": RES}, headers={"X-Admin-Key": ADMIN}).json()
    r = c.post("/leases", json={"task_id": task["task_id"], "action": "s3:GetObject", "resource": RES},
               headers={"X-Agent-Key": AGENT})
    assert r.status_code == 500


def test_production_without_signing_key_fails_closed(client, monkeypatch):
    c, db = client
    monkeypatch.setenv("AGENTCAP_ENV", "production")
    task = c.post("/tasks", json={"action": "s3:GetObject", "resource": RES}, headers={"X-Admin-Key": ADMIN}).json()
    r = c.post("/leases", json={"task_id": task["task_id"], "action": "s3:GetObject", "resource": RES},
               headers={"X-Agent-Key": AGENT})
    assert r.status_code == 500
    assert get_audit_events(event_type="lease_issued", db_path=db) == []
    assert c.get("/ready").status_code == 500


def test_workload_restricted_key_cannot_use_direct_api(client, monkeypatch):
    c, _ = client
    monkeypatch.setenv("AGENT_KEYS", '{"agents":[{"agent_id":"agent-1","keys":[{"key":"%s"}],'
                                     '"workloads":["agentcap-agents/agent-runner"]}]}' % AGENT)
    r = c.post("/leases", json={"task_id": "x", "action": "s3:GetObject", "resource": RES},
               headers={"X-Agent-Key": AGENT})
    assert r.status_code == 403


def test_multi_agent_task_ownership(client, monkeypatch):
    c, db = client
    other = "agent-two-key-0123456789"
    monkeypatch.setenv("AGENT_KEYS", f"agent-1:{AGENT},agent-2:{other}")
    t = c.post("/tasks", json={"action": "s3:GetObject", "resource": RES, "agent_id": "agent-2"},
               headers={"X-Admin-Key": ADMIN}).json()
    assert t["agent_id"] == "agent-2"
    body = {"task_id": t["task_id"], "action": "s3:GetObject", "resource": RES}
    assert c.post("/leases", json=body, headers={"X-Agent-Key": AGENT}).status_code == 403
    assert c.post("/leases", json=body, headers={"X-Agent-Key": other}).status_code == 201
    assert c.post("/tasks", json={"action": "s3:GetObject", "resource": RES, "agent_id": "ghost"},
                  headers={"X-Admin-Key": ADMIN}).status_code == 400


def test_health_ready_metrics(client):
    c, _ = client
    assert c.get("/health").json() == {"status": "ok"}
    assert c.get("/ready").json() == {"status": "ready"}
    token = _lease(c)
    _exec(c, token)
    text = c.get("/metrics").text
    assert 'agentcap_leases_issued_total{service="broker"}' in text
    assert "agentcap_http_request_seconds" in text


def test_create_task_helper_unchanged(tmp_path):
    task = create_task("agent-1", "s3:GetObject", RES, db_path=tmp_path / "x.db")
    assert task["status"] == "approved"
