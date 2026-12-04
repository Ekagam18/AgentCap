"""Gateway unit behaviour (authentication, configuration, forwarding, metrics)."""

from tests.harness import AGENT_KEYS, BUCKET

RES = f"s3://{BUCKET}/reports/q3-report.pdf"


def test_health_ready_and_metrics(control_plane):
    cp = control_plane
    assert cp.gateway.get("/health").json() == {"status": "ok"}
    assert cp.gateway.get("/ready").json() == {"status": "ready"}
    cp.request_action("s3:GetObject", RES)
    cp.request_action("s3:DeleteBucket", f"s3://{BUCKET}")
    text = cp.gateway.get("/metrics").text
    assert 'agentcap_policy_decisions_total{decision="allow",engine="python",service="gateway"}' in text
    assert 'agentcap_policy_decisions_total{decision="deny",engine="python",service="gateway"}' in text


def test_missing_agent_key_and_no_keyring(control_plane, monkeypatch):
    cp = control_plane
    r = cp.gateway.post("/v1/actions", json={"action": "s3:GetObject", "resource": RES},
                        headers={"X-Workload-Token": cp.workload_token()})
    assert r.status_code == 401
    monkeypatch.delenv("AGENT_KEYS")
    r = cp.request_action("s3:GetObject", RES)
    assert r.status_code == 500


def test_request_validation(control_plane):
    cp = control_plane
    h = cp.headers()
    assert cp.gateway.post("/v1/actions", json={"action": "s3:GetObject"}, headers=h).status_code == 422
    assert cp.gateway.post("/v1/actions", json={"action": "s3:GetObject", "resource": RES, "extra": 1},
                           headers=h).status_code == 422
    assert cp.gateway.post("/v1/actions", json={"action": "s3:GetObject", "resource": "s3://" + "a" * 2000},
                           headers=h).status_code == 422
    assert cp.gateway.post("/v1/leases/execute", json={"lease_token": "x" * 5000}, headers=h).status_code == 422


def test_workload_identity_disabled_mode_for_dev(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.setenv("WORKLOAD_IDENTITY_MODE", "disabled")
    # agent-2's key is not workload-restricted, so it works without a token in disabled mode.
    r = cp.gateway.post("/v1/actions", json={"action": "s3:GetObject", "resource": RES},
                        headers={"X-Agent-Key": AGENT_KEYS["agent-2"]})
    assert r.status_code == 201
    token = r.json()["lease_token"]
    e = cp.gateway.post("/v1/leases/execute", json={"lease_token": token}, headers={"X-Agent-Key": AGENT_KEYS["agent-2"]})
    assert e.status_code == 200
    # agent-1's key is restricted to a workload, so it needs a verified identity.
    r = cp.gateway.post("/v1/actions", json={"action": "s3:GetObject", "resource": RES},
                        headers={"X-Agent-Key": AGENT_KEYS["agent-1"]})
    assert r.status_code == 403


def test_workload_misconfiguration_fails_closed(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.setenv("WORKLOAD_DEV_SECRET", "short")
    assert cp.request_action("s3:GetObject", RES).status_code == 500


def test_lease_flow_via_task_and_approval_status_paths(control_plane):
    cp = control_plane
    t = cp.broker.post("/tasks", json={"action": "s3:GetObject", "resource": RES}, headers=cp.admin).json()
    r = cp.gateway.post("/v1/leases", json={"task_id": t["task_id"], "action": "s3:GetObject", "resource": RES},
                        headers=cp.headers())
    assert r.status_code == 201 and r.headers["cache-control"] == "no-store"
    assert cp.execute(r.json()["lease_token"]).status_code == 200
    assert cp.gateway.get("/v1/approvals/does-not-exist", headers=cp.headers()).status_code == 404
