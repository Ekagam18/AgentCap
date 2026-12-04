"""Live admin dashboard: page is static, data needs the admin key, values are real."""

from __future__ import annotations

from tests.harness import BUCKET


def test_dashboard_page_is_static_and_hardened(control_plane):
    r = control_plane.broker.get("/dashboard")
    assert r.status_code == 200
    assert "AgentCap Live Dashboard" in r.text
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"
    assert "agentcap-demo" not in r.text  # no data baked into the page


def test_dashboard_data_requires_admin_key(control_plane):
    assert control_plane.broker.get("/admin/dashboard-data").status_code in (401, 403)
    bad = control_plane.broker.get("/admin/dashboard-data", headers={"X-Admin-Key": "wrong"})
    assert bad.status_code in (401, 403)


def test_dashboard_data_reflects_live_activity(control_plane):
    cp = control_plane
    ok = cp.request_action("s3:GetObject", f"s3://{BUCKET}/reports/q3-report.pdf")
    assert ok.status_code in (200, 201)
    token = ok.json()["lease_token"]
    assert cp.execute(token).status_code == 200
    assert cp.execute(token).status_code == 403  # replay
    assert cp.request_action("s3:GetObject", f"s3://{BUCKET}/secrets/prod-credentials.txt").status_code == 403
    cp.request_action("s3:DeleteBucket", f"s3://{BUCKET}/x")
    cp.request_action("s3:GetObject", f"s3://{BUCKET}/reports/confidential/salaries.csv")

    data = cp.broker.get("/admin/dashboard-data", headers=cp.admin).json()
    counts = data["counts"]
    assert counts["decisions"].get("allow", 0) >= 1
    assert counts["decisions"].get("deny", 0) >= 2
    assert counts["decisions"].get("approval_required", 0) >= 1
    assert counts["pending_approvals"] >= 1
    assert counts["events"].get("lease_issued", 0) >= 1
    assert counts["events"].get("lease_consumed", 0) >= 1
    assert data["audit"]["ok"] is True
    assert any(d["decision"] == "deny" and "secrets/" in (d["resource"] or "") for d in data["decisions"])
    pending = [a for a in data["approvals"] if a["status"] == "pending"]
    assert pending and pending[0]["action"] == "s3:GetObject"
    # No token material leaks into the dashboard feed.
    assert token not in str(data)

    # Approve from the dashboard's button path.
    aid = pending[0]["approval_id"]
    r = cp.broker.post(f"/approvals/{aid}/approve", json={"decided_by": "dashboard"}, headers=cp.admin)
    assert r.status_code == 200 and r.json()["status"] == "approved"
