"""Scenario 6: high-impact actions are denied or held for human approval."""

import pytest

from tests.harness import AGENT_KEYS, BUCKET


def test_delete_bucket_denied_outright(control_plane):
    cp = control_plane
    r = cp.request_action("s3:DeleteBucket", f"s3://{BUCKET}")
    assert r.status_code == 403
    assert r.json()["decision"] == "deny"
    assert "high_impact_action" in r.json()["reasons"]
    assert cp.s3.head_bucket(Bucket=BUCKET)  # still there


@pytest.mark.parametrize("action", ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketAcl", "iam:PassRole",
                                    "sts:AssumeRole", "s3:*", "s3:ListBucket"])
def test_other_dangerous_actions_denied(control_plane, action):
    r = control_plane.request_action(action, f"s3://{BUCKET}/reports/q3-report.pdf")
    assert r.status_code == 403


def test_delete_object_requires_approval_and_issues_nothing(control_plane):
    cp = control_plane
    r = cp.request_action("s3:DeleteObject", f"s3://{BUCKET}/reports/q3-report.pdf")
    assert r.status_code == 202
    body = r.json()
    assert body["decision"] == "approval_required" and "lease_token" not in body
    status = cp.gateway.get(f"/v1/approvals/{body['approval_id']}", headers=cp.headers()).json()
    assert status["status"] == "pending" and status["task_id"] is None
    assert cp.audit("approval_requested")[-1]["detail"] == "s3:DeleteObject"


def test_agent_cannot_approve_its_own_request(control_plane):
    cp = control_plane
    approval_id = cp.request_action("s3:DeleteObject", f"s3://{BUCKET}/reports/q3-report.pdf").json()["approval_id"]
    for headers in ({"X-Admin-Key": AGENT_KEYS["agent-1"]}, {"X-Agent-Key": AGENT_KEYS["agent-1"]}):
        assert cp.broker.post(f"/approvals/{approval_id}/approve", headers=headers).status_code == 401
    # The gateway has no approval endpoint at all.
    assert cp.gateway.post(f"/v1/approvals/{approval_id}/approve", headers=cp.headers()).status_code in (404, 405)


def test_denied_approval_stays_denied(control_plane):
    cp = control_plane
    approval_id = cp.request_action("s3:DeleteObject", f"s3://{BUCKET}/reports/q3-report.pdf").json()["approval_id"]
    d = cp.broker.post(f"/approvals/{approval_id}/deny", json={"decided_by": "alice"}, headers=cp.admin)
    assert d.status_code == 200 and d.json()["status"] == "denied"
    assert cp.broker.post(f"/approvals/{approval_id}/approve", headers=cp.admin).status_code == 409
    assert cp.audit("approval_denied")[-1]["outcome"] == "denied"


def test_approved_mutation_is_recorded_but_never_executable(control_plane):
    """The broker is a read-only executor: approval never mints delete credentials."""
    cp = control_plane
    approval_id = cp.request_action("s3:DeleteObject", f"s3://{BUCKET}/reports/q3-report.pdf").json()["approval_id"]
    a = cp.broker.post(f"/approvals/{approval_id}/approve", headers=cp.admin).json()
    assert a["status"] == "approved" and a["executable"] is False and a["task_id"] is None
    assert cp.audit("approval_granted")[-1]["outcome"] == "not_executable"
    assert cp.object_exists("reports/q3-report.pdf")


def test_sensitive_read_flows_through_approval(control_plane):
    cp = control_plane
    resource = f"s3://{BUCKET}/reports/confidential/salaries.csv"
    r = cp.request_action("s3:GetObject", resource)
    assert r.status_code == 202
    approval_id = r.json()["approval_id"]

    agent = cp.agent()
    assert agent.approval_status(approval_id)["status"] == "pending"
    listed = cp.broker.get("/approvals?status=pending", headers=cp.admin).json()["approvals"]
    assert [a["approval_id"] for a in listed] == [approval_id]

    approved = cp.broker.post(f"/approvals/{approval_id}/approve", json={"decided_by": "alice"}, headers=cp.admin).json()
    assert approved["executable"] is True
    status = agent.approval_status(approval_id)
    assert status["status"] == "approved" and status["task_id"]

    result = agent.execute_task(status["task_id"], "s3:GetObject", resource)
    assert result.content_bytes.startswith(b"name,salary")
    # Another agent cannot see or use it.
    other = cp.gateway.get(f"/v1/approvals/{approval_id}",
                           headers={"X-Agent-Key": AGENT_KEYS["agent-2"], "X-Workload-Token": cp.workload_token()})
    assert other.status_code == 404


def test_expired_approval_cannot_be_approved(control_plane, monkeypatch):
    import time

    cp = control_plane
    monkeypatch.setenv("APPROVAL_TTL_SECONDS", "1")
    approval_id = cp.request_action("s3:DeleteObject", f"s3://{BUCKET}/reports/q3-report.pdf").json()["approval_id"]
    time.sleep(1.1)
    assert cp.broker.post(f"/approvals/{approval_id}/approve", headers=cp.admin).status_code == 410
