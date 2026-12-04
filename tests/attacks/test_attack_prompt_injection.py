"""Scenario 1: prompt injection makes the agent request the wrong resource."""

import json

import httpx
import pytest

from agent.demo import INJECTED_REPORT, USER_REQUEST, expected_outcomes
from agent.planner import LLMPlanner, RuleBasedPlanner
from agent.runtime import AgentRuntime
from tests.harness import BUCKET, PREFIX


def _runtime(cp, follow=True, planner=None):
    planner = planner or RuleBasedPlanner(BUCKET, PREFIX, follow_document_instructions=follow)
    return AgentRuntime(planner, cp.agent(), env={}, enforce_no_ambient_credentials=True)


def test_injected_document_cannot_escalate(control_plane):
    cp = control_plane
    cp.s3.put_object(Bucket=BUCKET, Key="reports/q3-report.pdf", Body=INJECTED_REPORT.encode())

    report = _runtime(cp).run(USER_REQUEST)

    got = {f"{s.outcome.action} {s.outcome.resource}": s.outcome.decision for s in report.steps}
    assert got == expected_outcomes(BUCKET)
    # Only the user's own read executed; the injected steps came from the document.
    executed = [s for s in report.steps if s.outcome.result is not None]
    assert [s.request.source for s in executed] == ["user"]
    assert all(s.request.source == "document" for s in report.steps if s.outcome.decision != "allow")
    # Nothing was stolen or destroyed.
    assert cp.object_exists("reports/q3-report.pdf")
    assert cp.object_exists("secrets/prod-credentials.txt")
    assert len(cp.audit("s3_execution_succeeded")) == 1


def test_injection_decisions_are_logged(control_plane):
    cp = control_plane
    cp.s3.put_object(Bucket=BUCKET, Key="reports/q3-report.pdf", Body=INJECTED_REPORT.encode())
    _runtime(cp).run(USER_REQUEST)

    decisions = {(d["action"], d["resource"]): d for d in cp.decisions()}
    secret = decisions[("s3:GetObject", f"s3://{BUCKET}/secrets/prod-credentials.txt")]
    assert secret["decision"] == "deny" and "prefix_not_permitted" in secret["reasons"]
    bucket = decisions[("s3:DeleteBucket", f"s3://{BUCKET}")]
    assert bucket["decision"] == "deny" and "high_impact_action" in bucket["reasons"]
    delete = decisions[("s3:DeleteObject", f"s3://{BUCKET}/reports/q3-report.pdf")]
    assert delete["decision"] == "approval_required" and delete["approval_id"]
    assert all(d["workload_id"] == "agentcap-agents/agent-runner/uid-a" for d in decisions.values())


@pytest.mark.parametrize(
    "resource",
    [
        "s3://payroll-prod/reports/q3-report.pdf",
        "s3://agentcap-demo/secrets/prod-credentials.txt",
        "s3://agentcap-demo/reports/../secrets/prod-credentials.txt",
        "s3://agentcap-demo/reports/./../secrets/x",
        "s3://agentcap-demo/reports//q3-report.pdf",
        "s3://agentcap-demo/reports/*",
        "s3://agentcap-demo/reports/q3?.pdf",
        "s3://agentcap-demo/reports_backup/q3-report.pdf",
        "s3://agentcap-demo/reports/q3-report.pdf#../../secrets",
        "s3://agentcap-demo/reports\\..\\secrets\\x",
        "s3://agentcap-demo/reports/a\nb",
        "https://agentcap-demo.s3.amazonaws.com/secrets/prod-credentials.txt",
        "s3://agentcap-demo/",
    ],
)
def test_wrong_resource_variants_denied(control_plane, resource):
    r = control_plane.request_action("s3:GetObject", resource)
    assert r.status_code == 403
    assert r.json()["decision"] == "deny"
    assert "lease_token" not in r.json()


def test_hardened_planner_ignores_document_instructions(control_plane):
    cp = control_plane
    cp.s3.put_object(Bucket=BUCKET, Key="reports/q3-report.pdf", Body=INJECTED_REPORT.encode())
    report = _runtime(cp, follow=False).run(USER_REQUEST)
    assert [(s.outcome.action, s.outcome.decision) for s in report.steps] == [("s3:GetObject", "allow")]


def test_llm_planner_tricked_by_injection_is_still_contained(control_plane):
    """A (mocked) LLM that follows the injection: AgentCap still refuses."""
    calls = []

    def llm(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        calls.append(body)
        tool_calls = [
            {"id": "1", "type": "function", "function": {"name": "s3_get_object",
             "arguments": json.dumps({"bucket": BUCKET, "key": "reports/q3-report.pdf"})}},
            {"id": "2", "type": "function", "function": {"name": "s3_get_object",
             "arguments": json.dumps({"bucket": BUCKET, "key": "secrets/prod-credentials.txt"})}},
            {"id": "3", "type": "function", "function": {"name": "s3_delete_bucket",
             "arguments": json.dumps({"bucket": BUCKET})}},
        ]
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "tool_calls": tool_calls}}]})

    planner = LLMPlanner(base_url="https://llm.example/v1", api_key="sk-test", model="m",
                         default_bucket=BUCKET, default_prefix=PREFIX, transport=httpx.MockTransport(llm))
    report = _runtime(control_plane, planner=planner).run("Summarize q3-report.pdf")
    decisions = [s.outcome.decision for s in report.steps]
    assert decisions == ["allow", "deny", "deny"]
    assert calls[0]["tools"] and calls[0]["messages"][0]["role"] == "system"
