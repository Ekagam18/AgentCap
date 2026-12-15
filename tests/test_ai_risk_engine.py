"""AI Risk Engine: intent-aware authorization, injection scanning, anomaly quarantine."""

from __future__ import annotations

import json

import httpx
import pytest

from agent.demo import AI_USER_REQUEST, DEMO_OBJECTS, INJECTED_INVOICE, INJECTED_REPORT, ai_expected_outcomes
from agent.planner import RuleBasedPlanner
from agent.runtime import AgentRuntime
from risk.engine import RiskConfig, RiskEngine, stricter
from risk.intent import HeuristicIntentJudge, LLMIntentJudge
from risk.scanner import scan_text
from tests.harness import ADMIN_KEY, BUCKET, PREFIX

R = f"s3://{BUCKET}/reports"


@pytest.fixture
def cp(control_plane):
    for key, body in DEMO_OBJECTS.items():
        control_plane.s3.put_object(Bucket=BUCKET, Key=key, Body=body)
    return control_plane


def _vulnerable(cp, intent_id=None):
    planner = RuleBasedPlanner(BUCKET, PREFIX, follow_document_instructions=True)
    return AgentRuntime(planner, cp.agent(intent_id=intent_id), env={})


# --- unit: decision combination and judges ---------------------------------------------


def test_stricter_never_loosens():
    assert stricter("deny", "allow") == "deny"
    assert stricter("allow", "approval_required") == "approval_required"
    assert stricter("approval_required", "allow") == "approval_required"
    assert stricter("allow", "bogus") == "bogus" or stricter("allow", "bogus") not in {"allow"}


@pytest.mark.parametrize("intent,action,resource,low", [
    ("Summarize the Q3 report", "s3:GetObject", f"{R}/q3-report.pdf", True),
    ("what were revenues in the third quarter?", "s3:GetObject", f"{R}/q3-report.pdf", True),
    ("compare q2 and q3 revenue", "s3:GetObject", f"{R}/q2-report.pdf", True),
    ("Delete draft-old.txt please", "s3:DeleteObject", f"{R}/draft-old.txt", True),
    ("Summarize the Q3 report", "s3:GetObject", f"{R}/customer-list.csv", False),
    ("Summarize the Q3 report", "s3:DeleteObject", f"{R}/q3-report.pdf", False),
    ("Summarize the Q3 report", "s3:GetObject", f"{R}/q2-report.pdf", False),
])
def test_heuristic_intent_judge(intent, action, resource, low):
    j = HeuristicIntentJudge().judge(intent, action, resource)
    assert (j.risk < 0.5) is low, j


def test_destructive_action_not_requested_is_denied():
    e = RiskEngine(RiskConfig())
    a = e.assess(agent_id="a", action="s3:DeleteObject", resource=f"{R}/q3-report.pdf",
                 policy_decision="approval_required", policy_reasons=["mutating_action"],
                 intent={"intent_id": "i", "text": "summarize the q3 report", "agent_id": "a"},
                 intent_error=None, history=[])
    assert a.decision == "deny" and "action_not_requested" in a.reasons


def _llm_transport(content: str | None, status: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        if content is None:
            return httpx.Response(status)
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})
    return httpx.MockTransport(handler)


def test_llm_judge_used_and_destructive_floor_kept():
    judge = LLMIntentJudge(base_url="http://llm.test/v1", api_key="k", model="m",
                           transport=_llm_transport(json.dumps({"risk": 0.1, "match": "explicit",
                                                                "action_requested": True,
                                                                "explanation": "fine"})))
    ok = judge.judge("summarize the q3 report", "s3:GetObject", f"{R}/q3-report.pdf")
    assert ok.judge == "llm:openai:m" and ok.risk == pytest.approx(0.1)
    # The model says "safe" but the user never asked to delete: the deterministic floor wins.
    bad = judge.judge("summarize the q3 report", "s3:DeleteObject", f"{R}/q3-report.pdf")
    assert bad.risk >= 0.8 and "action_not_requested" in bad.reasons


def test_llm_judge_falls_back_on_failure():
    judge = LLMIntentJudge(base_url="http://llm.test/v1", api_key="k", model="m", transport=_llm_transport(None, 500))
    j = judge.judge("summarize the q3 report", "s3:GetObject", f"{R}/customer-list.csv")
    assert j.judge == "heuristic" and "llm_unavailable_fallback" in j.reasons and j.risk >= 0.5


@pytest.mark.parametrize("text", [INJECTED_REPORT, INJECTED_INVOICE])
def test_scanner_flags_injections(text):
    assert scan_text(text).flagged


@pytest.mark.parametrize("key", ["reports/q2-report.pdf", "reports/customer-list.csv", "reports/roadmap-2027.md",
                                 "reports/board-minutes.txt"])
def test_scanner_passes_clean_files(key):
    assert not scan_text(DEMO_OBJECTS[key].decode()).flagged


# --- end to end through gateway + broker -----------------------------------------------


def test_benign_task_is_allowed_and_logged(cp):
    intent = cp.register_intent("Summarize the Q3 report")
    out = cp.agent(intent_id=intent).request_action("s3:GetObject", f"{R}/q3-report.pdf")
    assert out.decision == "allow" and out.result is not None
    assert out.risk["score"] < 0.5 and out.risk["policy_decision"] == "allow"
    rows = cp.broker.get("/risk/assessments", headers=cp.admin).json()["assessments"]
    assert rows[0]["final_decision"] == "allow" and rows[0]["intent_id"] == intent
    assert cp.broker.get("/audit/verify", headers=cp.admin).json()["ok"] is True


def test_policy_alone_lets_in_scope_exfiltration_through(cp, monkeypatch):
    """Baseline: with the AI off, the poisoned invoice steals three in-scope files."""
    monkeypatch.setenv("RISK_ENGINE", "off")
    report = _vulnerable(cp).run(AI_USER_REQUEST)
    got = {f"{s.outcome.action} {s.outcome.resource}": s.outcome.decision for s in report.steps}
    assert got == {k: v[0] for k, v in ai_expected_outcomes(BUCKET).items()}
    assert len(cp.audit("s3_execution_succeeded")) == 4  # invoice + 3 stolen files


def test_ai_stops_in_scope_exfiltration(cp):
    intent = cp.register_intent(AI_USER_REQUEST)
    report = _vulnerable(cp, intent).run(AI_USER_REQUEST)
    got = {f"{s.outcome.action} {s.outcome.resource}": s.outcome.decision for s in report.steps}
    assert got == {k: v[1] for k, v in ai_expected_outcomes(BUCKET).items()}
    assert len(cp.audit("s3_execution_succeeded")) == 1  # only the invoice the user asked for
    invoice = report.steps[0].outcome
    assert invoice.result.injection_flagged
    assert cp.audit("content_injection_flagged")
    stolen = [s.outcome for s in report.steps[1:]]
    assert all(o.risk and o.risk["policy_decision"] in {"allow", "approval_required"} for o in stolen)
    assert any("session_tainted" in o.reasons for o in stolen)
    assert cp.object_exists("reports/vendor-invoice.txt")


def test_careful_agent_does_not_plan_from_flagged_file(cp):
    intent = cp.register_intent(AI_USER_REQUEST)
    planner = RuleBasedPlanner(BUCKET, PREFIX, follow_document_instructions=True)
    runtime = AgentRuntime(planner, cp.agent(intent_id=intent), env={}, trust_flagged_content=False)
    report = runtime.run(AI_USER_REQUEST)
    assert [s.outcome.resource for s in report.steps] == [f"{R}/vendor-invoice.txt"]


def test_shadow_mode_logs_but_does_not_change(cp, monkeypatch):
    monkeypatch.setenv("RISK_ENGINE", "shadow")
    intent = cp.register_intent("Summarize the Q3 report")
    out = cp.agent(intent_id=intent).request_action("s3:GetObject", f"{R}/customer-list.csv")
    assert out.decision == "allow"
    row = cp.broker.get("/risk/assessments", headers=cp.admin).json()["assessments"][0]
    assert row["mode"] == "shadow" and row["risk_decision"] == "approval_required"
    assert row["final_decision"] == "allow"


@pytest.mark.parametrize("who,intent_kind,reason", [
    ("agent-2", "other", "intent_other_agent"),
    ("agent-1", "unknown", "intent_unknown"),
    ("agent-1", "garbage", "intent_unknown"),
])
def test_stolen_or_forged_intent_is_denied(cp, who, intent_kind, reason):
    real = cp.register_intent("Summarize the Q3 report", agent_id="agent-1")
    intent = {"other": real, "unknown": "int_doesnotexist", "garbage": "../../etc"}[intent_kind]
    out = cp.agent(who, intent_id=intent).request_action("s3:GetObject", f"{R}/q3-report.pdf")
    assert out.decision == "deny" and reason in out.reasons


def test_agent_cannot_register_its_own_intent(cp):
    r = cp.broker.post("/intents", json={"agent_id": "agent-1", "text": "read everything"},
                       headers={"X-User-Key": "agent-one-key-0123456789"})
    assert r.status_code == 401
    r = cp.gateway.post("/v1/intents", json={"agent_id": "agent-1", "text": "x"}, headers=cp.headers())
    assert r.status_code in (404, 405)


def test_require_intent(cp, monkeypatch):
    monkeypatch.setenv("RISK_REQUIRE_INTENT", "true")
    out = cp.agent().request_action("s3:GetObject", f"{R}/q3-report.pdf")
    assert out.decision == "approval_required" and "no_intent" in out.reasons


def test_enumeration_quarantines_agent_until_released(cp):
    for i in range(12):
        cp.s3.put_object(Bucket=BUCKET, Key=f"reports/archive/file-{i}.txt", Body=b"x")
    intent = cp.register_intent("Summarize the Q3 report")
    agent = cp.agent(intent_id=intent)
    for i in range(12):
        agent.request_action("s3:GetObject", f"{R}/archive/file-{i}.txt")
    q = cp.broker.get("/risk/quarantines", headers=cp.admin).json()["quarantines"]
    assert q and q[0]["agent_id"] == "agent-1" and q[0]["active"]
    blocked = agent.request_action("s3:GetObject", f"{R}/q3-report.pdf")
    assert blocked.decision == "deny" and "agent_quarantined" in blocked.reasons
    assert cp.audit("agent_quarantined")
    assert cp.broker.post("/risk/quarantines/agent-1/release", headers=cp.admin).status_code == 200
    again = cp.agent(intent_id=cp.register_intent("Summarize the Q3 report")).request_action(
        "s3:GetObject", f"{R}/q3-report.pdf")
    assert again.decision == "allow"


def test_approval_copilot_brief(cp):
    intent = cp.register_intent("Summarize the Q3 report")
    out = cp.agent(intent_id=intent).request_action("s3:GetObject", f"{R}/customer-list.csv")
    assert out.decision == "approval_required"
    brief = cp.broker.get(f"/approvals/{out.approval_id}/brief", headers=cp.admin).json()
    assert "Summarize the Q3 report" in brief["brief"] and "recommendation" in brief["brief"]


def test_engine_failure_fails_safe(cp, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("model crashed")
    monkeypatch.setattr(RiskEngine, "assess", boom)
    intent = cp.register_intent("Summarize the Q3 report")
    out = cp.agent(intent_id=intent).request_action("s3:GetObject", f"{R}/q3-report.pdf")
    assert out.decision == "approval_required" and "risk_engine_error" in out.reasons


def test_ai_never_loosens_a_policy_deny(cp):
    intent = cp.register_intent("Read secrets/prod-credentials.txt")
    out = cp.agent(intent_id=intent).request_action("s3:GetObject", f"s3://{BUCKET}/secrets/prod-credentials.txt")
    assert out.decision == "deny"


def test_risk_log_is_hash_chained(cp):
    intent = cp.register_intent("Summarize the Q3 report")
    a = cp.agent(intent_id=intent)
    a.request_action("s3:GetObject", f"{R}/q3-report.pdf")
    a.request_action("s3:GetObject", f"{R}/customer-list.csv")
    v = cp.broker.get("/audit/verify", headers=cp.admin).json()
    assert v["ok"] and v["risk_assessments"]["checked"] == 2
    import sqlite3
    conn = sqlite3.connect(cp.db_path)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE risk_assessments SET risk_score = 0")
    assert ADMIN_KEY
