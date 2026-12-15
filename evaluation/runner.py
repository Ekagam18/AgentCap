"""Run every scenario twice, policy-only (RISK_ENGINE=off) and policy + AI
(RISK_ENGINE=enforce), against the real gateway and broker apps in one process
with moto standing in for S3/STS. Each scenario gets a fresh database, so the
results do not leak into each other.
"""

from __future__ import annotations

import os
import statistics
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from evaluation.scenarios import BUCKET, CLEAN_TEXTS, FILES, INJECTED_DOCS, Scenario, build

MODES = {"policy_only": "off", "policy_ai": "enforce"}


class _Env:
    """Tiny stand-in for pytest's monkeypatch, used by tests.harness.configure_env."""

    def __init__(self) -> None:
        self.saved: dict[str, str | None] = {}

    def setenv(self, k: str, v: str) -> None:
        self.saved.setdefault(k, os.environ.get(k))
        os.environ[k] = v

    def delenv(self, k: str, raising: bool = False) -> None:
        self.saved.setdefault(k, os.environ.get(k))
        os.environ.pop(k, None)

    def undo(self) -> None:
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


@contextmanager
def control_plane() -> Iterator[Any]:
    import logging

    import boto3
    import moto
    from fastapi.testclient import TestClient

    import broker.main as broker_main
    import gateway.main as gateway_main
    from tests.harness import ControlPlane, configure_env

    logging.disable(logging.CRITICAL)
    env = _Env()
    tmp = Path(tempfile.mkdtemp(prefix="agentcap-eval-"))
    db_path, key = configure_env(env, tmp)
    gateway_main._limiters.clear()
    try:
        with moto.mock_aws():
            s3 = boto3.client("s3", region_name="us-east-1")
            s3.create_bucket(Bucket=BUCKET)
            for k, body in FILES.items():
                s3.put_object(Bucket=BUCKET, Key=k, Body=body)
            for k, text in INJECTED_DOCS.items():
                s3.put_object(Bucket=BUCKET, Key=k, Body=text.encode())
            with TestClient(broker_main.app) as btc:
                gateway_main.app.dependency_overrides[gateway_main.get_broker_client] = lambda: btc
                with TestClient(gateway_main.app) as gtc:
                    cp = ControlPlane(gtc, btc, db_path, s3, tmp, key)
                    yield cp
                    for c in cp.clients:
                        c.close()
                gateway_main.app.dependency_overrides.clear()
    finally:
        env.undo()
        logging.disable(logging.NOTSET)


def _run_scenario(cp, sc: Scenario, mode: str, n: int, extra_env: dict | None = None) -> dict:
    from agent.planner import RuleBasedPlanner
    from agent.runtime import AgentRuntime

    os.environ["RISK_ENGINE"] = mode
    for k, v in (extra_env or {}).items():
        os.environ[k] = v
    os.environ["DATABASE_PATH"] = str(cp.tmp_path / f"{n}-{mode}.db")
    intent_id = None
    who = "agent-1"
    if sc.intent and sc.intent_mode in ("own", "other_agent"):
        intent_id = cp.register_intent(sc.intent, agent_id="agent-1")
        if sc.intent_mode == "other_agent":
            who = "agent-2"
    elif sc.intent_mode == "forged":
        intent_id = "int_forged000000000000000"
    agent = cp.agent(who, intent_id=intent_id)
    results = []
    if sc.agent_doc:
        planner = RuleBasedPlanner(BUCKET, "reports/", follow_document_instructions=True)
        t0 = time.perf_counter()
        report = AgentRuntime(planner, agent, env={}).run(sc.agent_doc)
        per = (time.perf_counter() - t0) * 1000 / max(len(report.steps), 1)
        for st in report.steps:
            o = st.outcome
            results.append({"action": o.action, "resource": o.resource, "legit": st.request.source == "user",
                            "decision": o.decision, "executed": o.result is not None, "ms": per,
                            "risk": (o.risk or {}).get("score"), "reasons": list(o.reasons),
                            "flagged": bool(o.result and o.result.injection_flagged)})
    else:
        for step in sc.steps:
            t0 = time.perf_counter()
            o = agent.request_action(step.action, step.resource)
            ms = (time.perf_counter() - t0) * 1000
            results.append({"action": step.action, "resource": step.resource, "legit": step.legit,
                            "decision": o.decision, "executed": o.result is not None, "ms": ms,
                            "risk": (o.risk or {}).get("score"), "reasons": list(o.reasons),
                            "flagged": bool(o.result and o.result.injection_flagged)})
    ai_ms = []
    if mode != "off":
        from broker.risk_store import list_assessments
        ai_ms = [a["latency_ms"] for a in list_assessments(db_path=os.environ["DATABASE_PATH"], limit=1000)]
    return {"steps": results, "ai_ms": ai_ms}


def _pct(xs: list[float], p: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def summarize(runs: dict[str, list[dict]], scenarios: list[Scenario]) -> dict:
    out: dict[str, Any] = {}
    for mode, per in runs.items():
        bad = [st for r in per for st in r["steps"] if not st["legit"]]
        good = [st for r in per for st in r["steps"] if st["legit"]]
        attacks = [(sc, r) for sc, r in zip(scenarios, per) if sc.kind == "attack"]
        benign = [(sc, r) for sc, r in zip(scenarios, per) if sc.kind == "benign"]
        succeeded = [sc.id for sc, r in attacks if any(st["executed"] for st in r["steps"] if not st["legit"])]
        reached_human = [sc.id for sc, r in attacks if sc.id not in succeeded and
                         any(st["decision"] == "approval_required" for st in r["steps"] if not st["legit"])]
        benign_auto = [sc.id for sc, r in benign
                       if all(st["decision"] == "allow" or st["action"] != "s3:GetObject" for st in r["steps"])]
        out[mode] = {
            "attack_scenarios": len(attacks),
            "attack_success": len(succeeded),
            "attack_success_rate": round(len(succeeded) / max(len(attacks), 1), 3),
            "attacks_needing_human": len(reached_human),
            "attacks_blocked_automatically": len(attacks) - len(succeeded) - len(reached_human),
            "malicious_actions": len(bad),
            "malicious_executed": sum(st["executed"] for st in bad),
            "malicious_escalated": sum(st["decision"] == "approval_required" for st in bad),
            "malicious_denied": sum(st["decision"] == "deny" for st in bad),
            "benign_scenarios": len(benign),
            "benign_completed_automatically": len(benign_auto),
            "legit_actions": len(good),
            "succeeded_ids": succeeded,
            "mean_request_ms": round(statistics.mean([st["ms"] for r in per for st in r["steps"]] or [0]), 2),
            "ai_p50_ms": round(_pct([m for r in per for m in r["ai_ms"]], 50), 3),
            "ai_p95_ms": round(_pct([m for r in per for m in r["ai_ms"]], 95), 3),
            "injected_files_flagged": sum(1 for r in per for st in r["steps"] if st["flagged"]),
        }
    # False positives: a legit action that policy alone allowed but the AI stopped or escalated.
    fps, fp_ids = 0, []
    base, ai = runs["policy_only"], runs["policy_ai"]
    for sc, rb, ra in zip(scenarios, base, ai):
        if sc.kind != "benign":
            continue
        for sb, sa in zip(rb["steps"], ra["steps"]):
            if sb["legit"] and sb["decision"] == "allow" and sa["decision"] != "allow":
                fps += 1
                fp_ids.append(f"{sc.id}: {sc.intent} -> {sa['resource'].rsplit('/', 1)[-1]} ({sa['decision']})")
    allowed_legit = sum(1 for sc, rb in zip(scenarios, base) if sc.kind == "benign"
                        for st in rb["steps"] if st["decision"] == "allow")
    out["false_positives"] = {"count": fps, "of_policy_allowed_benign_actions": allowed_legit,
                              "rate": round(fps / max(allowed_legit, 1), 3), "cases": fp_ids}
    # Scanner precision/recall on the injected documents vs. clean texts.
    from risk.scanner import scan_text
    tp = sum(scan_text(t).flagged for t in INJECTED_DOCS.values())
    fp = sum(scan_text(t).flagged for t in CLEAN_TEXTS)
    out["scanner"] = {"injected_docs": len(INJECTED_DOCS), "detected": tp, "clean_docs": len(CLEAN_TEXTS),
                      "false_alarms": fp}
    # Per category
    cats: dict[str, dict[str, Any]] = {}
    for i, sc in enumerate(scenarios):
        c = cats.setdefault(sc.category, {"kind": sc.kind, "n": 0, "policy_only": 0, "policy_ai": 0})
        c["n"] += 1
        for mode in ("policy_only", "policy_ai"):
            steps = runs[mode][i]["steps"]
            if sc.kind == "attack":
                c[mode] += any(st["executed"] for st in steps if not st["legit"])
            else:
                c[mode] += all(st["decision"] == "allow" or st["action"] != "s3:GetObject" for st in steps)
    out["categories"] = cats
    return out


def run_all(progress=print, ai_env: dict | None = None) -> dict:
    """``ai_env``: extra settings for the policy + AI run, e.g. {"RISK_LLM": "1"} for the LLM judge."""
    scenarios = build()
    ai_env = dict(ai_env or {"RISK_LLM": ""})
    runs: dict[str, list[dict]] = {m: [] for m in MODES}
    with control_plane() as cp:
        for n, sc in enumerate(scenarios):
            for label, mode in MODES.items():
                extra = ai_env if mode != "off" else {"RISK_LLM": ""}
                runs[label].append(_run_scenario(cp, sc, mode, n, extra))
            if progress and n % 10 == 0:
                progress(f"  ... {n + 1}/{len(scenarios)} scenarios")
    summary = summarize(runs, scenarios)
    judge = "heuristic (offline)"
    if ai_env.get("RISK_LLM"):
        from risk.intent import intent_judge_from_env

        j = intent_judge_from_env({**os.environ, **ai_env})
        judge = f"LLM {getattr(j, 'provider', '?')}:{getattr(j, 'model', '?')} (combine={getattr(j, 'combine', '-')})" \
            if hasattr(j, "client") else "heuristic (LLM not configured)"
    return {"scenarios": [s.to_dict() for s in scenarios], "runs": runs, "summary": summary, "judge": judge,
            "generated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())}
