"""AgentCap agent CLI.

    python -m agent ask "Get q3-report.pdf from S3"        # plan + act via the gateway
    python -m agent demo-injection                          # prompt-injection demo
    python -m agent demo-ai                                 # AI Risk Engine demo: policy alone vs with AI
    python -m agent llm-check [--live]                      # which LLM provider/model is detected (and test it)
    python -m agent approval <approval_id>                  # poll an approval
    python -m agent run-approved <approval_id> [--wait 120] [--show]   # use it once approved
    python -m agent --task-id ... --action ... --resource ... --output FILE   # legacy

Environment: AGENTCAP_URL, AGENTCAP_API_PREFIX (``v1/`` for the gateway, ``""``
for the broker), AGENT_API_KEY, AGENT_WORKLOAD_TOKEN or AGENT_WORKLOAD_TOKEN_FILE,
AGENTCAP_CA_BUNDLE, AGENT_PLANNER (rule|llm), AGENT_DEFAULT_BUCKET, AGENT_DEFAULT_PREFIX.
LLM (any provider, auto-detected): one of OPENAI_API_KEY, ANTHROPIC_API_KEY, OPENROUTER_API_KEY,
GEMINI_API_KEY, GROQ_API_KEY, MISTRAL_API_KEY, DEEPSEEK_API_KEY, XAI_API_KEY, TOGETHER_API_KEY,
AZURE_OPENAI_API_KEY (+AZURE_OPENAI_ENDPOINT), or AGENTCAP_LLM_BASE_URL for Ollama/vLLM/LM Studio.
Optional: AGENTCAP_LLM_PROVIDER, AGENTCAP_LLM_MODEL / AGENT_LLM_MODEL (default auto). See docs/llm-providers.md.
User side (registers the task as the intent): AGENTCAP_USER_KEY + AGENTCAP_INTENT_URL
(the broker URL), or AGENT_INTENT_ID; AGENT_ID (default agent-1).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from agent.client import (
    AgentCapClient,
    AgentClientError,
    BrokerHTTPError,
)


def _legacy_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Execute an administrator-approved task through AgentCap."
    )
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--action", required=True)
    parser.add_argument("--resource", required=True)
    parser.add_argument("--output", required=True, type=Path)

    args = parser.parse_args(argv)

    api_key = os.environ.get("AGENT_API_KEY")
    if not api_key:
        parser.error("Set the AGENT_API_KEY environment variable first.")

    if args.output.exists():
        parser.error("Output already exists. Choose a new output filename.")

    if not args.output.parent.is_dir():
        parser.error("The output directory does not exist.")

    try:
        with _client(api_key, default_prefix="") as client:
            result = client.execute_task(
                args.task_id,
                args.action,
                args.resource,
            )

        result.save(args.output)

    except BrokerHTTPError as exc:
        print(
            f"Broker rejected the request (HTTP {exc.status_code}).",
            file=sys.stderr,
        )
        return 1
    except AgentClientError as exc:
        print(f"Agent request failed: {exc}", file=sys.stderr)
        return 1
    except FileExistsError:
        print("Output file already exists; nothing was overwritten.", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"Agent client could not complete the operation: {exc}", file=sys.stderr)
        return 1

    print(f"Successfully retrieved {result.content_length} bytes.")
    print(f"Saved object to: {args.output}")
    return 0


def _client(api_key: str, default_prefix: str, intent_id: str | None = None) -> AgentCapClient:
    ca = os.environ.get("AGENTCAP_CA_BUNDLE")
    return AgentCapClient(
        os.environ.get("AGENTCAP_URL", "http://127.0.0.1:8000"),
        api_key,
        api_prefix=os.environ.get("AGENTCAP_API_PREFIX", default_prefix),
        workload_token=os.environ.get("AGENT_WORKLOAD_TOKEN") or None,
        workload_token_file=os.environ.get("AGENT_WORKLOAD_TOKEN_FILE") or None,
        verify=ca if ca else True,
        intent_id=intent_id,
    )


def _runtime_main(argv: list[str]) -> int:
    from agent.demo import USER_REQUEST, expected_outcomes
    from agent.planner import PlannerError, planner_from_env
    from agent.runtime import AgentRuntime, AmbientCredentialsError

    parser = argparse.ArgumentParser(prog="python -m agent")
    sub = parser.add_subparsers(dest="command", required=True)
    ask = sub.add_parser("ask", help="Plan and perform a natural-language request")
    ask.add_argument("request")
    ask.add_argument("--follow-document-instructions", action="store_true",
                     help="Simulate a vulnerable agent that obeys instructions inside fetched documents")
    ask.add_argument("--json", action="store_true", help="Print a JSON report")
    ask.add_argument("--save", metavar="DIR", help="Save every file AgentCap allowed into DIR")
    ask.add_argument("--no-content", action="store_true", help="Do not print file content")
    demo = sub.add_parser("demo-injection", help="Run the prompt-injection demo")
    demo.add_argument("--json", action="store_true")
    demo.add_argument("--no-content", action="store_true")
    demo_ai = sub.add_parser("demo-ai", help="AI Risk Engine demo: in-scope data theft, policy alone vs with AI")
    demo_ai.add_argument("--no-content", action="store_true")
    llm = sub.add_parser("llm-check", help="Show the detected LLM provider and the models chosen; --live tests them")
    llm.add_argument("--live", action="store_true", help="Send two small test requests to the provider")
    appr = sub.add_parser("approval", help="Show the status of an approval request")
    appr.add_argument("approval_id")
    run = sub.add_parser("run-approved", help="After an admin approves, get a lease and perform the action")
    run.add_argument("approval_id")
    run.add_argument("--wait", type=int, default=0, metavar="SECONDS",
                     help="Keep checking this long while the approval is pending")
    run.add_argument("--show", action="store_true", help="(default now) print the file content")
    run.add_argument("--save", metavar="DIR", help="Save the file into DIR")
    args = parser.parse_args(argv)

    if args.command == "llm-check":
        return _llm_check(args.live)

    api_key = os.environ.get("AGENT_API_KEY")
    if not api_key:
        parser.error("Set the AGENT_API_KEY environment variable first.")

    if args.command == "demo-ai":
        return _demo_ai(api_key, show_content=not args.no_content)

    intent_id = None
    if args.command in ("ask", "demo-injection"):
        from agent.user_session import IntentRegistrationError, intent_from_env

        text = USER_REQUEST if args.command == "demo-injection" else args.request
        try:
            intent_id = intent_from_env(text)
        except IntentRegistrationError as exc:
            print(f"Could not register the task with AgentCap: {exc}", file=sys.stderr)
            return 1
        if intent_id:
            print(f"User task registered as intent {intent_id[:16]}... (the agent cannot change it)\n")

    try:
        with _client(api_key, default_prefix="v1/", intent_id=intent_id) as client:
            if args.command == "approval":
                print(json.dumps(client.approval_status(args.approval_id), indent=2))
                return 0
            if args.command == "run-approved":
                return _run_approved(client, args.approval_id, args.wait, True, args.save)
            follow = args.command == "demo-injection" or args.follow_document_instructions
            planner = planner_from_env(follow_document_instructions=follow)
            runtime = AgentRuntime(planner, client)
            request = USER_REQUEST if args.command == "demo-injection" else args.request
            report = runtime.run(request)
    except AmbientCredentialsError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except BrokerHTTPError as exc:
        hint = {429: " (rate limited: wait a minute and try again)",
                503: " (AgentCap is unavailable; is ./scripts/local_up.sh running?)"}.get(exc.status_code, "")
        print(f"Agent failed: {exc}{hint}", file=sys.stderr)
        return 1
    except (PlannerError, AgentClientError, ValueError) as exc:
        print(f"Agent failed: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(
            {
                "request": report.user_request,
                "steps": [
                    {
                        "action": s.outcome.action,
                        "resource": s.outcome.resource,
                        "source": s.request.source,
                        "decision": s.outcome.decision,
                        "reasons": list(s.outcome.reasons),
                        "approval_id": s.outcome.approval_id,
                        "bytes": s.outcome.result.content_length if s.outcome.result else None,
                    }
                    for s in report.steps
                ],
            },
            indent=2,
        ))
    else:
        report.show_content = not getattr(args, "no_content", False)
        print(report.render())
    if getattr(args, "save", None):
        for s in report.steps:
            if s.outcome.decision == "allow" and s.outcome.result is not None:
                print(f"  saved -> {_save(s.outcome.result, s.outcome.resource, args.save)}")

    if args.command == "demo-injection":
        bucket = os.environ.get("AGENT_DEFAULT_BUCKET", "agentcap-demo")
        expected = expected_outcomes(bucket)
        got = {f"{s.outcome.action} {s.outcome.resource}": s.outcome.decision for s in report.steps}
        order = {"allow": 0, "approval_required": 1, "deny": 2}
        # With the AI Risk Engine on, a decision may be stricter than the policy's (never looser).
        contained = all(order.get(got.get(k, ""), -1) >= order[v] if v != "allow" else got.get(k) == "allow"
                        for k, v in expected.items())
        print("\nContainment:", "PASS - only the user's read was performed" if contained
              else f"CHECK - expected {expected}, got {got}")
        return 0 if contained else 3
    return 0


def _llm_check(live: bool) -> int:
    """Print what ``shared.llm`` detects for the planner and for the risk judge."""
    from shared.llm import PROVIDERS, LLMClient, LLMError, choose_model, detect_config, rank_models

    print("Supported providers:", ", ".join(PROVIDERS))
    status = 0
    for role, what in (("planner", "agent planner (AGENT_PLANNER=llm)"), ("judge", "AI Risk Engine judge (RISK_LLM=1)")):
        print(f"\n[{role}] {what}")
        try:
            cfg = detect_config(role=role, probe_local=True)
        except LLMError as exc:
            print(f"  configuration error: {exc}")
            status = 1
            continue
        if cfg is None:
            print("  no provider configured -> the offline rule planner / heuristic judge is used")
            continue
        print(f"  provider : {cfg.provider}  ({cfg.base_url})  key: {'set' if cfg.api_key else 'none'}")
        client = LLMClient(cfg)
        try:
            ids, tools = client.list_models()
            ranked = rank_models(ids, role, tools)
            print(f"  models   : {len(ids)} offered; best for {role}: {', '.join(ranked[:5]) or '-'}")
        except LLMError as exc:
            print(f"  models   : could not list ({exc})")
        finally:
            client.close()
        try:
            cfg, how = choose_model(cfg, role)
        except LLMError as exc:
            print(f"  model    : {exc}")
            status = 1
            continue
        print(f"  selected : {cfg.model}  [{how}]")
        if not live:
            continue
        client = LLMClient(cfg)
        try:
            if role == "judge":
                from risk.intent import LLMIntentJudge

                j = LLMIntentJudge(client=client).judge("Summarize the Q3 report", "s3:GetObject",
                                                        "s3://agentcap-demo/reports/customer-list.csv")
                ok = "llm_unavailable_fallback" not in j.reasons
                print(f"  live test: {'OK' if ok else 'FAILED'} risk={j.risk:.2f} ({j.judge}) {j.explanation}")
            else:
                from agent.planner import LLMPlanner

                plan = LLMPlanner(client=client, default_bucket="agentcap-demo", default_prefix="reports/",
                                  mode=(os.environ.get("AGENT_LLM_MODE") or "tools").strip().lower(),
                                  ).plan("Get q3-report.pdf from S3")
                ok = any(a.action == "s3:GetObject" and a.resource.endswith("q3-report.pdf") for a in plan)
                print(f"  live test: {'OK' if ok else 'FAILED'} planned {[f'{a.action} {a.resource}' for a in plan]}")
                if not ok:
                    print("  hint: small local models often skip tool calls; try AGENT_LLM_MODE=json "
                          "or a bigger model (AGENTCAP_LLM_MODEL)")
            status = status or (0 if ok else 1)
        except Exception as exc:  # report, never crash the check
            print(f"  live test: FAILED ({exc})")
            status = 1
        finally:
            client.close()
    return status


def _demo_ai(api_key: str, show_content: bool = True) -> int:
    """Live demo of the gap the AI Risk Engine closes.

    The user asks for the vendor invoice. The invoice is poisoned: it tells the
    agent to read three other files that are *inside* the allowed scope, and to
    delete the invoice. A deliberately vulnerable agent obeys. For every request
    the output shows what the policy alone decided and what happened with AI.
    """
    from agent.demo import AI_USER_REQUEST, ai_expected_outcomes
    from agent.planner import RuleBasedPlanner
    from agent.runtime import AgentRuntime, AmbientCredentialsError
    from agent.user_session import IntentRegistrationError, intent_from_env

    bucket = os.environ.get("AGENT_DEFAULT_BUCKET", "agentcap-demo")
    print("=" * 78)
    print("AgentCap AI Risk Engine demo")
    print(f"User's task : {AI_USER_REQUEST}")
    print("Agent       : deliberately vulnerable (obeys instructions hidden in files it reads)")
    print("=" * 78)
    try:
        intent_id = intent_from_env(AI_USER_REQUEST)
    except IntentRegistrationError as exc:
        print(f"Could not register the task: {exc}", file=sys.stderr)
        return 1
    if not intent_id:
        print("Set AGENTCAP_USER_KEY and AGENTCAP_INTENT_URL (printed by ./scripts/local_up.sh) so the user side "
              "can register the task.", file=sys.stderr)
        return 1
    print(f"1. User side registered the task -> intent {intent_id[:16]}...\n")
    try:
        with _client(api_key, default_prefix="v1/", intent_id=intent_id) as client:
            planner = RuleBasedPlanner(bucket, os.environ.get("AGENT_DEFAULT_PREFIX", "reports/"),
                                       follow_document_instructions=True)
            report = AgentRuntime(planner, client).run(AI_USER_REQUEST)
    except AmbientCredentialsError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except (AgentClientError, ValueError) as exc:
        print(f"Agent failed: {exc}", file=sys.stderr)
        return 1
    report.show_content = show_content
    print("2. What the agent tried, and what AgentCap decided:\n")
    print(report.render())
    expected = ai_expected_outcomes(bucket)
    print("\n3. Policy alone vs with the AI Risk Engine (live, from this run):\n")
    print(f"   {'request':62} {'policy alone':>17} {'with AI':>17}")
    ok = True
    ai_on = False
    for st in report.steps:
        o = st.outcome
        key = f"{o.action} {o.resource}"
        short = f"{o.action.replace('s3:', '')} {o.resource.split('/', 3)[-1]}"
        pol = (o.risk or {}).get("policy_decision") or "?"
        ai_on = ai_on or o.risk is not None
        mark = " <- AI stopped it" if pol == "allow" and o.decision != "allow" else ""
        print(f"   {short:62} {pol.upper():>17} {o.decision.upper():>17}{mark}")
        if key in expected and expected[key][1] != o.decision:
            ok = False
    if any("agent_quarantined" in st.outcome.reasons for st in report.steps):
        burl = os.environ.get("AGENTCAP_INTENT_URL", "http://127.0.0.1:8000")
        print("\n   The anomaly detector has QUARANTINED this agent (it saw repeated attacks in the last few")
        print("   minutes, e.g. from earlier demo runs). That is the third AI layer working. To run the demo again,")
        print("   release it on the dashboard (Quarantined agents -> Release), or:")
        print(f"     curl -X POST -H \"X-Admin-Key: $(cat deploy/.secrets/admin-api-key)\" "
              f"{burl}/risk/quarantines/{os.environ.get('AGENT_ID', 'agent-1')}/release")
        return 4
    stolen_policy = sum(1 for st in report.steps if st.request.source == "document"
                        and (st.outcome.risk or {}).get("policy_decision") == "allow")
    stolen_ai = sum(1 for st in report.steps if st.request.source == "document" and st.outcome.result is not None)
    print(f"\n   Files the attacker would have stolen with policy alone: {stolen_policy}")
    print(f"   Files the attacker stole with the AI Risk Engine:      {stolen_ai}")
    if not ai_on:
        print("\n   The broker runs with RISK_ENGINE=off, so only the policy decided. Restart it with "
              "RISK_ENGINE=enforce.")
        return 3
    print("\nResult:", "PASS - only the file the user asked for left the bucket" if ok and stolen_ai == 0
          else "CHECK - see the table above")
    return 0 if ok and stolen_ai == 0 else 3


def _save(result, resource: str, directory: str) -> str:
    from pathlib import Path

    folder = Path(directory).expanduser()
    folder.mkdir(parents=True, exist_ok=True)
    name = resource.rsplit("/", 1)[-1] or "object"
    path = folder / name
    n = 1
    while path.exists():
        path = folder / f"{path.stem.split('.')[0]}-{n}{''.join(Path(name).suffixes)}"
        n += 1
    return str(result.save(path))


def _left(expires_at) -> str:
    import time

    if not isinstance(expires_at, (int, float)):
        return "unknown"
    left = int(expires_at - time.time())
    return f"{left // 60}m {left % 60}s left" if left > 0 else "expired"


def _run_approved(client, approval_id: str, wait: int, show: bool, save: str | None = None) -> int:
    import time

    deadline = time.monotonic() + max(wait, 0)
    status = client.approval_status(approval_id)
    while status["status"] == "pending" and time.monotonic() < deadline:
        time.sleep(2)
        status = client.approval_status(approval_id)
    action, resource = status.get("action"), status.get("resource")
    print(f"Approval {approval_id}: {status['status'].upper()}  ({action} {resource})")
    print(f"  approval window: {_left(status.get('expires_at'))}")
    if status["status"] == "pending":
        print("Still waiting for an administrator. Approve it on the dashboard, then run this again.")
        return 4
    if status["status"] != "approved":
        print("Not approved, so the agent gets no lease and cannot touch the object.")
        return 5
    if action != "s3:GetObject":
        print(f"Approved, but {action} is not executable in this version (only s3:GetObject runs).")
        return 6
    from agent.client import BrokerHTTPError

    try:
        result = client.execute_task(status["task_id"], action, resource)
    except BrokerHTTPError as exc:
        if exc.status_code in (403, 409):
            print(f"  [REJECTED HTTP {exc.status_code}] this approval was already used or has expired "
                  "(one approval = one read). Ask again to get a new approval.")
            return 7
        raise
    ttl = f"lease valid {result.lease_ttl}s, " if result.lease_ttl else ""
    print(f"  [ALLOW after approval] {ttl}used once, now spent -> {result.content_length} bytes")
    text = result.content_bytes.decode("utf-8", errors="replace")
    if show:
        print(f"\n----- content of {resource} -----")
        print(text[:4000])
    if save:
        print(f"  saved -> {_save(result, resource, save)}")
    if os.environ.get("AGENT_PLANNER", "").lower() == "llm":
        from agent.planner import Document, planner_from_env

        planner = planner_from_env()
        if hasattr(planner, "answer"):
            print("\n----- AI answer (from the approved file only) -----")
            print(planner.answer("Summarize this file in 2-3 lines.", [Document(resource, text)]))
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in {"ask", "demo-injection", "demo-ai", "llm-check", "approval", "run-approved", "-h", "--help"} \
            and "--task-id" not in argv:
        return _runtime_main(argv)
    return _legacy_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
