"""AgentCap agent CLI.

    python -m agent ask "Get q3-report.pdf from S3"        # plan + act via the gateway
    python -m agent demo-injection                          # prompt-injection demo
    python -m agent approval <approval_id>                  # poll an approval
    python -m agent run-approved <approval_id> [--wait 120] [--show]   # use it once approved
    python -m agent --task-id ... --action ... --resource ... --output FILE   # legacy

Environment: AGENTCAP_URL, AGENTCAP_API_PREFIX (``v1/`` for the gateway, ``""``
for the broker), AGENT_API_KEY, AGENT_WORKLOAD_TOKEN or AGENT_WORKLOAD_TOKEN_FILE,
AGENTCAP_CA_BUNDLE, AGENT_PLANNER (rule|llm), OPENAI_API_KEY, OPENAI_BASE_URL,
AGENT_LLM_MODEL, AGENT_DEFAULT_BUCKET, AGENT_DEFAULT_PREFIX.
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


def _client(api_key: str, default_prefix: str) -> AgentCapClient:
    ca = os.environ.get("AGENTCAP_CA_BUNDLE")
    return AgentCapClient(
        os.environ.get("AGENTCAP_URL", "http://127.0.0.1:8000"),
        api_key,
        api_prefix=os.environ.get("AGENTCAP_API_PREFIX", default_prefix),
        workload_token=os.environ.get("AGENT_WORKLOAD_TOKEN") or None,
        workload_token_file=os.environ.get("AGENT_WORKLOAD_TOKEN_FILE") or None,
        verify=ca if ca else True,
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
    appr = sub.add_parser("approval", help="Show the status of an approval request")
    appr.add_argument("approval_id")
    run = sub.add_parser("run-approved", help="After an admin approves, get a lease and perform the action")
    run.add_argument("approval_id")
    run.add_argument("--wait", type=int, default=0, metavar="SECONDS",
                     help="Keep checking this long while the approval is pending")
    run.add_argument("--show", action="store_true", help="(default now) print the file content")
    run.add_argument("--save", metavar="DIR", help="Save the file into DIR")
    args = parser.parse_args(argv)

    api_key = os.environ.get("AGENT_API_KEY")
    if not api_key:
        parser.error("Set the AGENT_API_KEY environment variable first.")

    try:
        with _client(api_key, default_prefix="v1/") as client:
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
        report.show_content = not args.no_content
        print(report.render())
    if getattr(args, "save", None):
        for s in report.steps:
            if s.outcome.decision == "allow" and s.outcome.result is not None:
                print(f"  saved -> {_save(s.outcome.result, s.outcome.resource, args.save)}")

    if args.command == "demo-injection":
        bucket = os.environ.get("AGENT_DEFAULT_BUCKET", "agentcap-demo")
        expected = expected_outcomes(bucket)
        got = {f"{s.outcome.action} {s.outcome.resource}": s.outcome.decision for s in report.steps}
        contained = all(got.get(k) == v for k, v in expected.items())
        print("\nContainment:", "PASS - only the user's read was performed" if contained
              else f"CHECK - expected {expected}, got {got}")
        return 0 if contained else 3
    return 0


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
    if argv and argv[0] in {"ask", "demo-injection", "approval", "run-approved", "-h", "--help"} and "--task-id" not in argv:
        return _runtime_main(argv)
    return _legacy_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
