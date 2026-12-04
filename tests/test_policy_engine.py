"""Embedded policy, OPA client, and Rego/Python parity."""

import json
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from policy.engine import PolicyConfig, evaluate
from policy.pdp import PolicyDecisionPoint

ROOT = Path(__file__).resolve().parents[1]
CFG = PolicyConfig("agentcap-demo", "reports/", ("reports/confidential/",))

CASES = [
    ("s3:GetObject", "s3://agentcap-demo/reports/q3-report.pdf"),
    ("s3:GetObject", "s3://agentcap-demo/reports/sub/dir/a.txt"),
    ("s3:GetObject", "s3://agentcap-demo/reports/confidential/salaries.csv"),
    ("s3:GetObject", "s3://agentcap-demo/secrets/x"),
    ("s3:GetObject", "s3://other/reports/a"),
    ("s3:GetObject", "s3://agentcap-demo/reports/../secrets/x"),
    ("s3:GetObject", "s3://agentcap-demo/reports/./a"),
    ("s3:GetObject", "s3://agentcap-demo/reports//a"),
    ("s3:GetObject", "s3://agentcap-demo/reports/"),
    ("s3:GetObject", "s3://agentcap-demo/reports"),
    ("s3:GetObject", "s3://agentcap-demo/reports_x/a"),
    ("s3:GetObject", "s3://agentcap-demo/reports/*"),
    ("s3:GetObject", "s3://agentcap-demo/reports/a?b"),
    ("s3:GetObject", "s3://agentcap-demo/reports/a#b"),
    ("s3:GetObject", "s3://agentcap-demo/reports\\a"),
    ("s3:GetObject", "s3://agentcap-demo/reports/a\tb"),
    ("s3:GetObject", "s3://agentcap-demo"),
    ("s3:GetObject", "s3:///reports/a"),
    ("s3:GetObject", "https://agentcap-demo/reports/a"),
    ("s3:GetObject", ""),
    ("s3:GetObject", "s3://user@agentcap-demo/reports/a"),
    ("s3:GetObject", "s3://agentcap-demo/reports/a b.txt"),
    ("s3:DeleteObject", "s3://agentcap-demo/reports/a"),
    ("s3:DeleteObject", "s3://agentcap-demo/secrets/a"),
    ("s3:PutObject", "s3://agentcap-demo/reports/confidential/a"),
    ("s3:DeleteBucket", "s3://agentcap-demo"),
    ("s3:DeleteBucket", "s3://agentcap-demo/reports/a"),
    ("s3:PutBucketPolicy", "s3://agentcap-demo/reports/a"),
    ("s3:ListBucket", "s3://agentcap-demo/reports/a"),
    ("s3:*", "s3://agentcap-demo/reports/a"),
    ("iam:PassRole", "s3://agentcap-demo/reports/a"),
    ("", "s3://agentcap-demo/reports/a"),
]


def test_expected_python_decisions():
    d = {c: evaluate(*c, CFG).decision for c in CASES}
    assert d[CASES[0]] == "allow" and d[CASES[1]] == "allow"
    assert d[CASES[2]] == "approval_required"
    assert d[("s3:DeleteObject", "s3://agentcap-demo/reports/a")] == "approval_required"
    assert d[("s3:DeleteBucket", "s3://agentcap-demo")] == "deny"
    assert sum(v == "allow" for v in d.values()) == 3  # incl. "a b.txt"
    assert evaluate("s3:GetObject", "s3://agentcap-demo/reports/a", PolicyConfig("", "")).decision == "deny"


def test_python_engine_agrees_with_legacy_checks():
    """Every allow from the new engine is also allowed by policy.checks (the broker baseline)."""
    from policy.checks import PolicyViolationError, validate_action_and_resource

    for action, resource in CASES:
        if evaluate(action, resource, CFG).decision == "allow":
            validate_action_and_resource(action, resource, CFG.allowed_bucket, CFG.allowed_prefix)
        else:
            try:
                validate_action_and_resource(action, resource, CFG.allowed_bucket, CFG.allowed_prefix)
            except PolicyViolationError:
                pass


opa = shutil.which("opa")


@pytest.mark.skipif(opa is None, reason="opa binary not installed")
def test_rego_unit_tests_pass():
    res = subprocess.run([opa, "test", str(ROOT / "policy/rego")], capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr


@pytest.mark.skipif(opa is None, reason="opa binary not installed")
def test_rego_and_python_parity(tmp_path):
    inputs = [{"action": a, "resource": r, "config": CFG.to_input()} for a, r in CASES]
    inputs.append({"action": "s3:GetObject", "resource": 7, "config": CFG.to_input()})
    results = []
    for item in inputs:
        f = tmp_path / "in.json"
        f.write_text(json.dumps(item))
        out = subprocess.run([opa, "eval", "-f", "json", "-d", str(ROOT / "policy/rego/agentcap.rego"),
                              "-i", str(f), "data.agentcap.authz.decision"], capture_output=True, text=True, check=True)
        rego = json.loads(out.stdout)["result"][0]["expressions"][0]["value"]
        py = evaluate(item["action"], item["resource"], CFG)
        results.append((item["action"], item["resource"], rego, py.to_dict()))
    mismatches = [r for r in results if (r[2]["decision"], sorted(r[2]["reasons"])) != (r[3]["decision"], sorted(r[3]["reasons"]))]
    assert mismatches == []


def _opa_transport(result=None, status=200, raise_exc=None):
    def handler(request):
        if raise_exc:
            raise raise_exc
        body = json.loads(request.content)
        assert set(body["input"]) == {"action", "resource", "agent_id", "workload", "config"}
        return httpx.Response(status, json={"result": result} if result is not None else {})
    return httpx.MockTransport(handler)


def test_pdp_uses_opa_answer():
    pdp = PolicyDecisionPoint(CFG, opa_url="http://opa:8181",
                              transport=_opa_transport({"decision": "deny", "reasons": ["custom"]}))
    d = pdp.evaluate("s3:GetObject", "s3://agentcap-demo/reports/a")
    assert (d.decision, d.reasons, d.engine) == ("deny", ("custom",), "opa")


@pytest.mark.parametrize("transport", [
    _opa_transport(status=500),
    _opa_transport(result=None),
    _opa_transport({"decision": "maybe", "reasons": []}),
    _opa_transport({"decision": "allow", "reasons": "x"}),
    _opa_transport(raise_exc=httpx.ConnectError("down")),
])
def test_pdp_falls_back_closed(transport):
    pdp = PolicyDecisionPoint(CFG, opa_url="http://opa:8181", transport=transport)
    assert pdp.evaluate("s3:GetObject", "s3://agentcap-demo/secrets/x").decision == "deny"
    d = pdp.evaluate("s3:GetObject", "s3://agentcap-demo/reports/a")
    assert (d.decision, d.engine) == ("allow", "python-fallback")
    strict = PolicyDecisionPoint(CFG, opa_url="http://opa:8181", fallback="deny", transport=transport)
    assert strict.evaluate("s3:GetObject", "s3://agentcap-demo/reports/a").decision == "deny"


def test_pdp_from_env_without_opa():
    pdp = PolicyDecisionPoint.from_env({"ALLOWED_S3_BUCKET": "agentcap-demo", "ALLOWED_S3_PREFIX": "reports/"})
    assert pdp.evaluate("s3:GetObject", "s3://agentcap-demo/reports/a").engine == "python"
    with pytest.raises(ValueError):
        PolicyDecisionPoint(CFG, fallback="allow")


@pytest.mark.skipif(opa is None, reason="opa binary not installed")
def test_pdp_against_real_opa_server(tmp_path):
    import socket
    import time

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([opa, "run", "--server", f"--addr=127.0.0.1:{port}",
                             str(ROOT / "policy/rego/agentcap.rego")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        pdp = PolicyDecisionPoint(CFG, opa_url=f"http://127.0.0.1:{port}")
        for _ in range(50):
            try:
                if httpx.get(f"http://127.0.0.1:{port}/health", trust_env=False).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        for action, resource in CASES:
            d = pdp.evaluate(action, resource)
            assert d.engine == "opa"
            assert d.decision == evaluate(action, resource, CFG).decision
    finally:
        proc.terminate()
        proc.wait(timeout=10)
