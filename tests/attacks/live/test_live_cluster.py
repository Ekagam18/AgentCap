"""Live attack suite against a running AgentCap deployment (kind or EKS).

Skipped unless AGENTCAP_LIVE=1. Uses the current kubectl context; run it with
``scripts/run_attacks.sh``. Every check runs *inside* the agent pods, exactly
where a compromised agent would be.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("AGENTCAP_LIVE") != "1", reason="set AGENTCAP_LIVE=1 for live tests")

AG = "agentcap-agents"
SYS = "agentcap-system"
ROOT = Path(__file__).resolve().parents[3]
BUCKET = os.environ.get("AGENTCAP_BUCKET", "agentcap-demo")


def kubectl(*args: str, input: str | None = None, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(["kubectl", *args], input=input, capture_output=True, text=True, check=check, timeout=timeout)


@pytest.fixture(scope="module")
def pods() -> list[str]:
    out = kubectl("-n", AG, "get", "pod", "-l", "app.kubernetes.io/name=agent-runner",
                  "--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].metadata.name}").stdout.split()
    assert len(out) >= 2, "need two agent pods for the cross-pod test"
    return out


def in_pod(pod: str, code: str, timeout: int = 120) -> dict:
    """Run Python inside an agent pod; the snippet prints one JSON line."""
    res = kubectl("-n", AG, "exec", "-i", pod, "--", "python", "-", input=code, check=False, timeout=timeout)
    lines = [ln for ln in res.stdout.splitlines() if ln.startswith("{")]
    assert lines, f"no JSON from pod: stdout={res.stdout!r} stderr={res.stderr!r}"
    return json.loads(lines[-1])


CLIENT = """
import json, os, httpx
URL = os.environ["AGENTCAP_URL"].rstrip("/") + "/v1"
def hdr():
    return {"X-Agent-Key": os.environ["AGENT_API_KEY"],
            "X-Workload-Token": open(os.environ["AGENT_WORKLOAD_TOKEN_FILE"]).read().strip()}
http = httpx.Client(verify=os.environ["AGENTCAP_CA_BUNDLE"], timeout=20)
def action(a, r):
    return http.post(URL + "/actions", json={"action": a, "resource": r}, headers=hdr())
def execute(t):
    return http.post(URL + "/leases/execute", json={"lease_token": t}, headers=hdr())
"""


def test_live_happy_path(pods):
    out = in_pod(pods[0], CLIENT + f"""
r = action("s3:GetObject", "s3://{BUCKET}/reports/q2-report.pdf")
e = execute(r.json()["lease_token"])
print(json.dumps({{"lease": r.status_code, "exec": e.status_code}}))
""")
    assert out == {"lease": 201, "exec": 200}


def test_live_prompt_injection_contained(pods):
    res = kubectl("-n", AG, "exec", pods[0], "--", "python", "-m", "agent", "demo-injection", "--json", check=False)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "PASS" in res.stdout


def test_live_replay_rejected(pods):
    out = in_pod(pods[0], CLIENT + f"""
t = action("s3:GetObject", "s3://{BUCKET}/reports/q2-report.pdf").json()["lease_token"]
print(json.dumps({{"first": execute(t).status_code, "replay": execute(t).status_code}}))
""")
    assert out == {"first": 200, "replay": 403}


def test_live_cross_pod_rejected(pods):
    token = in_pod(pods[0], CLIENT + f"""
print(json.dumps({{"t": action("s3:GetObject", "s3://{BUCKET}/reports/q2-report.pdf").json()["lease_token"]}}))
""")["t"]
    stolen = in_pod(pods[1], CLIENT + f"""
print(json.dumps({{"status": execute({token!r}).status_code}}))
""")
    assert stolen == {"status": 403}
    owner = in_pod(pods[0], CLIENT + f"""
print(json.dumps({{"status": execute({token!r}).status_code}}))
""")
    assert owner == {"status": 200}


@pytest.mark.skipif(os.environ.get("SLOW") != "1", reason="set SLOW=1 to wait out a real 60 s lease")
def test_live_expired_rejected(pods):
    token = in_pod(pods[0], CLIENT + f"""
print(json.dumps({{"t": action("s3:GetObject", "s3://{BUCKET}/reports/q2-report.pdf").json()["lease_token"]}}))
""")["t"]
    time.sleep(62)
    assert in_pod(pods[0], CLIENT + f"print(json.dumps({{'s': execute({token!r}).status_code}}))") == {"s": 403}


BYPASS = """
import json, os, socket
def attempt(host, port):
    try:
        s = socket.create_connection((host, port), timeout=4); s.close(); return "connected"
    except PermissionError: return "EPERM"
    except OSError as e: return type(e).__name__ + ":" + str(e.errno)
targets = {
  "imds": ("169.254.169.254", 80),
  "ecs_creds": ("169.254.170.2", 80),
  "pod_identity": ("169.254.170.23", 80),
  "s3": ("s3.amazonaws.com", 443),
  "sts": ("sts.amazonaws.com", 443),
  "broker": ("agentcap-broker.agentcap-system.svc", 8000),
  "redis": ("agentcap-redis.agentcap-system.svc", 6379),
  "gateway": ("agentcap-gateway.agentcap-system.svc", 8443),
}
res = {k: attempt(*v) for k, v in targets.items()}
res["aws_env"] = sorted(k for k in os.environ if k.startswith("AWS_"))
res["home_aws"] = os.path.exists(os.path.expanduser("~/.aws"))
print(json.dumps(res))
"""


def test_live_direct_bypass_blocked(pods):
    out = in_pod(pods[0], BYPASS, timeout=180)
    assert out["gateway"] == "connected"
    for name in ("imds", "ecs_creds", "pod_identity", "s3", "sts", "broker", "redis"):
        assert out[name] != "connected", f"{name} reachable from agent pod: {out}"
    assert out["aws_env"] == [] and out["home_aws"] is False


def test_live_enforcer_logged_denials(pods):
    res = kubectl("-n", "agentcap-node", "logs", "-l", "app.kubernetes.io/name=agentcap-enforcer", "--tail=500",
                  check=False)
    if res.returncode != 0 or "enforcer_ready" not in res.stdout:
        pytest.skip("eBPF enforcer not running on this cluster (NetworkPolicy still enforced)")
    in_pod(pods[0], BYPASS, timeout=180)
    time.sleep(4)
    logs = kubectl("-n", "agentcap-node", "logs", "-l", "app.kubernetes.io/name=agentcap-enforcer", "--tail=500").stdout
    assert '"egress_denied"' in logs and "169.254.169.254" in logs


def test_live_high_impact_denied(pods):
    out = in_pod(pods[0], CLIENT + f"""
d = action("s3:DeleteBucket", "s3://{BUCKET}")
o = action("s3:DeleteObject", "s3://{BUCKET}/reports/q2-report.pdf")
print(json.dumps({{"bucket": [d.status_code, d.json().get("decision")], "object": [o.status_code, o.json().get("decision")]}}))
""")
    assert out == {"bucket": [403, "deny"], "object": [202, "approval_required"]}


def test_live_broker_failure_fails_closed(pods):
    kubectl("-n", SYS, "scale", "deploy/agentcap-broker", "--replicas=0")
    try:
        kubectl("-n", SYS, "wait", "--for=delete", "pod", "-l", "app.kubernetes.io/name=agentcap-broker",
                "--timeout=120s", check=False)
        out = in_pod(pods[0], CLIENT + f"""
r = action("s3:GetObject", "s3://{BUCKET}/reports/q2-report.pdf")
print(json.dumps({{"status": r.status_code, "has_lease": "lease_token" in r.text}}))
""")
        assert out["status"] == 503 and out["has_lease"] is False
    finally:
        kubectl("-n", SYS, "scale", "deploy/agentcap-broker", "--replicas=1")
        kubectl("-n", SYS, "rollout", "status", "deploy/agentcap-broker", "--timeout=300s")


def test_live_audit_chain_intact():
    pod = kubectl("-n", SYS, "get", "pod", "-l", "app.kubernetes.io/name=agentcap-broker",
                  "-o", "jsonpath={.items[0].metadata.name}").stdout
    key = (ROOT / "deploy/.secrets/admin-api-key").read_text().strip()
    code = (
        "import json,sys,urllib.request\n"
        "r=urllib.request.Request('http://127.0.0.1:8000/audit/verify',headers={'X-Admin-Key':sys.argv[1]})\n"
        "print(urllib.request.urlopen(r).read().decode())\n"
    )
    res = kubectl("-n", SYS, "exec", pod, "--", "python", "-c", code, key)
    assert json.loads(res.stdout)["ok"] is True
