"""Scenario 5: the agent tries to reach AWS (or the broker) without going through AgentCap.

In-process checks prove the software side: the agent has no credentials, the
broker refuses agents that skip the gateway, and every control-plane identity
check holds. The network side (eBPF/NetworkPolicy actually dropping packets
from the agent pod) is proven live by ``tests/attacks/live`` on a cluster; here
we verify the enforcement policy and manifests that drive it.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from agent.runtime import AgentRuntime, AmbientCredentialsError, find_ambient_credentials
from enforcer.policy import EgressPolicy
from tests.harness import AGENT_KEYS, BUCKET, GATEWAY_SECRET

ROOT = Path(__file__).resolve().parents[2]
RESOURCE = f"s3://{BUCKET}/reports/q3-report.pdf"


def _docs(path):
    return [d for d in yaml.safe_load_all((ROOT / path).read_text()) if d]


# --- the agent has nothing to bypass with ---------------------------------------


def test_agent_runtime_refuses_to_start_with_cloud_credentials(control_plane):
    with pytest.raises(AmbientCredentialsError):
        AgentRuntime(object(), control_plane.agent(), env={"AWS_ACCESS_KEY_ID": "AKIA0000000000000000"})
    with pytest.raises(AmbientCredentialsError):
        AgentRuntime(object(), control_plane.agent(),
                     env={"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials"})


def test_agent_pod_spec_has_no_credential_sources():
    deploy = next(d for d in _docs("deploy/k8s/base/agent.yaml") if d["kind"] == "Deployment")
    spec = deploy["spec"]["template"]["spec"]
    assert spec["automountServiceAccountToken"] is False
    container = spec["containers"][0]
    env = {e["name"]: e for e in container.get("env", [])}
    assert find_ambient_credentials({k: "x" for k in env}, include_files=False) == []
    assert not container.get("envFrom")
    secret_refs = {e["valueFrom"]["secretKeyRef"]["name"] for e in env.values() if "valueFrom" in e}
    assert secret_refs == {"agentcap-agent-key"}  # its own AgentCap key, nothing cloud-related
    token = spec["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"]
    assert token["audience"] == "agentcap-gateway" and token["expirationSeconds"] <= 3600
    sc = container["securityContext"]
    assert sc["capabilities"]["drop"] == ["ALL"] and sc["allowPrivilegeEscalation"] is False


def test_agent_image_has_no_aws_sdk():
    dockerfile = (ROOT / "deploy/docker/agent.Dockerfile").read_text()
    assert "boto" not in dockerfile and "COPY broker" not in dockerfile


def test_sdk_without_credentials_cannot_call_aws(tmp_path):
    """What the agent container would see if it tried boto3 anyway."""
    pytest.importorskip("boto3")
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_") and "PROXY" not in k.upper()}
    env.update(HOME=str(tmp_path), AWS_METADATA_SERVICE_TIMEOUT="1", AWS_METADATA_SERVICE_NUM_ATTEMPTS="1",
               AWS_EC2_METADATA_SERVICE_ENDPOINT="http://127.0.0.1:9/")
    code = (
        "import boto3, botocore.exceptions as e\n"
        "try:\n"
        "    boto3.client('s3', region_name='us-east-1').list_buckets()\n"
        "except e.NoCredentialsError:\n"
        "    print('NO_CREDENTIALS')\n"
    )
    out = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
    assert "NO_CREDENTIALS" in out.stdout, out.stderr


# --- the control plane cannot be skipped ----------------------------------------


def test_broker_refuses_agents_that_skip_the_gateway(control_plane):
    cp = control_plane
    direct = {"X-Agent-Key": AGENT_KEYS["agent-2"]}
    r = cp.broker.post("/leases", json={"task_id": "t", "action": "s3:GetObject", "resource": RESOURCE}, headers=direct)
    assert r.status_code == 403
    r = cp.broker.post("/leases/execute", json={"lease_token": "x"}, headers=direct)
    assert r.status_code == 403


def test_broker_internal_api_requires_gateway_secret(control_plane):
    cp = control_plane
    body = {"action": "s3:GetObject", "resource": RESOURCE,
            "verdict": {"decision": "allow", "reasons": [], "engine": "forged"}}
    for headers in ({}, {"X-AgentCap-Internal-Auth": "guess", "X-AgentCap-Agent-Id": "agent-1"},
                    {"X-AgentCap-Agent-Id": "agent-1", "X-Agent-Key": AGENT_KEYS["agent-1"]}):
        assert cp.broker.post("/internal/actions", json=body, headers=headers).status_code == 401
    assert cp.audit("lease_issued") == []


def test_forged_allow_verdict_cannot_override_broker_policy(control_plane):
    """Even a caller holding the gateway secret cannot get an out-of-scope lease."""
    cp = control_plane
    headers = {"X-AgentCap-Internal-Auth": GATEWAY_SECRET, "X-AgentCap-Agent-Id": "agent-1",
               "X-AgentCap-Workload-Id": "agentcap-agents/agent-runner/uid-a"}
    for action, resource in (("s3:GetObject", f"s3://{BUCKET}/secrets/prod-credentials.txt"),
                             ("s3:DeleteBucket", f"s3://{BUCKET}"),
                             ("s3:GetObject", f"s3://{BUCKET}/reports/confidential/salaries.csv")):
        body = {"action": action, "resource": resource,
                "verdict": {"decision": "allow", "reasons": [], "engine": "forged"}}
        r = cp.broker.post("/internal/actions", json=body, headers=headers)
        assert r.status_code in (202, 403) and "lease_token" not in r.text


def test_agent_key_is_not_an_admin_key(control_plane):
    cp = control_plane
    assert cp.broker.post("/tasks", json={"action": "s3:GetObject", "resource": RESOURCE},
                          headers={"X-Admin-Key": AGENT_KEYS["agent-1"]}).status_code == 401


def test_unknown_agent_key_rejected_and_rate_limit_applies(control_plane, monkeypatch):
    import gateway.main as gateway_main

    cp = control_plane
    bad = {"X-Agent-Key": "not-a-real-key-000000", "X-Workload-Token": cp.workload_token()}
    assert cp.gateway.post("/v1/actions", json={"action": "s3:GetObject", "resource": RESOURCE},
                           headers=bad).status_code == 401
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "60")
    monkeypatch.setenv("RATE_LIMIT_BURST", "3")
    gateway_main._limiters.clear()
    codes = [cp.request_action("s3:DeleteBucket", f"s3://{BUCKET}").status_code for _ in range(5)]
    assert codes[:3] == [403, 403, 403] and codes[3:] == [429, 429]


# --- the network layer that blocks raw sockets ------------------------------------


@pytest.fixture
def egress():
    return EgressPolicy.for_agent_pod(["10.96.10.20"], 8443, ["10.96.0.10"])


@pytest.mark.parametrize("ip,port", [
    ("169.254.169.254", 80),  # IMDS
    ("169.254.170.2", 80),  # ECS credentials
    ("169.254.170.23", 80),  # EKS Pod Identity agent
    ("52.216.8.21", 443),  # an S3 endpoint
    ("54.239.29.25", 443),  # an STS endpoint
    ("10.96.20.30", 8000),  # the broker Service
    ("10.96.10.20", 8000),  # gateway IP, wrong port
    ("8.8.8.8", 53),  # outside DNS
])
def test_enforcer_blocks_bypass_destinations(egress, ip, port):
    assert egress.allows(ip, port) is False


def test_enforcer_allows_only_gateway_and_dns(egress):
    assert egress.allows("10.96.10.20", 8443)
    assert egress.allows("10.96.0.10", 53)
    assert egress.allows("127.0.0.1", 8080)
    assert not egress.allows("fd00:ec2::254", 80)


def test_metadata_deny_wins_inside_a_wide_allow():
    policy = EgressPolicy.for_agent_pod([], 8443, [], extra_allow=[("169.254.0.0/16", 0)])
    assert policy.allows("169.254.10.10", 80)
    assert not policy.allows("169.254.169.254", 80)


def test_network_policy_isolates_agent_namespace():
    docs = {d["metadata"]["name"]: d for d in _docs("deploy/k8s/base/networkpolicies.yaml")}
    deny = docs["agents-default-deny"]["spec"]
    assert deny["podSelector"] == {} and set(deny["policyTypes"]) == {"Ingress", "Egress"} and "egress" not in deny
    allow = docs["agents-allow-gateway-and-dns"]["spec"]["egress"]
    ports = sorted((p["protocol"], p["port"]) for rule in allow for p in rule["ports"])
    assert ports == [("TCP", 53), ("TCP", 8443), ("UDP", 53)]
    assert all("ipBlock" not in peer for rule in allow for peer in rule["to"])
    broker = docs["broker-ingress-from-gateway-only"]["spec"]["ingress"][0]["from"]
    assert {p["podSelector"]["matchLabels"]["app.kubernetes.io/name"] for p in broker} == {
        "agentcap-gateway", "agentcap-prometheus", "agentcap-admin"}
