import json
import time

import httpx
import pytest

from shared.workload import (
    DevWorkloadVerifier,
    DisabledWorkloadVerifier,
    KubernetesTokenReviewVerifier,
    WorkloadConfigError,
    WorkloadVerificationError,
    issue_dev_workload_token,
    verifier_from_env,
)

SECRET = "dev-secret-0123456789abcdef"


def tok(**kw):
    args = dict(namespace="agentcap-agents", service_account="agent-runner", pod_name="p", pod_uid="u1")
    args.update(kw)
    return issue_dev_workload_token(SECRET, **args)


def test_dev_token_roundtrip():
    ident = DevWorkloadVerifier(SECRET).verify(tok())
    assert ident.workload_id == "agentcap-agents/agent-runner/u1"
    assert ident.service_account_ref == "agentcap-agents/agent-runner"


@pytest.mark.parametrize("token", [None, "", "a.b", "a.b.c", tok(ttl_seconds=-30),
                                   issue_dev_workload_token("other-secret-0123456789", namespace="n",
                                                            service_account="s", pod_name="p", pod_uid="u"),
                                   tok(audience="someone-else"),
                                   tok(now=time.time() + 3600)])
def test_dev_token_rejections(token):
    with pytest.raises(WorkloadVerificationError):
        DevWorkloadVerifier(SECRET).verify(token)


def test_tokenreview_verifier(tmp_path):
    bearer = tmp_path / "token"
    bearer.write_text("gateway-sa-token")
    seen = []

    def api(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append((request.headers["authorization"], body["spec"]))
        if body["spec"]["token"] == "good":
            return httpx.Response(201, json={"status": {
                "authenticated": True, "audiences": ["agentcap-gateway"],
                "user": {"username": "system:serviceaccount:agentcap-agents:agent-runner",
                         "extra": {"authentication.kubernetes.io/pod-name": ["agent-0"],
                                   "authentication.kubernetes.io/pod-uid": ["uid-0"]}}}})
        if body["spec"]["token"] == "unbound":
            return httpx.Response(201, json={"status": {"authenticated": True, "user": {
                "username": "system:serviceaccount:agentcap-agents:agent-runner"}}})
        if body["spec"]["token"] == "user":
            return httpx.Response(201, json={"status": {"authenticated": True, "user": {"username": "alice"}}})
        return httpx.Response(201, json={"status": {"authenticated": False}})

    v = KubernetesTokenReviewVerifier(api_server="https://k8s.test", bearer_token_file=str(bearer), ca_file=None,
                                      transport=httpx.MockTransport(api))
    ident = v.verify("good")
    assert ident.workload_id == "agentcap-agents/agent-runner/uid-0"
    assert v.verify("good") == ident and len(seen) == 1  # cached
    assert seen[0] == ("Bearer gateway-sa-token", {"token": "good", "audiences": ["agentcap-gateway"]})
    for bad in ("bad", "unbound", "user", ""):
        with pytest.raises(WorkloadVerificationError):
            v.verify(bad)


def test_verifier_from_env():
    assert isinstance(verifier_from_env({"WORKLOAD_IDENTITY_MODE": "disabled"}), DisabledWorkloadVerifier)
    assert isinstance(verifier_from_env({"WORKLOAD_DEV_SECRET": SECRET}), DevWorkloadVerifier)
    with pytest.raises(WorkloadConfigError):
        verifier_from_env({"WORKLOAD_IDENTITY_MODE": "dev", "WORKLOAD_DEV_SECRET": SECRET, "AGENTCAP_ENV": "production"})
    with pytest.raises(WorkloadConfigError):
        verifier_from_env({"WORKLOAD_IDENTITY_MODE": "disabled", "AGENTCAP_ENV": "production"})
    with pytest.raises(WorkloadConfigError):
        verifier_from_env({"WORKLOAD_DEV_SECRET": "short"})
    with pytest.raises(WorkloadConfigError):
        verifier_from_env({"WORKLOAD_IDENTITY_MODE": "magic"})
