"""Static checks on the Kubernetes manifests and Dockerfiles."""

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
K8S = ROOT / "deploy/k8s"


def all_docs():
    for path in sorted(K8S.rglob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text()):
            if doc:
                yield path, doc


def test_every_manifest_parses_and_has_kind():
    docs = list(all_docs())
    assert len(docs) > 30
    for path, doc in docs:
        assert "kind" in doc and "apiVersion" in doc, path


def _workloads():
    for path, doc in all_docs():
        if doc["kind"] in ("Deployment", "DaemonSet", "Job"):
            yield path, doc


def test_only_enforcer_is_privileged_and_no_secrets_inline():
    for path, doc in _workloads():
        spec = doc["spec"]["template"]["spec"]
        for c in spec["containers"]:
            privileged = c.get("securityContext", {}).get("privileged", False)
            assert privileged == (doc["metadata"]["name"] == "agentcap-enforcer"), path
            for e in c.get("env", []):
                assert not ("KEY" in e["name"] and "value" in e and "SECRET" in e["name"]), (path, e)


def test_aws_material_only_reaches_broker_and_seed():
    for path, doc in _workloads():
        text = yaml.safe_dump(doc)
        if "agentcap-broker-aws" in text or "AWS_ROLE_ARN" in text:
            assert doc["metadata"]["name"] in ("agentcap-broker", "agentcap-seed"), path


def test_namespaces_and_pod_security():
    ns = {d["metadata"]["name"]: d for _, d in all_docs() if d["kind"] == "Namespace"}
    assert ns["agentcap-agents"]["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
    assert set(ns) == {"agentcap-agents", "agentcap-system", "agentcap-node"}


def test_gateway_runs_tls_opa_and_tokenreview():
    gw = next(d for _, d in all_docs() if d["kind"] == "Deployment" and d["metadata"]["name"] == "agentcap-gateway")
    containers = {c["name"]: c for c in gw["spec"]["template"]["spec"]["containers"]}
    env = {e["name"]: e.get("value") for e in containers["gateway"]["env"]}
    assert env["WORKLOAD_IDENTITY_MODE"] == "kubernetes" and env["OPA_URL"] == "http://127.0.0.1:8181"
    assert env["TLS_CERT_FILE"] and "opa" in containers
    crb = next(d for _, d in all_docs() if d["kind"] == "ClusterRoleBinding"
               and d["metadata"]["name"] == "agentcap-gateway-tokenreview")
    assert crb["roleRef"]["name"] == "system:auth-delegator"


def test_dockerfiles_present():
    for name in ("broker", "gateway", "agent", "enforcer"):
        assert (ROOT / f"deploy/docker/{name}.Dockerfile").exists()
    assert "boto3" not in (ROOT / "deploy/docker/gateway.Dockerfile").read_text()


@pytest.mark.skipif(shutil.which("kustomize") is None and shutil.which("kubectl") is None,
                    reason="kustomize/kubectl not installed")
@pytest.mark.parametrize("overlay", ["kind", "eks"])
def test_overlays_build(overlay):
    cmd = ["kustomize", "build"] if shutil.which("kustomize") else ["kubectl", "kustomize"]
    res = subprocess.run([*cmd, str(K8S / "overlays" / overlay)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    docs = [d for d in yaml.safe_load_all(res.stdout) if d]
    assert any(d["kind"] == "DaemonSet" for d in docs)
    if shutil.which("kubeconform"):
        v = subprocess.run(["kubeconform", "-strict", "-summary", "-ignore-missing-schemas", "-"], input=res.stdout,
                           capture_output=True, text=True)
        assert v.returncode == 0, v.stdout + v.stderr
