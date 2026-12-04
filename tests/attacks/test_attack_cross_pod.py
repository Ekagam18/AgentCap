"""Scenario 4: a lease stolen from one pod and used from another."""

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from shared.lease_tokens import LeaseSigner
from tests.harness import AGENT_KEYS, BUCKET

RESOURCE = f"s3://{BUCKET}/reports/q3-report.pdf"


def _lease(cp, **who):
    r = cp.request_action("s3:GetObject", RESOURCE, **who)
    assert r.status_code == 201, r.text
    return r.json()["lease_token"]


def test_lease_from_other_pod_rejected_and_not_burned(control_plane):
    cp = control_plane
    token = _lease(cp, pod="agent-pod-a", uid="uid-a")
    stolen = cp.execute(token, pod="agent-pod-b", uid="uid-b")
    assert stolen.status_code == 403
    # The rightful pod can still use it: the theft attempt did not consume it.
    assert cp.execute(token, pod="agent-pod-a", uid="uid-a").status_code == 200


def test_cross_pod_rejected_by_broker_without_gateway_precheck(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.delenv("LEASE_PUBLIC_KEY_FILE")
    token = _lease(cp, uid="uid-a")
    assert cp.execute(token, uid="uid-b").status_code == 403
    assert cp.audit("lease_execution_rejected")[-1]["outcome"] == "workload_mismatch"


def test_lease_from_other_agent_rejected(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.delenv("LEASE_PUBLIC_KEY_FILE")
    token = _lease(cp, agent_id="agent-1")
    res = cp.gateway.post("/v1/leases/execute", json={"lease_token": token},
                          headers={"X-Agent-Key": AGENT_KEYS["agent-2"], "X-Workload-Token": cp.workload_token()})
    assert res.status_code == 403
    assert cp.audit("lease_execution_rejected")[-1]["outcome"] == "agent_mismatch"


def test_forged_lease_signed_by_attacker_key_rejected(control_plane, monkeypatch):
    cp = control_plane
    monkeypatch.delenv("LEASE_PUBLIC_KEY_FILE")
    attacker = LeaseSigner(Ed25519PrivateKey.generate())
    forged = attacker.sign(lease_id="x", task_id="t", agent_id="agent-1",
                           workload_id="agentcap-agents/agent-runner/uid-a", action="s3:GetObject",
                           resource=RESOURCE, nonce="n" * 43, expires_at=2_000_000_000)
    assert cp.execute(forged).status_code == 403
    assert cp.audit("lease_execution_rejected")[-1]["outcome"] == "signature_invalid"


def test_agent_key_restricted_to_its_service_account(control_plane):
    cp = control_plane
    r = cp.request_action("s3:GetObject", RESOURCE, service_account="some-other-sa")
    assert r.status_code == 403
    r = cp.request_action("s3:GetObject", RESOURCE, namespace="default")
    assert r.status_code == 403


def test_forged_or_expired_workload_token_rejected(control_plane):
    cp = control_plane
    forged = cp.request_action("s3:GetObject", RESOURCE, secret="not-the-real-secret-123")
    assert forged.status_code == 401
    expired = cp.request_action("s3:GetObject", RESOURCE, ttl=-60)
    assert expired.status_code == 401
    missing = cp.gateway.post("/v1/actions", json={"action": "s3:GetObject", "resource": RESOURCE},
                              headers={"X-Agent-Key": AGENT_KEYS["agent-1"]})
    assert missing.status_code == 401


def test_signing_key_material_is_not_in_token(control_plane):
    cp = control_plane
    token = _lease(cp)
    seed = cp.signing_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption())
    assert base64.urlsafe_b64encode(seed).rstrip(b"=").decode() not in token
