"""In-process AgentCap control plane for integration and attack tests.

Runs the real gateway and broker FastAPI apps in one process: the agent client
talks to the gateway through an httpx transport, the gateway talks to the broker
through a Starlette TestClient, and AWS (STS + S3) is moto. No network, no keys.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from agent.client import AgentCapClient
from shared.workload import issue_dev_workload_token

ADMIN_KEY = "test-admin-key-0123456789"
USER_KEY = "test-user-key-0123456789"
AGENT_KEYS = {"agent-1": "agent-one-key-0123456789", "agent-2": "agent-two-key-0123456789"}
GATEWAY_SECRET = "gateway-internal-secret-0123456789"
WORKLOAD_SECRET = "dev-workload-secret-0123456789"
BUCKET = "agentcap-demo"
PREFIX = "reports/"
SENSITIVE = "reports/confidential/"
ROLE_ARN = "arn:aws:iam::123456789012:role/agentcap-executor"
NAMESPACE = "agentcap-agents"
SERVICE_ACCOUNT = "agent-runner"

OBJECTS = {
    "reports/q3-report.pdf": b"%PDF-1.4 Q3 revenue: $42.0M\n",
    "reports/confidential/salaries.csv": b"name,salary\nalice,1\n",
    "secrets/prod-credentials.txt": b"AKIA-DO-NOT-LEAK\n",
}


class InProcessTransport(httpx.BaseTransport):
    """Route an httpx.Client's requests into a Starlette TestClient."""

    def __init__(self, test_client: TestClient) -> None:
        self._tc = test_client

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        headers = {k: v for k, v in request.headers.items() if k.lower() not in {"host", "content-length"}}
        response = self._tc.request(
            request.method,
            request.url.raw_path.decode("ascii"),
            content=request.read(),
            headers=headers,
        )
        return httpx.Response(
            response.status_code,
            headers=[(k, v) for k, v in response.headers.items() if k.lower() != "content-encoding"],
            content=response.content,
        )


@dataclass
class ControlPlane:
    gateway: TestClient
    broker: TestClient
    db_path: Path
    s3: Any
    tmp_path: Path
    signing_key: Ed25519PrivateKey
    clients: list = field(default_factory=list)

    def workload_token(self, pod: str = "agent-pod-a", uid: str = "uid-a", *, namespace: str = NAMESPACE,
                       service_account: str = SERVICE_ACCOUNT, ttl: int = 600, secret: str = WORKLOAD_SECRET) -> str:
        return issue_dev_workload_token(
            secret, namespace=namespace, service_account=service_account,
            pod_name=pod, pod_uid=uid, ttl_seconds=ttl,
        )

    def headers(self, agent_id: str = "agent-1", pod: str = "agent-pod-a", uid: str = "uid-a", **kw) -> dict:
        return {"X-Agent-Key": AGENT_KEYS[agent_id], "X-Workload-Token": self.workload_token(pod, uid, **kw)}

    def register_intent(self, text: str, agent_id: str = "agent-1") -> str:
        r = self.broker.post("/intents", json={"agent_id": agent_id, "text": text}, headers={"X-User-Key": USER_KEY})
        assert r.status_code == 201, r.text
        return r.json()["intent_id"]

    def agent(self, agent_id: str = "agent-1", pod: str = "agent-pod-a", uid: str = "uid-a",
              intent_id: str | None = None) -> AgentCapClient:
        client = AgentCapClient(
            "http://127.0.0.1:8080",
            AGENT_KEYS[agent_id],
            api_prefix="v1/",
            workload_token=self.workload_token(pod, uid),
            transport=InProcessTransport(self.gateway),
            intent_id=intent_id,
        )
        self.clients.append(client)
        return client

    @property
    def admin(self) -> dict:
        return {"X-Admin-Key": ADMIN_KEY}

    def request_action(self, action: str, resource: str, **who) -> httpx.Response:
        return self.gateway.post("/v1/actions", json={"action": action, "resource": resource}, headers=self.headers(**who))

    def execute(self, token: str, **who) -> httpx.Response:
        return self.gateway.post("/v1/leases/execute", json={"lease_token": token}, headers=self.headers(**who))

    def audit(self, event_type: str | None = None) -> list[dict]:
        from broker.database import get_audit_events

        return get_audit_events(event_type=event_type, db_path=self.db_path)

    def decisions(self) -> list[dict]:
        from broker.approvals import list_decisions

        return list_decisions(db_path=self.db_path, limit=1000)

    def object_exists(self, key: str) -> bool:
        try:
            self.s3.head_object(Bucket=BUCKET, Key=key)
            return True
        except Exception:
            return False


def configure_env(monkeypatch, tmp_path: Path) -> tuple[Path, Ed25519PrivateKey]:
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub_file = tmp_path / "lease-signing.pub.pem"
    pub_file.write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    db_path = tmp_path / "agentcap.db"
    ring = {
        "agents": [
            {
                "agent_id": "agent-1",
                "keys": [{"kid": "k1", "key": AGENT_KEYS["agent-1"]}],
                "workloads": [f"{NAMESPACE}/{SERVICE_ACCOUNT}"],
            },
            {"agent_id": "agent-2", "keys": [{"kid": "k2", "key": AGENT_KEYS["agent-2"]}]},
        ]
    }
    for name in ("AGENT_API_KEY", "AGENT_KEYS_FILE", "OPA_URL", "LEASE_STORE", "REDIS_URL", "AGENTCAP_ENV",
                 "LEASE_TOKEN_FORMAT", "LEASE_PREVIOUS_PUBLIC_KEY_FILES", "S3_MAX_OBJECT_BYTES",
                 "RISK_ENGINE", "RISK_REQUIRE_INTENT", "RISK_LLM", "AGENT_INTENT_ID"):
        monkeypatch.delenv(name, raising=False)
    env = {
        "ADMIN_API_KEY": ADMIN_KEY,
        "USER_API_KEY": USER_KEY,
        "AGENT_KEYS": json.dumps(ring),
        "AGENT_ID": "agent-1",
        "ALLOWED_S3_BUCKET": BUCKET,
        "ALLOWED_S3_PREFIX": PREFIX,
        "SENSITIVE_S3_PREFIXES": SENSITIVE,
        "DATABASE_PATH": str(db_path),
        "GATEWAY_SHARED_SECRET": GATEWAY_SECRET,
        "WORKLOAD_IDENTITY_MODE": "dev",
        "WORKLOAD_DEV_SECRET": WORKLOAD_SECRET,
        "LEASE_SIGNING_KEY": base64.b64encode(seed).decode(),
        "LEASE_PUBLIC_KEY_FILE": str(pub_file),
        "BROKER_REQUIRE_GATEWAY": "true",
        "LEASE_REQUIRE_SIGNED": "true",
        "BROKER_URL": "http://broker.internal.invalid",
        "AWS_ROLE_ARN": ROLE_ARN,
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
        "RATE_LIMIT_PER_MINUTE": "6000",
        "RATE_LIMIT_BURST": "1000",
        "AUDIT_EXPORT_DIR": str(tmp_path / "audit-export"),
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return db_path, key
