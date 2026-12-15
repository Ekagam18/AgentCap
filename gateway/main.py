"""AgentCap gateway (PEP).

Every agent call enters the control plane here. The gateway

1. authenticates the agent key (multi-agent key ring with rotation),
2. verifies the caller's workload identity (projected ServiceAccount token via
   TokenReview, or a dev-signed token locally) and checks the key may be used
   from that workload,
3. rate-limits per agent,
4. asks the PDP (OPA, falling back to the embedded policy) for a verdict,
5. pre-verifies signed lease tokens and their agent/workload binding, and
6. forwards to the broker's ``/internal/*`` API with the shared internal secret.

If the broker cannot be reached the gateway answers 503 and nothing is issued.
"""

from __future__ import annotations

import functools
import logging
import os
from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from policy.engine import DECISION_DENY
from policy.pdp import PolicyDecisionPoint
from shared import metrics
from shared.keyring import AgentKey, AgentKeyRing, KeyRingConfigError
from shared.lease_tokens import (
    MAX_TOKEN_LENGTH,
    LeaseKeyConfigError,
    LeaseTokenError,
    LeaseVerifier,
    is_signed_token,
    load_verifier_from_env,
)
from shared.ratelimit import TokenBucketLimiter
from shared.workload import (
    WorkloadConfigError,
    WorkloadIdentity,
    WorkloadVerificationError,
    WorkloadVerifier,
    verifier_from_env,
)

logger = logging.getLogger(__name__)

SERVICE = "gateway"
INTERNAL_AUTH_HEADER = "X-AgentCap-Internal-Auth"
AGENT_ID_HEADER = "X-AgentCap-Agent-Id"
WORKLOAD_ID_HEADER = "X-AgentCap-Workload-Id"

app = FastAPI(title="AgentCap Gateway")
metrics.install_metrics(app, SERVICE)


class ActionBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(..., min_length=1, max_length=128)
    resource: str = Field(..., min_length=1, max_length=1024)


class LeaseBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task_id: str = Field(..., min_length=1, max_length=128)
    action: str = Field(..., min_length=1, max_length=128)
    resource: str = Field(..., min_length=1, max_length=1024)


class ExecuteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lease_token: str = Field(..., min_length=1, max_length=MAX_TOKEN_LENGTH)


@dataclass(frozen=True)
class GatewayCaller:
    agent_id: str
    key: AgentKey
    workload: WorkloadIdentity | None

    @property
    def workload_id(self) -> str | None:
        return self.workload.workload_id if self.workload else None


def _config_error(what: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail=f"Server configuration error: {what}",
    )


# --- dependencies (all overridable in tests) ----------------------------------


def get_key_ring() -> AgentKeyRing:
    try:
        ring = AgentKeyRing.from_env()
    except KeyRingConfigError:
        raise _config_error("agent key ring is invalid") from None
    if ring is None:
        raise _config_error("no agent keys configured (AGENT_KEYS_FILE, AGENT_KEYS or AGENT_API_KEY)")
    return ring


@functools.lru_cache(maxsize=8)
def _verifier_for(mode: str, secret: str, audience: str, env_name: str, api: str) -> WorkloadVerifier:
    return verifier_from_env(
        {
            "WORKLOAD_IDENTITY_MODE": mode,
            "WORKLOAD_DEV_SECRET": secret,
            "WORKLOAD_TOKEN_AUDIENCE": audience,
            "AGENTCAP_ENV": env_name,
            "KUBERNETES_API_URL": api,
        }
    )


def get_workload_verifier() -> WorkloadVerifier:
    try:
        return _verifier_for(
            os.getenv("WORKLOAD_IDENTITY_MODE", "dev"),
            os.getenv("WORKLOAD_DEV_SECRET", ""),
            os.getenv("WORKLOAD_TOKEN_AUDIENCE", "agentcap-gateway"),
            os.getenv("AGENTCAP_ENV", ""),
            os.getenv("KUBERNETES_API_URL", "https://kubernetes.default.svc"),
        )
    except WorkloadConfigError as err:
        logger.error("Workload identity configuration error: %s", err)
        raise _config_error("workload identity verification is misconfigured") from None


def get_pdp() -> PolicyDecisionPoint:
    return _pdp_for(
        os.getenv("ALLOWED_S3_BUCKET", ""),
        os.getenv("ALLOWED_S3_PREFIX", ""),
        os.getenv("SENSITIVE_S3_PREFIXES", ""),
        os.getenv("OPA_URL", ""),
        os.getenv("OPA_FALLBACK", "python"),
    )


@functools.lru_cache(maxsize=8)
def _pdp_for(bucket: str, prefix: str, sensitive: str, opa_url: str, fallback: str) -> PolicyDecisionPoint:
    return PolicyDecisionPoint.from_env(
        {
            "ALLOWED_S3_BUCKET": bucket,
            "ALLOWED_S3_PREFIX": prefix,
            "SENSITIVE_S3_PREFIXES": sensitive,
            "OPA_URL": opa_url,
            "OPA_FALLBACK": fallback,
        }
    )


def get_lease_verifier() -> LeaseVerifier | None:
    """Gateway-side pre-verification needs only the broker's public key."""
    try:
        return load_verifier_from_env()
    except LeaseKeyConfigError:
        raise _config_error("lease public key could not be loaded") from None


@functools.lru_cache(maxsize=4)
def _broker_client_for(url: str, timeout: float, ca_bundle: str) -> httpx.Client:
    verify: Any = ca_bundle if ca_bundle else True
    # trust_env=False: control-plane traffic must never be routed through an HTTP proxy.
    return httpx.Client(base_url=url, timeout=timeout, verify=verify, follow_redirects=False, trust_env=False)


def get_broker_client() -> Any:
    url = os.getenv("BROKER_URL", "").strip()
    if not url:
        raise _config_error("BROKER_URL is not configured")
    return _broker_client_for(url, float(os.getenv("BROKER_TIMEOUT_SECONDS", "10")), os.getenv("BROKER_CA_BUNDLE", ""))


_limiters: dict[tuple[float, int], TokenBucketLimiter] = {}


def get_rate_limiter() -> TokenBucketLimiter:
    try:
        rate = float(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
        burst = int(os.getenv("RATE_LIMIT_BURST", "20"))
    except ValueError:
        raise _config_error("RATE_LIMIT_PER_MINUTE/RATE_LIMIT_BURST must be numbers") from None
    if rate <= 0 or burst <= 0:
        raise _config_error("rate limits must be positive")
    key = (rate, burst)
    if key not in _limiters:
        _limiters[key] = TokenBucketLimiter(rate, burst)
    return _limiters[key]


def authenticate_caller(
    x_agent_key: str | None = Header(None, alias="X-Agent-Key"),
    x_workload_token: str | None = Header(None, alias="X-Workload-Token"),
    ring: AgentKeyRing = Depends(get_key_ring),
    verifier: WorkloadVerifier = Depends(get_workload_verifier),
    limiter: TokenBucketLimiter = Depends(get_rate_limiter),
) -> GatewayCaller:
    key = ring.authenticate(x_agent_key)
    if key is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing agent API key")
    try:
        workload = verifier.verify(x_workload_token)
    except WorkloadVerificationError:
        metrics.WORKLOAD_AUTH_FAILURES.labels(SERVICE).inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing workload identity"
        ) from None
    except WorkloadConfigError:
        raise _config_error("workload identity verification is misconfigured") from None
    if key.workloads and (workload is None or not key.allows_workload(workload.service_account_ref)):
        metrics.WORKLOAD_AUTH_FAILURES.labels(SERVICE).inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Agent key is not permitted for this workload"
        )
    if not limiter.allow(key.agent_id):
        metrics.RATE_LIMITED.labels(SERVICE).inc()
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Rate limit exceeded")
    return GatewayCaller(agent_id=key.agent_id, key=key, workload=workload)


# --- forwarding ---------------------------------------------------------------


def _internal_headers(caller: GatewayCaller) -> dict[str, str]:
    secret = os.getenv("GATEWAY_SHARED_SECRET", "")
    if not secret:
        raise _config_error("GATEWAY_SHARED_SECRET is not configured")
    headers = {INTERNAL_AUTH_HEADER: secret, AGENT_ID_HEADER: caller.agent_id}
    if caller.workload_id is not None:
        headers[WORKLOAD_ID_HEADER] = caller.workload_id
    return headers


def _forward(client: Any, method: str, path: str, caller: GatewayCaller, body: dict | None = None) -> JSONResponse:
    headers = _internal_headers(caller)
    try:
        if method == "GET":
            response = client.get(path, headers=headers)
        else:
            response = client.post(path, json=body, headers=headers)
    except Exception as exc:  # broker down, DNS failure, timeout: fail safe
        logger.error("Broker call failed: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Broker unavailable; request was not authorized"},
        )
    try:
        content = response.json()
    except ValueError:
        content = {"detail": "Invalid broker response"}
        return JSONResponse(status_code=status.HTTP_502_BAD_GATEWAY, content=content)
    out = JSONResponse(status_code=response.status_code, content=content)
    if response.headers.get("cache-control"):
        out.headers["Cache-Control"] = response.headers["cache-control"]
    if response.headers.get("x-content-type-options"):
        out.headers["X-Content-Type-Options"] = response.headers["x-content-type-options"]
    return out


# --- endpoints ----------------------------------------------------------------


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready")
def ready(client: Any = Depends(get_broker_client)) -> dict[str, str]:
    try:
        response = client.get("/health")
        if response.status_code != 200:
            raise RuntimeError
    except Exception:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Broker unavailable")
    return {"status": "ready"}


_INTENT_ID = __import__("re").compile(r"^[A-Za-z0-9_-]{1,128}$")


@app.post("/v1/actions")
def request_action(
    body: ActionBody,
    x_intent_id: str | None = Header(None, alias="X-Intent-Id"),
    caller: GatewayCaller = Depends(authenticate_caller),
    pdp: PolicyDecisionPoint = Depends(get_pdp),
    client: Any = Depends(get_broker_client),
) -> JSONResponse:
    """Structured action request → lease (allow), pending approval, or denial."""
    workload = None
    if caller.workload:
        workload = {
            "namespace": caller.workload.namespace,
            "service_account": caller.workload.service_account,
            "pod_uid": caller.workload.pod_uid,
        }
    verdict = pdp.evaluate(body.action, body.resource, agent_id=caller.agent_id, workload=workload)
    metrics.POLICY_DECISIONS.labels(SERVICE, verdict.decision, verdict.engine).inc()
    logger.info(
        "policy_decision",
        extra={
            "event": "policy_decision",
            "agent_id": caller.agent_id,
            "workload_id": caller.workload_id,
            "action": body.action[:128],
            "decision": verdict.decision,
            "reasons": list(verdict.reasons),
            "engine": verdict.engine,
        },
    )
    forwarded = _forward(
        client,
        "POST",
        "/internal/actions",
        caller,
        {"action": body.action, "resource": body.resource, "verdict": verdict.to_dict(),
         # The intent id references a task the *user side* registered; an unknown,
         # expired or foreign id is judged as high risk by the broker's AI Risk Engine.
         "intent_id": x_intent_id if x_intent_id and _INTENT_ID.fullmatch(x_intent_id) else
         ("invalid" if x_intent_id else None)},
    )
    if verdict.decision == DECISION_DENY and forwarded.status_code >= 500:
        # The broker only records denials; a denial stands even if it is down.
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={"decision": DECISION_DENY, "reasons": list(verdict.reasons), "detail": "Access denied by policy"},
        )
    return forwarded


@app.post("/v1/leases")
def request_lease(
    body: LeaseBody,
    caller: GatewayCaller = Depends(authenticate_caller),
    client: Any = Depends(get_broker_client),
) -> JSONResponse:
    """Lease for an administrator-approved task, bound to the caller's workload."""
    return _forward(client, "POST", "/internal/leases", caller, body.model_dump())


@app.post("/v1/leases/execute")
def execute_lease(
    body: ExecuteBody,
    caller: GatewayCaller = Depends(authenticate_caller),
    verifier: LeaseVerifier | None = Depends(get_lease_verifier),
    client: Any = Depends(get_broker_client),
) -> JSONResponse:
    if verifier is not None and is_signed_token(body.lease_token):
        try:
            claims = verifier.verify(body.lease_token)
        except LeaseTokenError:
            claims = None
        if claims is None or claims.agent_id != caller.agent_id or claims.workload_id != caller.workload_id:
            metrics.LEASE_REJECTIONS.labels(SERVICE, "gateway_precheck").inc()
            logger.warning(
                "lease_rejected_at_gateway",
                extra={"event": "lease_rejected_at_gateway", "agent_id": caller.agent_id,
                       "workload_id": caller.workload_id},
            )
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Invalid, expired, or already consumed lease token"},
            )
    return _forward(client, "POST", "/internal/leases/execute", caller, body.model_dump())


@app.get("/v1/approvals/{approval_id}")
def approval_status(
    approval_id: str,
    caller: GatewayCaller = Depends(authenticate_caller),
    client: Any = Depends(get_broker_client),
) -> JSONResponse:
    if not approval_id or len(approval_id) > 128 or "/" in approval_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
    return _forward(client, "GET", f"/internal/approvals/{approval_id}", caller)
