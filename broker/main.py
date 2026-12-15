"""AgentCap authorization broker: task lifecycle, one-action leases, and scoped execution.

Agent-facing endpoints come in two flavours:

* ``/leases`` and ``/leases/execute`` authenticate the agent directly with its API
  key. This is the original MVP interface, kept for local development and the
  existing tests. Set ``BROKER_REQUIRE_GATEWAY=true`` to switch it off.
* ``/internal/*`` endpoints accept calls only from the AgentCap gateway (shared
  secret in ``X-AgentCap-Internal-Auth``). The gateway has already authenticated
  the agent and verified its workload identity, and passes both along; every
  lease issued here is bound to that workload.

Administrators use ``/tasks``, ``/approvals``, and ``/audit/*`` with ``X-Admin-Key``.
"""

from __future__ import annotations

import base64
import hmac
import logging
import os
import time
from pathlib import Path
from typing import Any, Callable

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from broker.approvals import (
    ApprovalError,
    create_approval,
    decide_approval,
    get_approval,
    list_approvals,
    list_decisions,
    record_decision,
)
from broker.audit_chain import export_jsonl, verify_table
from broker.dashboard import DASHBOARD_HTML, dashboard_snapshot
from broker.database import (
    DEFAULT_DB,
    TOKEN_FORMAT_OPAQUE,
    TOKEN_FORMAT_SIGNED,
    TaskUnavailableError,
    connect,
    record_audit_event,
)
from broker.execution_service import (
    ExecutionAuditError,
    InvalidLeaseTokenError,
    execute_lease_token,
)
from broker.s3_executor import (
    DEFAULT_MAX_OBJECT_BYTES,
    S3ExecutorError,
    S3ObjectTooLargeError,
    S3ServiceError,
)
from broker.lease_store import LeaseStore, LeaseStoreConfigError, lease_store_from_env
from broker import risk_store
from risk.engine import RiskEngine, stricter
from risk.scanner import scan_bytes
from broker.sts import scoped_s3_client_for_lease, validate_role_arn
from broker.tasks import DEFAULT_TASK_TTL_SECONDS, create_task, get_task
from policy.checks import (
    PolicyViolationError,
    validate_action_and_resource,
    validate_task_match,
)
from policy.engine import (
    DECISION_ALLOW,
    DECISION_APPROVAL_REQUIRED,
    DECISION_DENY,
    DECISIONS,
    PolicyConfig,
    evaluate,
)
from shared import metrics
from shared.keyring import AgentKeyRing, KeyRingConfigError
from shared.lease_tokens import (
    MAX_TOKEN_LENGTH,
    LeaseKeyConfigError,
    LeaseSigner,
    LeaseTokenError,
    is_signed_token,
    load_signer_from_env,
    load_verifier_from_env,
)

logger = logging.getLogger(__name__)

app = FastAPI(title="AgentCap Authorization Broker")
metrics.install_metrics(app, "broker")

LEASE_TTL_SECONDS = 60
SERVICE = "broker"

INTERNAL_AUTH_HEADER = "X-AgentCap-Internal-Auth"
AGENT_ID_HEADER = "X-AgentCap-Agent-Id"
WORKLOAD_ID_HEADER = "X-AgentCap-Workload-Id"

_RESTRICTIVENESS = {DECISION_ALLOW: 0, DECISION_APPROVAL_REQUIRED: 1, DECISION_DENY: 2}


class TaskCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str = Field(..., description="Action to approve, e.g. s3:GetObject")
    resource: str = Field(..., description="S3 resource URI")
    agent_id: str | None = Field(
        None, min_length=1, max_length=128, description="Agent the task is for (default AGENT_ID)"
    )


class TaskResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task_id: str
    agent_id: str
    action: str
    resource: str
    expires_in: int


class LeaseCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task_id: str = Field(..., min_length=1, max_length=128)
    action: str = Field(..., description="Requested action")
    resource: str = Field(..., description="Requested resource")


class LeaseResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lease_token: str
    expires_in: int
    token_type: str = "Bearer"


class LeaseExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # Keep the token opaque: do not strip or normalize it.
    lease_token: str = Field(
        ...,
        min_length=1,
        max_length=MAX_TOKEN_LENGTH,
        description="Single-use lease token (signed acl1.* or legacy opaque)",
    )


class LeaseExecuteResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content_base64: str
    content_length: int
    content_type: str | None = None
    etag: str | None = None
    content_risk: dict | None = None


class PolicyVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str
    reasons: list[str] = Field(default_factory=list, max_length=32)
    engine: str = Field("gateway", max_length=32)


class ActionRequest(BaseModel):
    """A structured action request forwarded by the gateway with its PDP verdict."""

    model_config = ConfigDict(extra="forbid")
    action: str = Field(..., min_length=1, max_length=128)
    resource: str = Field(..., min_length=1, max_length=1024)
    verdict: PolicyVerdict
    intent_id: str | None = Field(None, max_length=128)


class IntentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(..., min_length=1, max_length=128)
    text: str = Field(..., min_length=1, max_length=1000)
    ttl_seconds: int = Field(1800, ge=30, le=86400)


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decided_by: str = Field("admin", min_length=1, max_length=128)


class Caller(BaseModel):
    agent_id: str
    workload_id: str | None = None


def get_db_path() -> Path:
    env_path = os.getenv("DATABASE_PATH")
    return Path(env_path) if env_path else DEFAULT_DB


def get_configured_agent_id() -> str:
    return os.getenv("AGENT_ID", "agent-default")


def get_task_ttl_seconds() -> int:
    """How long an admin approval remains valid before a lease is requested."""
    raw = os.getenv("TASK_TTL_SECONDS", str(DEFAULT_TASK_TTL_SECONDS))
    try:
        ttl_seconds = int(raw)
    except (TypeError, ValueError):
        ttl_seconds = 0
    if ttl_seconds <= 0:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: TASK_TTL_SECONDS must be a positive integer",
        )
    return ttl_seconds


def get_s3_client() -> Any:
    """Optional injected S3 client; None uses the executor's default boto3 client."""
    return None


def get_sts_client() -> Any:
    """Optional injected STS client; None uses boto3."""
    return None


def get_s3_client_builder() -> Callable[[dict], Any] | None:
    """Optional builder for an S3 client using temporary STS credentials."""
    return None


def get_role_arn() -> str | None:
    """Enable per-lease STS credentials when AWS_ROLE_ARN is configured."""
    role_arn = os.getenv("AWS_ROLE_ARN", "").strip()
    if not role_arn:
        return None
    try:
        validate_role_arn(role_arn)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: AWS_ROLE_ARN is not a valid IAM role ARN",
        )
    return role_arn


def get_max_object_bytes() -> int:
    raw = os.getenv("S3_MAX_OBJECT_BYTES", str(DEFAULT_MAX_OBJECT_BYTES))
    try:
        max_bytes = int(raw)
    except (TypeError, ValueError):
        max_bytes = -1
    if max_bytes <= 0:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: S3_MAX_OBJECT_BYTES must be a positive integer",
        )
    return max_bytes


def get_policy_config() -> tuple[str, str]:
    raw_bucket = os.getenv("ALLOWED_S3_BUCKET")
    raw_prefix = os.getenv("ALLOWED_S3_PREFIX")

    bucket = raw_bucket.strip() if raw_bucket else ""
    prefix = raw_prefix.strip() if raw_prefix else ""

    if not bucket:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: ALLOWED_S3_BUCKET is not configured",
        )
    if not prefix:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: ALLOWED_S3_PREFIX is not configured",
        )
    return bucket, prefix


def authenticate_admin(
    x_admin_key: str | None = Header(None, alias="X-Admin-Key"),
) -> None:
    expected_key = os.getenv("ADMIN_API_KEY")
    if not expected_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: ADMIN_API_KEY is not configured",
        )
    if not x_admin_key or not hmac.compare_digest(x_admin_key, expected_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing admin API key",
        )


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def get_key_ring() -> AgentKeyRing | None:
    try:
        return AgentKeyRing.from_env()
    except KeyRingConfigError as err:
        logger.error("Agent key ring configuration error: %s", err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: agent key ring is invalid",
        ) from None


def authenticate_agent(
    x_agent_key: str | None = Header(None, alias="X-Agent-Key"),
) -> str:
    """Direct (gateway-less) agent authentication for the legacy endpoints."""
    if _env_flag("BROKER_REQUIRE_GATEWAY"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Direct agent access is disabled; use the AgentCap gateway",
        )
    ring = get_key_ring()
    if ring is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: AGENT_API_KEY is not configured",
        )
    key = ring.authenticate(x_agent_key)
    if key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing agent API key",
        )
    if key.workloads:
        # A workload-restricted key can only be used through the gateway, which
        # is the component that verifies workload identity.
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This agent key is restricted to verified workloads; use the gateway",
        )
    return key.agent_id


def authenticate_gateway(
    x_internal: str | None = Header(None, alias=INTERNAL_AUTH_HEADER),
    x_agent_id: str | None = Header(None, alias=AGENT_ID_HEADER),
    x_workload_id: str | None = Header(None, alias=WORKLOAD_ID_HEADER),
) -> Caller:
    """Accept only calls carrying the gateway's shared secret."""
    expected = os.getenv("GATEWAY_SHARED_SECRET")
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: GATEWAY_SHARED_SECRET is not configured",
        )
    if not x_internal or not hmac.compare_digest(x_internal, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing gateway credentials",
        )
    if not x_agent_id or len(x_agent_id) > 128:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing agent identity")
    if x_workload_id is not None and (not x_workload_id or len(x_workload_id) > 256):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid workload identity")
    return Caller(agent_id=x_agent_id, workload_id=x_workload_id)


def get_lease_store() -> LeaseStore:
    try:
        return lease_store_from_env()
    except LeaseStoreConfigError as err:
        logger.error("Lease store configuration error: %s", err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: lease store is misconfigured",
        ) from None


def get_token_format() -> str:
    fmt = (os.getenv("LEASE_TOKEN_FORMAT") or TOKEN_FORMAT_SIGNED).strip().lower()
    if fmt not in (TOKEN_FORMAT_SIGNED, TOKEN_FORMAT_OPAQUE):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: LEASE_TOKEN_FORMAT must be 'signed' or 'opaque'",
        )
    return fmt


def get_signer() -> LeaseSigner:
    try:
        return load_signer_from_env()
    except LeaseKeyConfigError as err:
        logger.error("Lease signing key error: %s", err)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: lease signing key unavailable",
        ) from None


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready")
def ready(db_path: Path = Depends(get_db_path)) -> dict[str, str]:
    """Readiness: the database opens and, in signed mode, the signing key loads."""
    try:
        with connect(db_path) as conn:
            conn.execute("SELECT 1")
    except Exception:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database unavailable")
    if get_token_format() == TOKEN_FORMAT_SIGNED:
        get_signer()
    get_lease_store()
    return {"status": "ready"}


@app.post("/tasks", response_model=TaskResponse, status_code=status.HTTP_201_CREATED)
def register_task(
    payload: TaskCreateRequest,
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> TaskResponse:
    allowed_bucket, allowed_prefix = get_policy_config()
    try:
        validate_action_and_resource(
            payload.action,
            payload.resource,
            allowed_bucket,
            allowed_prefix,
        )
    except PolicyViolationError as err:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(err),
        )

    agent_id = payload.agent_id or get_configured_agent_id()
    ring = get_key_ring()
    if payload.agent_id and ring is not None and payload.agent_id not in ring.agent_ids:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown agent_id")
    ttl_seconds = get_task_ttl_seconds()
    task = create_task(
        agent_id,
        payload.action,
        payload.resource,
        db_path=db_path,
        ttl_seconds=ttl_seconds,
    )
    return TaskResponse(
        task_id=task["task_id"],
        agent_id=task["agent_id"],
        action=task["action"],
        resource=task["resource"],
        expires_in=ttl_seconds,
    )


def _audit_lease_denied(
    payload: LeaseCreateRequest,
    agent_id: str,
    reason: str,
    db_path: Path,
) -> None:
    """Record only a short denial code; do not log arbitrary request scope."""
    metrics.LEASE_REJECTIONS.labels(SERVICE, reason).inc()
    try:
        record_audit_event(
            event_type="lease_denied",
            outcome="denied",
            task_id=payload.task_id,
            agent_id=agent_id,
            detail=reason,
            db_path=db_path,
        )
    except Exception as audit_exc:
        logger.error("Lease denial audit write failed: %s", type(audit_exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Audit logging failed",
        ) from None


def _mint_lease(
    *,
    task_id: str,
    agent_id: str,
    workload_id: str | None,
    action: str,
    resource: str,
    db_path: Path,
    store: LeaseStore,
    token_format: str,
) -> tuple[str, dict]:
    """Claim the task, store the lease, and return the bearer token to hand out."""
    signer = get_signer() if token_format == TOKEN_FORMAT_SIGNED else None
    record = store.issue(
        task_id,
        agent_id,
        action,
        resource,
        ttl_seconds=LEASE_TTL_SECONDS,
        workload_id=workload_id,
        token_format=token_format,
        db_path=db_path,
    )
    metrics.LEASES_ISSUED.labels(SERVICE).inc()
    if signer is None:
        return record["token"], record
    token = signer.sign(
        lease_id=record["lease_id"],
        task_id=task_id,
        agent_id=agent_id,
        workload_id=workload_id,
        action=action,
        resource=resource,
        nonce=record["token"],
        expires_at=record["expires_at"],
    )
    return token, record


def _issue_lease(
    payload: LeaseCreateRequest,
    response: Response,
    agent_id: str,
    workload_id: str | None,
    db_path: Path,
    store: LeaseStore,
    token_format: str,
) -> LeaseResponse:
    task = get_task(payload.task_id, db_path=db_path)
    if not task:
        _audit_lease_denied(payload, agent_id, "task_not_found", db_path)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )

    allowed_bucket, allowed_prefix = get_policy_config()
    try:
        validate_task_match(
            task,
            agent_id,
            payload.action,
            payload.resource,
        )
        validate_action_and_resource(
            payload.action,
            payload.resource,
            allowed_bucket,
            allowed_prefix,
        )
    except PolicyViolationError as err:
        _audit_lease_denied(payload, agent_id, "policy_violation", db_path)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(err),
        )

    try:
        token, _ = _mint_lease(
            task_id=payload.task_id,
            agent_id=agent_id,
            workload_id=workload_id,
            action=payload.action,
            resource=payload.resource,
            db_path=db_path,
            store=store,
            token_format=token_format,
        )
    except TaskUnavailableError as err:
        _audit_lease_denied(payload, agent_id, err.reason, db_path)
        status_code = {
            "not_found": status.HTTP_404_NOT_FOUND,
            "already_used": status.HTTP_409_CONFLICT,
        }.get(err.reason, status.HTTP_403_FORBIDDEN)
        raise HTTPException(status_code=status_code, detail=str(err))

    response.headers["Cache-Control"] = "no-store"

    return LeaseResponse(
        lease_token=token,
        expires_in=LEASE_TTL_SECONDS,
        token_type="Bearer",
    )


@app.post("/leases", response_model=LeaseResponse, status_code=status.HTTP_201_CREATED)
def issue_lease_endpoint(
    payload: LeaseCreateRequest,
    response: Response,
    agent_id: str = Depends(authenticate_agent),
    db_path: Path = Depends(get_db_path),
    store: LeaseStore = Depends(get_lease_store),
    token_format: str = Depends(get_token_format),
) -> LeaseResponse:
    return _issue_lease(payload, response, agent_id, None, db_path, store, token_format)


@app.post("/internal/leases", response_model=LeaseResponse, status_code=status.HTTP_201_CREATED)
def internal_issue_lease_endpoint(
    payload: LeaseCreateRequest,
    response: Response,
    caller: Caller = Depends(authenticate_gateway),
    db_path: Path = Depends(get_db_path),
    store: LeaseStore = Depends(get_lease_store),
    token_format: str = Depends(get_token_format),
) -> LeaseResponse:
    """Gateway-forwarded lease request; the lease is bound to the caller's workload."""
    return _issue_lease(
        payload, response, caller.agent_id, caller.workload_id, db_path, store, token_format
    )


def _reject_execution(agent_id: str, reason: str, db_path: Path) -> HTTPException:
    """Audit a token rejected before consumption and build the uniform 403."""
    metrics.LEASE_REJECTIONS.labels(SERVICE, reason).inc()
    try:
        record_audit_event(
            event_type="lease_execution_rejected",
            outcome=reason,
            db_path=db_path,
            agent_id=agent_id,
            detail=reason,
        )
    except Exception as audit_exc:
        logger.error("Execution rejection audit write failed: %s", type(audit_exc).__name__)
        return HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Execution audit logging failed",
        )
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Invalid, expired, or already consumed lease token",
    )


def _execute(
    lease_token: str,
    response: Response,
    *,
    agent_id: str,
    workload_id: str | None,
    db_path: Path,
    s3_client: Any,
    max_object_bytes: int,
    role_arn: str | None,
    sts_client: Any,
    s3_client_builder: Any,
    store: LeaseStore,
) -> LeaseExecuteResponse:
    """Verify (signed tokens), consume exactly once, and execute with scoped credentials."""
    allowed_bucket, allowed_prefix = get_policy_config()

    consume_kwargs: dict[str, Any] = {}
    claims_resource: str | None = None
    token = lease_token
    if is_signed_token(lease_token):
        verifier = load_verifier_from_env(signer=get_signer())
        try:
            claims = verifier.verify(lease_token)
        except LeaseTokenError as err:
            reason = "expired_lease" if "expired" in str(err) else "signature_invalid"
            raise _reject_execution(agent_id, reason, db_path) from None
        if claims.agent_id != agent_id:
            raise _reject_execution(agent_id, "agent_mismatch", db_path)
        if claims.workload_id != workload_id:
            # Covers a lease replayed from another pod, and a workload-bound
            # lease presented on the direct (unverified-workload) endpoint.
            raise _reject_execution(agent_id, "workload_mismatch", db_path)
        token = claims.nonce
        claims_resource = claims.resource
        consume_kwargs.update(lease_id=claims.lease_id, token_format=TOKEN_FORMAT_SIGNED)
        if claims.workload_id is not None:
            consume_kwargs["workload_id"] = claims.workload_id
    else:
        if _env_flag("LEASE_REQUIRE_SIGNED"):
            raise _reject_execution(agent_id, "signature_invalid", db_path)
        consume_kwargs["token_format"] = TOKEN_FORMAT_OPAQUE
        if workload_id is not None:
            consume_kwargs["workload_id"] = workload_id

    if store.name != "sqlite":
        consume_kwargs["lease_store"] = store

    s3_client_factory = None
    if role_arn and s3_client is None:
        # This callback receives only the trusted lease row returned by consume_lease().
        s3_client_factory = lambda lease: scoped_s3_client_for_lease(  # noqa: E731
            lease,
            role_arn,
            sts_client=sts_client,
            s3_client_builder=s3_client_builder,
        )

    try:
        result = execute_lease_token(
            token,
            allowed_bucket,
            allowed_prefix,
            db_path=db_path,
            s3_client=s3_client,
            max_object_bytes=max_object_bytes,
            agent_id=agent_id,
            s3_client_factory=s3_client_factory,
            **consume_kwargs,
        )
    except InvalidLeaseTokenError:
        metrics.LEASE_REJECTIONS.labels(SERVICE, "invalid_token").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid, expired, or already consumed lease token",
        )
    except PolicyViolationError:
        metrics.EXECUTIONS.labels(SERVICE, "policy_violation").inc()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: policy violation",
        )
    except S3ObjectTooLargeError:
        metrics.EXECUTIONS.labels(SERVICE, "too_large").inc()
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Object size exceeds maximum allowed limit",
        )
    except S3ServiceError:
        metrics.EXECUTIONS.labels(SERVICE, "aws_error").inc()
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="S3 service execution failed",
        )
    except ExecutionAuditError:
        metrics.EXECUTIONS.labels(SERVICE, "audit_failed").inc()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Execution audit logging failed",
        )
    except (S3ExecutorError, ValueError):
        metrics.EXECUTIONS.labels(SERVICE, "error").inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )
    except Exception as exc:
        # Never log exception messages, tokens, object data, or AWS credentials.
        logger.error(
            "Unexpected error during lease execution: %s",
            type(exc).__name__,
        )
        metrics.EXECUTIONS.labels(SERVICE, "error").inc()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error",
        )

    metrics.LEASES_CONSUMED.labels(SERVICE).inc()
    metrics.EXECUTIONS.labels(SERVICE, "success").inc()
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"

    content_risk = _scan_returned_content(
        result.content_bytes, agent_id=agent_id, lease_id=consume_kwargs.get("lease_id"),
        resource=claims_resource, db_path=db_path,
    )

    return LeaseExecuteResponse(
        content_base64=base64.b64encode(result.content_bytes).decode("ascii"),
        content_length=result.content_length,
        content_type=result.content_type,
        etag=result.etag,
        content_risk=content_risk,
    )


def _scan_returned_content(data: bytes, *, agent_id: str, lease_id: str | None, resource: str | None,
                           db_path: Path) -> dict | None:
    """AI injection scanner: mark, audit and taint; the user still gets the file they asked for."""
    if RiskEngine.from_env().config.mode == "off":
        return None
    try:
        scan = scan_bytes(data)
    except Exception as exc:
        logger.error("Content scan failed: %s", type(exc).__name__)
        return {"flagged": True, "score": 1.0, "findings": ["scanner_error"]}
    out = scan.to_dict()
    if not scan.flagged:
        return out
    metrics.AI_INJECTIONS_FLAGGED.labels(SERVICE).inc()
    try:
        audit_resource = resource
        try:
            if resource:
                validate_action_and_resource("s3:GetObject", resource, *get_policy_config())
        except PolicyViolationError:
            audit_resource = None
        record_audit_event(
            event_type="content_injection_flagged", outcome="flagged", action="s3:GetObject",
            resource=audit_resource, lease_id=None, db_path=db_path, agent_id=agent_id,
            detail=(scan.findings[0] if scan.findings else "injection"),
        )
        intent_id = risk_store.intent_for_lease(lease_id, db_path=db_path)
        if intent_id:
            risk_store.taint_intent(intent_id, resource or "a fetched object", db_path=db_path)
            out["tainted_intent"] = True
    except Exception as exc:
        logger.error("Content scan audit failed: %s", type(exc).__name__)
    return out


@app.post(
    "/leases/execute",
    response_model=LeaseExecuteResponse,
    status_code=status.HTTP_200_OK,
)
def execute_lease_endpoint(
    payload: LeaseExecuteRequest,
    response: Response,
    agent_id: str = Depends(authenticate_agent),
    db_path: Path = Depends(get_db_path),
    s3_client: Any = Depends(get_s3_client),
    max_object_bytes: int = Depends(get_max_object_bytes),
    role_arn: str | None = Depends(get_role_arn),
    sts_client: Any = Depends(get_sts_client),
    s3_client_builder: Any = Depends(get_s3_client_builder),
    store: LeaseStore = Depends(get_lease_store),
) -> LeaseExecuteResponse:
    """Execute a lease through the fail-closed service; STS scope is lease-derived."""
    return _execute(
        payload.lease_token, response, agent_id=agent_id, workload_id=None, db_path=db_path,
        s3_client=s3_client, max_object_bytes=max_object_bytes, role_arn=role_arn,
        sts_client=sts_client, s3_client_builder=s3_client_builder, store=store,
    )


@app.post(
    "/internal/leases/execute",
    response_model=LeaseExecuteResponse,
    status_code=status.HTTP_200_OK,
)
def internal_execute_lease_endpoint(
    payload: LeaseExecuteRequest,
    response: Response,
    caller: Caller = Depends(authenticate_gateway),
    db_path: Path = Depends(get_db_path),
    s3_client: Any = Depends(get_s3_client),
    max_object_bytes: int = Depends(get_max_object_bytes),
    role_arn: str | None = Depends(get_role_arn),
    sts_client: Any = Depends(get_sts_client),
    s3_client_builder: Any = Depends(get_s3_client_builder),
    store: LeaseStore = Depends(get_lease_store),
) -> LeaseExecuteResponse:
    return _execute(
        payload.lease_token, response, agent_id=caller.agent_id, workload_id=caller.workload_id,
        db_path=db_path, s3_client=s3_client, max_object_bytes=max_object_bytes, role_arn=role_arn,
        sts_client=sts_client, s3_client_builder=s3_client_builder, store=store,
    )


# --- Action requests (gateway → broker) ---------------------------------------


def _combine(gateway_decision: str, broker_decision: str) -> str:
    """The broker never loosens the gateway's verdict; the stricter one wins."""
    if gateway_decision not in DECISIONS:
        return DECISION_DENY
    return max((gateway_decision, broker_decision), key=_RESTRICTIVENESS.__getitem__)


def _is_executable(action: str, resource: str) -> bool:
    allowed_bucket, allowed_prefix = get_policy_config()
    try:
        validate_action_and_resource(action, resource, allowed_bucket, allowed_prefix)
    except PolicyViolationError:
        return False
    return True


def get_risk_engine() -> RiskEngine:
    return RiskEngine.from_env()


def authenticate_user(
    x_user_key: str | None = Header(None, alias="X-User-Key"),
    x_admin_key: str | None = Header(None, alias="X-Admin-Key"),
) -> str:
    """The *user side* (chat front-end, CLI of the human) registers intents.

    Agents never hold this key, so a prompt-injected agent cannot rewrite the task.
    """
    user_key = os.getenv("USER_API_KEY", "")
    admin_key = os.getenv("ADMIN_API_KEY", "")
    if x_user_key and user_key and hmac.compare_digest(x_user_key, user_key):
        return "user"
    if x_admin_key and admin_key and hmac.compare_digest(x_admin_key, admin_key):
        return "admin"
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing user key")


def _assess_risk(
    engine: RiskEngine, *, caller: Caller, payload: ActionRequest, policy_decision: str,
    policy_reasons: list[str], db_path: Path,
) -> dict:
    """Run the AI Risk Engine. Never raises: an engine failure is itself a risk signal."""
    started = time.perf_counter()
    intent_id = payload.intent_id
    try:
        quarantine = risk_store.active_quarantine(caller.agent_id, db_path=db_path)
        if quarantine:
            risk = {
                "score": 1.0, "decision": DECISION_DENY, "reasons": ["agent_quarantined"],
                "explanation": f"Agent is quarantined ({quarantine['reason']}) until an administrator releases it.",
                "components": {}, "quarantine": False,
            }
        else:
            intent, intent_error = risk_store.resolve_intent(intent_id, caller.agent_id, db_path=db_path)
            history = risk_store.recent_history(
                caller.agent_id, engine.config.anomaly.window_seconds, db_path=db_path
            )
            risk = engine.assess(
                agent_id=caller.agent_id, action=payload.action, resource=payload.resource,
                policy_decision=policy_decision, policy_reasons=policy_reasons, intent=intent,
                intent_error=intent_error, history=history,
            ).to_dict()
            if intent:
                risk["intent_text"] = intent["text"]
    except Exception as exc:  # fail safe: an allow becomes a human decision
        logger.error("Risk engine failed: %s", type(exc).__name__)
        risk = {"score": 0.5, "decision": DECISION_APPROVAL_REQUIRED, "reasons": ["risk_engine_error"],
                "explanation": "The risk engine failed, so a human must decide.", "components": {},
                "quarantine": False}
    risk["latency_ms"] = (time.perf_counter() - started) * 1000
    return risk


def _public_risk(risk: dict | None) -> dict | None:
    if not risk:
        return None
    return {"score": risk["score"], "decision": risk["decision"], "reasons": risk["reasons"],
            "explanation": risk["explanation"], "mode": risk.get("mode"),
            "policy_decision": risk.get("policy_decision")}


@app.post("/internal/actions")
def internal_action_request(
    payload: ActionRequest,
    response: Response,
    caller: Caller = Depends(authenticate_gateway),
    db_path: Path = Depends(get_db_path),
    store: LeaseStore = Depends(get_lease_store),
    token_format: str = Depends(get_token_format),
    engine: RiskEngine = Depends(get_risk_engine),
) -> JSONResponse:
    """Turn a structured action request into a lease, a pending approval, or a denial.

    Order: gateway PDP verdict -> broker policy baseline (stricter wins) -> AI Risk
    Engine (stricter wins again, in ``enforce`` mode). Nothing can loosen a deny.
    """
    get_policy_config()  # fail with a configuration error before doing anything
    broker_view = evaluate(payload.action, payload.resource, PolicyConfig.from_env())
    policy_final = _combine(payload.verdict.decision, broker_view.decision)
    policy_reasons = (
        sorted(set(payload.verdict.reasons) | set(broker_view.reasons))
        if policy_final != DECISION_ALLOW else ["read_in_scope"]
    )
    engine_name = f"{payload.verdict.engine}+broker"
    final, reasons = policy_final, policy_reasons

    mode = engine.config.mode
    risk: dict | None = None
    if mode != "off":
        risk = _assess_risk(engine, caller=caller, payload=payload, policy_decision=policy_final,
                            policy_reasons=policy_reasons, db_path=db_path)
        risk["mode"] = mode
        risk["policy_decision"] = policy_final
        if mode == "enforce":
            if risk.get("quarantine"):
                try:
                    risk_store.quarantine_agent(
                        caller.agent_id, ",".join(risk["components"].get("anomaly", {}).get("signals", [])) or
                        "anomalous_behavior", engine.config.quarantine_seconds, db_path=db_path,
                    )
                    metrics.AI_QUARANTINES.labels(SERVICE).inc()
                except Exception as exc:
                    logger.error("Quarantine write failed: %s", type(exc).__name__)
            combined = stricter(policy_final, risk["decision"])
            if combined != policy_final:
                final = combined
                base = [] if policy_final == DECISION_ALLOW else list(policy_reasons)
                reasons = sorted(set(base) | set(risk["reasons"]))
                engine_name = f"{payload.verdict.engine}+broker+ai"
        metrics.AI_DECISIONS.labels(SERVICE, policy_final, risk["decision"], final).inc()
    metrics.POLICY_DECISIONS.labels(SERVICE, final, payload.verdict.engine).inc()

    def log_risk(approval_id: str | None = None) -> None:
        if risk is None:
            return
        try:
            risk_store.record_assessment(
                agent_id=caller.agent_id, intent_id=payload.intent_id, action=payload.action,
                resource=payload.resource, policy_decision=policy_final, risk=risk, final_decision=final,
                mode=mode, approval_id=approval_id, latency_ms=risk.get("latency_ms", 0.0), db_path=db_path,
            )
        except Exception as exc:
            logger.error("Risk assessment log write failed: %s", type(exc).__name__)
            raise

    extra = {"risk": _public_risk(risk)} if risk is not None else {}

    try:
        if final == DECISION_DENY:
            record_decision(
                agent_id=caller.agent_id, workload_id=caller.workload_id, action=payload.action,
                resource=payload.resource, decision=final, reasons=reasons, engine=engine_name,
                db_path=db_path,
            )
            log_risk()
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"decision": DECISION_DENY, "reasons": reasons, "detail": "Access denied by policy", **extra},
            )

        if final == DECISION_APPROVAL_REQUIRED:
            approval = create_approval(
                agent_id=caller.agent_id, workload_id=caller.workload_id, action=payload.action,
                resource=payload.resource, reasons=reasons, engine=engine_name, db_path=db_path,
                ttl_seconds=_approval_ttl_seconds(),
            )
            log_risk(approval["approval_id"])
            metrics.APPROVALS.labels(SERVICE, "requested").inc()
            return JSONResponse(
                status_code=status.HTTP_202_ACCEPTED,
                content={
                    "decision": DECISION_APPROVAL_REQUIRED,
                    "reasons": reasons,
                    "approval_id": approval["approval_id"],
                    "expires_in": int(approval["expires_at"] - approval["created_at"]),
                    **extra,
                },
            )

        # allow: the broker's own baseline must agree before anything is minted.
        if not _is_executable(payload.action, payload.resource):
            record_decision(
                agent_id=caller.agent_id, workload_id=caller.workload_id, action=payload.action,
                resource=payload.resource, decision=DECISION_DENY, reasons=["broker_baseline_denied"],
                engine=engine_name, db_path=db_path,
            )
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"decision": DECISION_DENY, "reasons": ["broker_baseline_denied"],
                         "detail": "Access denied by policy"},
            )
        record_decision(
            agent_id=caller.agent_id, workload_id=caller.workload_id, action=payload.action,
            resource=payload.resource, decision=DECISION_ALLOW, reasons=reasons, engine=engine_name,
            db_path=db_path,
        )
        log_risk()
        # Policy-approved request: an approved task with the lease's lifetime,
        # claimed immediately by the lease below.
        task = create_task(
            caller.agent_id, payload.action, payload.resource,
            db_path=db_path, ttl_seconds=LEASE_TTL_SECONDS,
        )
        token, record = _mint_lease(
            task_id=task["task_id"], agent_id=caller.agent_id, workload_id=caller.workload_id,
            action=payload.action, resource=payload.resource, db_path=db_path, store=store,
            token_format=token_format,
        )
        if payload.intent_id and risk is not None:
            intent_ok, _ = risk_store.resolve_intent(payload.intent_id, caller.agent_id, db_path=db_path)
            if intent_ok:
                risk_store.link_lease(record["lease_id"], payload.intent_id, db_path=db_path)
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Action request failed closed: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authorization could not be completed",
        ) from None

    return JSONResponse(
        status_code=status.HTTP_201_CREATED,
        headers={"Cache-Control": "no-store"},
        content={
            "decision": DECISION_ALLOW,
            "reasons": reasons,
            "lease_token": token,
            "token_type": "Bearer",
            "expires_in": LEASE_TTL_SECONDS,
            "lease_id": record["lease_id"],
            "task_id": task["task_id"],
            **extra,
        },
    )


# --- AI Risk Engine: intents, quarantine, assessments ---------------------------


@app.post("/intents", status_code=status.HTTP_201_CREATED)
def register_intent(
    body: IntentCreateRequest,
    created_by: str = Depends(authenticate_user),
    db_path: Path = Depends(get_db_path),
) -> dict:
    """Register the user's task for an agent; the agent sends the id with each action."""
    return risk_store.create_intent(agent_id=body.agent_id, text=body.text, created_by=created_by,
                                    ttl_seconds=body.ttl_seconds, db_path=db_path)


@app.get("/risk/assessments")
def admin_list_assessments(
    limit: int = Query(50, ge=1, le=1000),
    agent_id: str | None = Query(None, max_length=128),
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> dict:
    return {"assessments": risk_store.list_assessments(db_path=db_path, limit=limit, agent_id=agent_id)}


@app.get("/risk/quarantines")
def admin_list_quarantines(_: None = Depends(authenticate_admin), db_path: Path = Depends(get_db_path)) -> dict:
    return {"quarantines": risk_store.list_quarantines(db_path=db_path)}


@app.post("/risk/quarantines/{agent_id}/release")
def admin_release_agent(agent_id: str, _: None = Depends(authenticate_admin),
                        db_path: Path = Depends(get_db_path)) -> dict:
    if not risk_store.release_agent(agent_id[:128], db_path=db_path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent is not quarantined")
    return {"agent_id": agent_id, "released": True}


@app.get("/approvals/{approval_id}/brief")
def admin_approval_brief(approval_id: str, _: None = Depends(authenticate_admin),
                         db_path: Path = Depends(get_db_path)) -> dict:
    """AI approval copilot: why this request needs a human, and what the engine recommends."""
    a = risk_store.assessment_for_approval(approval_id, db_path=db_path)
    if a is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No risk assessment for this approval")
    return {"approval_id": approval_id, "risk_score": a["risk_score"], "brief": a["components"].get("brief"),
            "explanation": a["explanation"], "reasons": a["reasons"]}


def _approval_ttl_seconds() -> int:
    raw = os.getenv("APPROVAL_TTL_SECONDS", "3600")
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value <= 0:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: APPROVAL_TTL_SECONDS must be a positive integer",
        )
    return value


def _public_approval(a: dict, include_agent: bool = True) -> dict:
    out = {
        "approval_id": a["approval_id"],
        "status": a["status"],
        "action": a["action"],
        "resource": a["resource"],
        "reasons": a["reasons"],
        "task_id": a.get("task_id"),
        "expires_at": a["expires_at"],
    }
    if include_agent:
        out.update(agent_id=a["agent_id"], workload_id=a.get("workload_id"),
                   decided_by=a.get("decided_by"), created_at=a["created_at"])
    return out


@app.get("/internal/approvals/{approval_id}")
def internal_approval_status(
    approval_id: str,
    caller: Caller = Depends(authenticate_gateway),
    db_path: Path = Depends(get_db_path),
) -> dict:
    """An agent may poll only its own approvals."""
    approval = get_approval(approval_id, db_path=db_path)
    if approval is None or approval["agent_id"] != caller.agent_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval not found")
    return _public_approval(approval, include_agent=False)


# --- Admin: approvals and audit ----------------------------------------------


@app.get("/approvals")
def admin_list_approvals(
    status_filter: str | None = Query(None, alias="status", max_length=16),
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> dict:
    return {"approvals": [_public_approval(a) for a in list_approvals(status_filter, db_path=db_path)]}


def _decide(approval_id: str, approve: bool, body: ApprovalDecisionRequest | None, db_path: Path) -> dict:
    try:
        result = decide_approval(
            approval_id,
            approve=approve,
            decided_by=(body.decided_by if body else "admin"),
            is_executable=_is_executable,
            task_ttl_seconds=get_task_ttl_seconds(),
            db_path=db_path,
        )
    except ApprovalError as err:
        code = {"not_found": 404, "not_pending": 409, "expired": 410}.get(err.reason, 400)
        raise HTTPException(status_code=code, detail=str(err))
    metrics.APPROVALS.labels(SERVICE, "approved" if approve else "denied").inc()
    out = _public_approval(result)
    out["executable"] = result["executable"]
    return out


@app.post("/approvals/{approval_id}/approve")
def admin_approve(
    approval_id: str,
    body: ApprovalDecisionRequest | None = None,
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> dict:
    return _decide(approval_id, True, body, db_path)


@app.post("/approvals/{approval_id}/deny")
def admin_deny(
    approval_id: str,
    body: ApprovalDecisionRequest | None = None,
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> dict:
    return _decide(approval_id, False, body, db_path)


@app.get("/audit/verify")
def admin_verify_audit(
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> dict:
    with connect(db_path) as conn:
        audit = verify_table(conn, "audit_events")
        decisions = verify_table(conn, "decision_log")
        risks = verify_table(conn, "risk_assessments")
    return {"ok": audit.ok and decisions.ok and risks.ok, "audit_events": dict(audit),
            "decision_log": dict(decisions), "risk_assessments": dict(risks)}


@app.get("/audit/decisions")
def admin_list_decisions(
    limit: int = Query(100, ge=1, le=1000),
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> dict:
    return {"decisions": list_decisions(db_path=db_path, limit=limit)}


@app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def dashboard_page() -> HTMLResponse:
    """Static live dashboard; it holds no data and asks for the admin key itself."""
    return HTMLResponse(
        DASHBOARD_HTML,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Content-Security-Policy": (
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
            ),
        },
    )


@app.get("/admin/dashboard-data")
def admin_dashboard_data(
    limit: int = Query(50, ge=1, le=500),
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> dict:
    return dashboard_snapshot(db_path, limit=limit)


@app.post("/audit/export")
def admin_export_audit(
    _: None = Depends(authenticate_admin),
    db_path: Path = Depends(get_db_path),
) -> dict:
    """Write hash-chained JSONL copies of both logs to AUDIT_EXPORT_DIR."""
    raw_dir = os.getenv("AUDIT_EXPORT_DIR", "").strip()
    if not raw_dir:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server configuration error: AUDIT_EXPORT_DIR is not configured",
        )
    export_dir = Path(raw_dir)
    export_dir.mkdir(parents=True, exist_ok=True)
    stamp = f"{int(time.time())}-{os.getpid()}"
    results = {}
    with connect(db_path) as conn:
        for table in ("audit_events", "decision_log", "risk_assessments"):
            results[table] = export_jsonl(conn, export_dir / f"{table}-{stamp}.jsonl", table)
    return results
