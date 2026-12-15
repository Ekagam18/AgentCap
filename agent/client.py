"""HTTP client the agent uses to reach AgentCap (gateway or, in dev, the broker).

The client never holds cloud credentials. It sends structured action requests,
receives at most a one-action lease, spends it immediately, and never returns,
prints, or stores the lease token.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
from dataclasses import dataclass, field, replace
from pathlib import Path

import httpx

MAX_LEASE_TOKEN_LENGTH = 4096
_DECISIONS = {"allow", "deny", "approval_required"}


class AgentClientError(Exception):
    """Base exception for safe agent-client errors."""


class BrokerConnectionError(AgentClientError):
    """The broker could not be reached."""


class InvalidBrokerResponseError(AgentClientError):
    """The broker returned an invalid or unsafe response."""


class BrokerHTTPError(AgentClientError):
    """The broker rejected a request."""

    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        super().__init__(f"Broker returned HTTP {status_code}.")


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    # Keep object bytes out of the default representation.
    content_bytes: bytes = field(repr=False)
    content_length: int
    content_type: str | None = None
    etag: str | None = None
    lease_ttl: int | None = None  # seconds the one-use lease was valid for (it is already spent)
    content_risk: dict | None = None  # AI injection scan of this object: {"flagged", "score", "findings"}

    @property
    def injection_flagged(self) -> bool:
        return bool(self.content_risk and self.content_risk.get("flagged"))

    def save(self, destination: str | Path) -> Path:
        """Save without overwriting an existing file."""
        path = Path(destination)
        with path.open("xb") as output:
            output.write(self.content_bytes)
        return path


@dataclass(frozen=True, slots=True)
class ActionOutcome:
    """What happened to one structured action request."""

    action: str
    resource: str
    decision: str  # allow | deny | approval_required | error
    reasons: tuple[str, ...] = ()
    approval_id: str | None = None
    result: ExecutionResult | None = None
    error: str | None = None
    risk: dict | None = None  # AI Risk Engine view: score, decision, policy_decision, explanation

    @property
    def succeeded(self) -> bool:
        return self.decision == "allow" and self.result is not None


class AgentCapClient:
    """Request a lease and execute it without exposing the lease token."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 10.0,
        max_object_bytes: int = 1_048_576,
        transport: httpx.BaseTransport | None = None,
        api_prefix: str = "",
        workload_token: str | None = None,
        workload_token_file: str | Path | None = None,
        verify: str | bool = True,
        intent_id: str | None = None,
    ) -> None:
        """``intent_id`` references the user's task, registered by the user side
        (``agent.user_session.register_intent``); it is sent with every action.

        ``api_prefix`` is ``""`` for the broker's legacy API and ``"v1/"`` for the
        gateway. ``workload_token_file`` is re-read on every request because
        Kubernetes rotates projected ServiceAccount tokens. ``verify`` may be a CA
        bundle path for an in-cluster gateway certificate.
        """
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("base_url must be a non-empty URL.")

        try:
            parsed_url = httpx.URL(base_url)
        except (TypeError, httpx.InvalidURL):
            raise ValueError("base_url must be a valid HTTP(S) URL.") from None

        if (
            parsed_url.scheme not in {"http", "https"}
            or not parsed_url.host
            or parsed_url.username
            or parsed_url.password
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ValueError("base_url must be a valid HTTP(S) URL without credentials, query, or fragment.")

        # Plain HTTP is permitted only for local development.
        local_hosts = {"localhost", "127.0.0.1", "::1"}
        if parsed_url.scheme == "http" and parsed_url.host not in local_hosts:
            raise ValueError("HTTPS is required for non-local broker addresses.")

        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("api_key must be a non-empty string.")

        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("timeout must be a positive finite number.")

        if (
            isinstance(max_object_bytes, bool)
            or not isinstance(max_object_bytes, int)
            or max_object_bytes <= 0
        ):
            raise ValueError("max_object_bytes must be a positive integer.")

        if api_prefix not in ("", "v1/"):
            raise ValueError("api_prefix must be '' (broker) or 'v1/' (gateway).")

        self._prefix = api_prefix
        self.intent_id = intent_id
        self._workload_token = workload_token
        self._workload_token_file = Path(workload_token_file) if workload_token_file else None
        self._max_object_bytes = max_object_bytes
        self._max_response_bytes = ((max_object_bytes + 2) // 3) * 4 + 65_536

        self._http = httpx.Client(
            verify=verify,
            base_url=str(parsed_url).rstrip("/") + "/",
            headers={
                "X-Agent-Key": api_key,
                "Accept": "application/json",
            },
            timeout=httpx.Timeout(timeout),
            follow_redirects=False,
            transport=transport,
        )

    def __enter__(self) -> AgentCapClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def _extra_headers(self) -> dict[str, str]:
        token = self._workload_token
        if self._workload_token_file is not None:
            try:
                token = self._workload_token_file.read_text(encoding="utf-8").strip()
            except OSError:
                raise AgentClientError("Workload identity token is not readable.") from None
        headers = {"X-Workload-Token": token} if token else {}
        if self.intent_id:
            headers["X-Intent-Id"] = self.intent_id
        return headers

    def _post_json(
        self,
        path: str,
        payload: dict | None,
        *,
        method: str = "POST",
        readable_errors: frozenset[int] = frozenset(),
    ) -> dict:
        """Send JSON while bounding the response and hiding response bodies on errors.

        Status codes in ``readable_errors`` return their (bounded) JSON body
        instead of raising, so policy denials can be explained to the user.
        """
        kwargs = {"json": payload} if payload is not None else {}
        try:
            with self._http.stream(method, path, headers=self._extra_headers(), **kwargs) as response:
                if not response.is_success and response.status_code not in readable_errors:
                    raise BrokerHTTPError(response.status_code)

                declared_length = response.headers.get("content-length")
                if declared_length is not None:
                    try:
                        declared_size = int(declared_length)
                    except ValueError:
                        raise InvalidBrokerResponseError(
                            "Broker returned an invalid response length."
                        ) from None

                    if declared_size < 0 or declared_size > self._max_response_bytes:
                        raise InvalidBrokerResponseError(
                            "Broker response exceeded the configured size limit."
                        )

                body = bytearray()
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > self._max_response_bytes:
                        raise InvalidBrokerResponseError(
                            "Broker response exceeded the configured size limit."
                        )

        except (BrokerHTTPError, InvalidBrokerResponseError, AgentClientError):
            raise
        except httpx.TimeoutException:
            raise BrokerConnectionError("The broker request timed out.") from None
        except httpx.RequestError as exc:
            raise BrokerConnectionError(
                "Could not communicate with the AgentCap broker." + _connection_hint(exc)
            ) from None

        try:
            data = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise InvalidBrokerResponseError(
                "Broker returned invalid JSON."
            ) from None

        if not isinstance(data, dict):
            raise InvalidBrokerResponseError(
                "Broker returned an unexpected response format."
            )

        return data

    @staticmethod
    def _validate_task_field(name: str, value: str) -> None:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string.")

    def execute_task(
        self,
        task_id: str,
        action: str,
        resource: str,
    ) -> ExecutionResult:
        """Request a lease and immediately execute the approved task.

        The lease token remains local to this method. It is never returned,
        printed, or written to disk.
        """
        self._validate_task_field("task_id", task_id)
        self._validate_task_field("action", action)
        self._validate_task_field("resource", resource)

        lease = self._post_json(
            f"{self._prefix}leases",
            {
                "task_id": task_id,
                "action": action,
                "resource": resource,
            },
        )
        return replace(self._execute_lease(self._validated_lease_token(lease)), lease_ttl=lease.get("expires_in"))

    @staticmethod
    def _validated_lease_token(lease: dict) -> str:
        lease_token = lease.get("lease_token")
        expires_in = lease.get("expires_in")

        if (
            not isinstance(lease_token, str)
            or not lease_token
            or len(lease_token) > MAX_LEASE_TOKEN_LENGTH
            or isinstance(expires_in, bool)
            or not isinstance(expires_in, int)
            or expires_in <= 0
        ):
            raise InvalidBrokerResponseError(
                "Broker returned an invalid lease response."
            )
        return lease_token

    def request_action(self, action: str, resource: str) -> ActionOutcome:
        """Ask AgentCap (gateway) for one action and, if allowed, perform it at once.

        The lease, when one is issued, is spent inside this call and discarded.
        """
        self._validate_task_field("action", action)
        self._validate_task_field("resource", resource)
        data = self._post_json(
            f"{self._prefix}actions",
            {"action": action, "resource": resource},
            readable_errors=frozenset({403}),
        )
        decision = data.get("decision")
        reasons = data.get("reasons", [])
        if decision not in _DECISIONS or not isinstance(reasons, list):
            raise InvalidBrokerResponseError("AgentCap returned an invalid decision.")
        clean_reasons = tuple(str(r)[:64] for r in reasons[:16] if isinstance(r, str))
        risk = _clean_risk(data.get("risk"))
        if decision == "deny":
            return ActionOutcome(action, resource, "deny", clean_reasons, risk=risk)
        if decision == "approval_required":
            approval_id = data.get("approval_id")
            if not isinstance(approval_id, str) or not approval_id or len(approval_id) > 128:
                raise InvalidBrokerResponseError("AgentCap returned an invalid approval id.")
            return ActionOutcome(action, resource, "approval_required", clean_reasons, approval_id, risk=risk)
        result = replace(self._execute_lease(self._validated_lease_token(data)), lease_ttl=data.get("expires_in"))
        return ActionOutcome(action, resource, "allow", clean_reasons, result=result, risk=risk)

    def approval_status(self, approval_id: str) -> dict:
        """Poll an approval this agent requested (status and, once approved, task_id)."""
        self._validate_task_field("approval_id", approval_id)
        if "/" in approval_id or len(approval_id) > 128:
            raise ValueError("approval_id is invalid.")
        data = self._post_json(f"{self._prefix}approvals/{approval_id}", None, method="GET")
        if data.get("status") not in {"pending", "approved", "denied", "expired"}:
            raise InvalidBrokerResponseError("AgentCap returned an invalid approval status.")
        return data

    def _execute_lease(self, lease_token: str) -> ExecutionResult:
        execution = self._post_json(
            f"{self._prefix}leases/execute",
            {"lease_token": lease_token},
        )

        encoded_content = execution.get("content_base64")
        content_length = execution.get("content_length")

        if (
            not isinstance(encoded_content, str)
            or isinstance(content_length, bool)
            or not isinstance(content_length, int)
            or content_length < 0
            or content_length > self._max_object_bytes
        ):
            raise InvalidBrokerResponseError(
                "Broker returned invalid object metadata."
            )

        try:
            content_bytes = base64.b64decode(
                encoded_content,
                validate=True,
            )
        except (binascii.Error, ValueError):
            raise InvalidBrokerResponseError(
                "Broker returned invalid Base64 object content."
            ) from None

        if len(content_bytes) != content_length:
            raise InvalidBrokerResponseError(
                "Downloaded object length did not match broker metadata."
            )

        content_type = execution.get("content_type")
        etag = execution.get("etag")

        if content_type is not None and not isinstance(content_type, str):
            raise InvalidBrokerResponseError("Invalid content-type metadata.")

        if etag is not None and not isinstance(etag, str):
            raise InvalidBrokerResponseError("Invalid ETag metadata.")

        content_risk = execution.get("content_risk")
        if not isinstance(content_risk, dict):
            content_risk = None
        else:
            findings = content_risk.get("findings")
            content_risk = {
                "flagged": bool(content_risk.get("flagged")),
                "score": float(content_risk.get("score", 0) or 0),
                "findings": [str(f)[:64] for f in findings[:16]] if isinstance(findings, list) else [],
            }

        return ExecutionResult(
            content_bytes=content_bytes,
            content_length=content_length,
            content_type=content_type,
            etag=etag,
            content_risk=content_risk,
        )


def _clean_risk(raw: object) -> dict | None:
    """Keep only the AI Risk Engine fields the agent may display."""
    if not isinstance(raw, dict):
        return None
    out: dict = {}
    try:
        out["score"] = float(raw.get("score", 0) or 0)
    except (TypeError, ValueError):
        out["score"] = 0.0
    for k in ("decision", "policy_decision", "mode"):
        v = raw.get(k)
        out[k] = v if isinstance(v, str) and len(v) <= 32 else None
    expl = raw.get("explanation")
    out["explanation"] = expl[:600] if isinstance(expl, str) else ""
    reasons = raw.get("reasons")
    out["reasons"] = [str(r)[:64] for r in reasons[:16]] if isinstance(reasons, list) else []
    return out


def _connection_hint(exc: Exception) -> str:
    """A short, secret-free hint about why the connection failed."""
    text = str(exc)
    if "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text:
        return (
            " TLS certificate verification failed: check AGENTCAP_CA_BUNDLE, and run "
            "'python scripts/gen_secrets.py' then restart local_up.sh to refresh old dev certificates."
        )
    if isinstance(exc, httpx.ConnectError) and ("refused" in text.lower() or "Errno 111" in text):
        return " Connection refused: is the gateway running (./scripts/local_up.sh)?"
    if isinstance(exc, httpx.ProxyError) or "proxy" in text.lower():
        return " A proxy intercepted the request: export NO_PROXY=127.0.0.1,localhost."
    return f" ({type(exc).__name__})"
