"""Workload identity verification for calls arriving at the gateway.

An agent proves *which pod* it runs in by presenting a Kubernetes projected
ServiceAccount token (audience ``agentcap-gateway``) in ``X-Workload-Token``.
The gateway verifies it and binds every lease to the resulting workload id, so a
lease copied to another pod is useless.

Verifiers (``WORKLOAD_IDENTITY_MODE``):

``kubernetes``
    Sends a TokenReview to the API server. Bound projected tokens carry the pod
    name and UID in ``status.user.extra``.
``dev`` (default)
    Verifies an HS256 token with the same claim shape as a projected token,
    signed with ``WORKLOAD_DEV_SECRET``. Use ``scripts/issue_workload_token.py``
    to mint one. For laptops and tests only.
``disabled``
    No workload binding (legacy). Refused when ``AGENTCAP_ENV=production``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Protocol

import httpx

__all__ = [
    "DEFAULT_AUDIENCE",
    "DevWorkloadVerifier",
    "DisabledWorkloadVerifier",
    "KubernetesTokenReviewVerifier",
    "WorkloadIdentity",
    "WorkloadVerificationError",
    "WorkloadVerifier",
    "WorkloadConfigError",
    "issue_dev_workload_token",
    "verifier_from_env",
]

DEFAULT_AUDIENCE = "agentcap-gateway"
DEV_ISSUER = "agentcap-dev"
MAX_TOKEN_LENGTH = 8192
_SA_PREFIX = "system:serviceaccount:"


class WorkloadVerificationError(Exception):
    """The presented workload token is missing, invalid, or expired."""


class WorkloadConfigError(RuntimeError):
    """Workload identity verification is misconfigured."""


@dataclass(frozen=True, slots=True)
class WorkloadIdentity:
    namespace: str
    service_account: str
    pod_name: str | None = None
    pod_uid: str | None = None

    @property
    def service_account_ref(self) -> str:
        return f"{self.namespace}/{self.service_account}"

    @property
    def workload_id(self) -> str:
        """Stable id the lease is bound to: namespace/serviceaccount/pod-uid."""
        instance = self.pod_uid or self.pod_name or "*"
        return f"{self.namespace}/{self.service_account}/{instance}"


class WorkloadVerifier(Protocol):
    mode: str

    def verify(self, token: str | None) -> WorkloadIdentity | None: ...


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise WorkloadVerificationError("Malformed workload token") from None


def _identity_from_claims(claims: Mapping[str, Any]) -> WorkloadIdentity:
    k8s = claims.get("kubernetes.io")
    if not isinstance(k8s, Mapping):
        raise WorkloadVerificationError("Workload token has no kubernetes.io claims")
    namespace = k8s.get("namespace")
    sa = (k8s.get("serviceaccount") or {}).get("name") if isinstance(k8s.get("serviceaccount"), Mapping) else None
    pod = k8s.get("pod") if isinstance(k8s.get("pod"), Mapping) else {}
    if not isinstance(namespace, str) or not namespace or not isinstance(sa, str) or not sa:
        raise WorkloadVerificationError("Workload token is missing namespace or service account")
    if claims.get("sub") != f"{_SA_PREFIX}{namespace}:{sa}":
        raise WorkloadVerificationError("Workload token subject does not match its claims")
    pod_name = pod.get("name") if isinstance(pod.get("name"), str) else None
    pod_uid = pod.get("uid") if isinstance(pod.get("uid"), str) else None
    return WorkloadIdentity(namespace, sa, pod_name, pod_uid)


def issue_dev_workload_token(
    secret: str,
    *,
    namespace: str,
    service_account: str,
    pod_name: str,
    pod_uid: str,
    audience: str = DEFAULT_AUDIENCE,
    ttl_seconds: int = 600,
    now: float | None = None,
) -> str:
    """Mint a dev token shaped like a Kubernetes projected ServiceAccount token."""
    now = int(time.time() if now is None else now)
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "iss": DEV_ISSUER,
        "aud": [audience],
        "sub": f"{_SA_PREFIX}{namespace}:{service_account}",
        "iat": now,
        "nbf": now,
        "exp": now + int(ttl_seconds),
        "kubernetes.io": {
            "namespace": namespace,
            "serviceaccount": {"name": service_account},
            "pod": {"name": pod_name, "uid": pod_uid},
        },
    }
    signing_input = ".".join(
        _b64e(json.dumps(part, separators=(",", ":"), sort_keys=True).encode()) for part in (header, claims)
    )
    sig = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64e(sig)}"


class DevWorkloadVerifier:
    mode = "dev"

    def __init__(self, secret: str, audience: str = DEFAULT_AUDIENCE, leeway: int = 5) -> None:
        if not secret or len(secret) < 16:
            raise WorkloadConfigError("WORKLOAD_DEV_SECRET must be at least 16 characters")
        self._secret = secret.encode("utf-8")
        self.audience = audience
        self.leeway = leeway

    def verify(self, token: str | None) -> WorkloadIdentity:
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
            raise WorkloadVerificationError("Missing workload token")
        parts = token.split(".")
        if len(parts) != 3:
            raise WorkloadVerificationError("Malformed workload token")
        expected = hmac.new(self._secret, f"{parts[0]}.{parts[1]}".encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64d(parts[2])):
            raise WorkloadVerificationError("Workload token signature is invalid")
        try:
            header = json.loads(_b64d(parts[0]))
            claims = json.loads(_b64d(parts[1]))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise WorkloadVerificationError("Malformed workload token") from None
        if not isinstance(header, dict) or header.get("alg") != "HS256" or not isinstance(claims, dict):
            raise WorkloadVerificationError("Unsupported workload token")
        if claims.get("iss") != DEV_ISSUER:
            raise WorkloadVerificationError("Workload token issuer is not trusted")
        aud = claims.get("aud")
        audiences = aud if isinstance(aud, list) else [aud]
        if self.audience not in audiences:
            raise WorkloadVerificationError("Workload token audience mismatch")
        now = time.time()
        exp, nbf = claims.get("exp"), claims.get("nbf", 0)
        if not isinstance(exp, int) or exp + self.leeway <= now:
            raise WorkloadVerificationError("Workload token has expired")
        if isinstance(nbf, int) and nbf - self.leeway > now:
            raise WorkloadVerificationError("Workload token is not yet valid")
        return _identity_from_claims(claims)


class KubernetesTokenReviewVerifier:
    """Verify projected ServiceAccount tokens with the TokenReview API.

    The gateway's ServiceAccount needs ``create`` on ``tokenreviews``
    (``system:auth-delegator``). Results are cached briefly by token digest.
    """

    mode = "kubernetes"

    def __init__(
        self,
        *,
        api_server: str = "https://kubernetes.default.svc",
        audience: str = DEFAULT_AUDIENCE,
        bearer_token_file: str = "/var/run/secrets/kubernetes.io/serviceaccount/token",
        ca_file: str | None = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
        cache_seconds: float = 30.0,
        timeout: float = 3.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.api_server = api_server.rstrip("/")
        self.audience = audience
        self._bearer_token_file = bearer_token_file
        self._cache_seconds = cache_seconds
        self._cache: dict[str, tuple[float, WorkloadIdentity]] = {}
        self._lock = threading.Lock()
        verify: Any = ca_file if (ca_file and Path(ca_file).exists()) else True
        # In-cluster API traffic must not go through an HTTP proxy.
        self._http = httpx.Client(timeout=timeout, verify=verify, transport=transport, trust_env=False)

    def _bearer(self) -> str:
        try:
            return Path(self._bearer_token_file).read_text(encoding="utf-8").strip()
        except OSError:
            raise WorkloadConfigError("Gateway ServiceAccount token is not readable") from None

    def verify(self, token: str | None) -> WorkloadIdentity:
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
            raise WorkloadVerificationError("Missing workload token")
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(digest)
            if cached and cached[0] > now:
                return cached[1]

        body = {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "spec": {"token": token, "audiences": [self.audience]},
        }
        try:
            response = self._http.post(
                f"{self.api_server}/apis/authentication.k8s.io/v1/tokenreviews",
                json=body,
                headers={"Authorization": f"Bearer {self._bearer()}"},
            )
        except httpx.HTTPError:
            raise WorkloadVerificationError("TokenReview request failed") from None
        if response.status_code != 201 and response.status_code != 200:
            raise WorkloadVerificationError("TokenReview was rejected by the API server")
        try:
            review_status = response.json().get("status", {})
        except ValueError:
            raise WorkloadVerificationError("TokenReview returned invalid JSON") from None
        if not review_status.get("authenticated"):
            raise WorkloadVerificationError("Workload token is not authenticated")
        if self.audience not in (review_status.get("audiences") or [self.audience]):
            raise WorkloadVerificationError("Workload token audience mismatch")
        user = review_status.get("user") or {}
        username = user.get("username", "")
        if not isinstance(username, str) or not username.startswith(_SA_PREFIX):
            raise WorkloadVerificationError("Workload token is not a ServiceAccount token")
        namespace, _, sa = username[len(_SA_PREFIX):].partition(":")
        if not namespace or not sa:
            raise WorkloadVerificationError("Workload token has an invalid subject")
        extra = user.get("extra") or {}

        def first(key: str) -> str | None:
            values = extra.get(key)
            return values[0] if isinstance(values, list) and values and isinstance(values[0], str) else None

        identity = WorkloadIdentity(
            namespace,
            sa,
            first("authentication.kubernetes.io/pod-name"),
            first("authentication.kubernetes.io/pod-uid"),
        )
        if identity.pod_uid is None:
            # Only pod-bound projected tokens can bind a lease to one pod.
            raise WorkloadVerificationError("Workload token is not bound to a pod")
        with self._lock:
            self._cache[digest] = (now + self._cache_seconds, identity)
        return identity


class DisabledWorkloadVerifier:
    mode = "disabled"

    def verify(self, token: str | None) -> None:
        return None


def verifier_from_env(env: Mapping[str, str] | None = None) -> WorkloadVerifier:
    env = os.environ if env is None else env
    mode = (env.get("WORKLOAD_IDENTITY_MODE") or "dev").strip().lower()
    audience = (env.get("WORKLOAD_TOKEN_AUDIENCE") or DEFAULT_AUDIENCE).strip()
    production = (env.get("AGENTCAP_ENV") or "").strip().lower() in {"prod", "production"}
    if mode == "kubernetes":
        return KubernetesTokenReviewVerifier(
            api_server=env.get("KUBERNETES_API_URL", "https://kubernetes.default.svc"),
            audience=audience,
        )
    if mode == "dev":
        if production:
            raise WorkloadConfigError("WORKLOAD_IDENTITY_MODE=dev is not allowed in production")
        return DevWorkloadVerifier(env.get("WORKLOAD_DEV_SECRET", ""), audience)
    if mode == "disabled":
        if production:
            raise WorkloadConfigError("Workload identity cannot be disabled in production")
        return DisabledWorkloadVerifier()
    raise WorkloadConfigError(f"Unknown WORKLOAD_IDENTITY_MODE {mode!r}")
