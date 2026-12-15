"""Prometheus metrics shared by the gateway and broker.

Each metric carries a ``service`` label so both services can live in one process
(as they do in the test suite) without duplicate-registration errors.
"""

from __future__ import annotations

import time

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from starlette.requests import Request
from starlette.responses import Response

__all__ = [
    "AI_DECISIONS",
    "AI_INJECTIONS_FLAGGED",
    "AI_QUARANTINES",
    "APPROVALS",
    "EXECUTIONS",
    "LEASES_CONSUMED",
    "LEASES_ISSUED",
    "LEASE_REJECTIONS",
    "POLICY_DECISIONS",
    "RATE_LIMITED",
    "REQUESTS",
    "REQUEST_LATENCY",
    "WORKLOAD_AUTH_FAILURES",
    "install_metrics",
]

POLICY_DECISIONS = Counter(
    "agentcap_policy_decisions_total", "Policy decisions", ["service", "decision", "engine"]
)
LEASES_ISSUED = Counter("agentcap_leases_issued_total", "Leases issued", ["service"])
LEASES_CONSUMED = Counter("agentcap_leases_consumed_total", "Leases consumed", ["service"])
LEASE_REJECTIONS = Counter(
    "agentcap_lease_rejections_total", "Lease issue/execute rejections", ["service", "reason"]
)
EXECUTIONS = Counter("agentcap_executions_total", "Cloud executions", ["service", "outcome"])
APPROVALS = Counter("agentcap_approvals_total", "Approval workflow events", ["service", "status"])
RATE_LIMITED = Counter("agentcap_rate_limited_total", "Requests refused by rate limit", ["service"])
WORKLOAD_AUTH_FAILURES = Counter(
    "agentcap_workload_auth_failures_total", "Workload identity failures", ["service"]
)
AI_DECISIONS = Counter(
    "agentcap_ai_decisions_total", "AI Risk Engine verdicts next to the policy verdict",
    ["service", "policy", "ai", "final"],
)
AI_QUARANTINES = Counter("agentcap_ai_quarantines_total", "Agents quarantined by anomaly detection", ["service"])
AI_INJECTIONS_FLAGGED = Counter(
    "agentcap_ai_injections_flagged_total", "Returned objects flagged for prompt injection", ["service"]
)
REQUESTS = Counter("agentcap_http_requests_total", "HTTP requests", ["service", "route", "status"])
REQUEST_LATENCY = Histogram(
    "agentcap_http_request_seconds", "HTTP request latency", ["service", "route"]
)


def install_metrics(app, service: str) -> None:
    """Add a /metrics endpoint and request counting/latency middleware."""

    @app.middleware("http")
    async def _metrics_middleware(request: Request, call_next):
        start = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            route = request.scope.get("route")
            path = getattr(route, "path", "unmatched")
            REQUESTS.labels(service, path, str(status_code)).inc()
            REQUEST_LATENCY.labels(service, path).observe(time.perf_counter() - start)

    @app.get("/metrics", include_in_schema=False)
    def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
