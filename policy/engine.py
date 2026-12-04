"""Embedded policy decision logic: the Python mirror of ``policy/rego/agentcap.rego``.

The gateway prefers OPA (see ``policy.pdp``). This module is the fail-closed
fallback when OPA is unreachable and the reference the Rego policy is tested
against (``tests/test_policy_engine.py`` runs both on the same cases).

Decisions:

``allow``
    ``s3:GetObject`` on an object inside the allowed bucket/prefix and outside
    every sensitive prefix.
``approval_required``
    A mutating object action (``s3:DeleteObject``, ``s3:PutObject``) in scope, or
    any in-scope action on a sensitive prefix. A human must approve first.
``deny``
    Everything else, including high-impact bucket/account actions such as
    ``s3:DeleteBucket``, out-of-scope resources, and malformed URIs.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Mapping

from policy.checks import PolicyViolationError, parse_and_validate_s3_uri

__all__ = [
    "APPROVAL_ACTIONS",
    "DECISION_ALLOW",
    "DECISION_APPROVAL_REQUIRED",
    "DECISION_DENY",
    "DECISIONS",
    "HIGH_IMPACT_ACTIONS",
    "READ_ACTIONS",
    "Decision",
    "PolicyConfig",
    "evaluate",
]

DECISION_ALLOW = "allow"
DECISION_DENY = "deny"
DECISION_APPROVAL_REQUIRED = "approval_required"
DECISIONS = frozenset({DECISION_ALLOW, DECISION_DENY, DECISION_APPROVAL_REQUIRED})

READ_ACTIONS = frozenset({"s3:GetObject"})
APPROVAL_ACTIONS = frozenset({"s3:DeleteObject", "s3:PutObject"})
HIGH_IMPACT_ACTIONS = frozenset(
    {
        "s3:DeleteBucket",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketPolicy",
        "s3:PutBucketAcl",
        "s3:PutBucketPublicAccessBlock",
        "s3:DeleteObjectVersion",
        "s3:PutLifecycleConfiguration",
    }
)


@dataclass(frozen=True, slots=True)
class PolicyConfig:
    allowed_bucket: str
    allowed_prefix: str
    sensitive_prefixes: tuple[str, ...] = ()

    @property
    def normalized_prefix(self) -> str:
        p = self.allowed_prefix
        return p if p.endswith("/") else f"{p}/"

    def to_input(self) -> dict:
        return {
            "allowed_bucket": self.allowed_bucket,
            "allowed_prefix": self.allowed_prefix,
            "sensitive_prefixes": list(self.sensitive_prefixes),
        }

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> PolicyConfig:
        env = os.environ if env is None else env
        sensitive = tuple(
            p.strip() for p in (env.get("SENSITIVE_S3_PREFIXES") or "").split(",") if p.strip()
        )
        return cls(
            (env.get("ALLOWED_S3_BUCKET") or "").strip(),
            (env.get("ALLOWED_S3_PREFIX") or "").strip(),
            sensitive,
        )


@dataclass(frozen=True, slots=True)
class Decision:
    decision: str
    reasons: tuple[str, ...] = ()
    engine: str = "python"
    extra: dict = field(default_factory=dict, compare=False)

    @property
    def allowed(self) -> bool:
        return self.decision == DECISION_ALLOW

    def to_dict(self) -> dict:
        return {"decision": self.decision, "reasons": list(self.reasons), "engine": self.engine}


def _parse(resource: object) -> tuple[str, str] | None:
    if not isinstance(resource, str) or "#" in resource:
        return None
    # urlparse silently drops tabs/newlines; refuse control characters outright.
    if any(ord(c) < 32 or ord(c) == 127 for c in resource):
        return None
    try:
        return parse_and_validate_s3_uri(resource)
    except (PolicyViolationError, ValueError):
        return None


def evaluate(action: object, resource: object, config: PolicyConfig) -> Decision:
    """Evaluate one action request. Mirrors data.agentcap.authz.decision exactly."""
    deny: set[str] = set()
    approval: set[str] = set()

    if not config.allowed_bucket or not config.allowed_prefix:
        deny.add("missing_config")

    known = READ_ACTIONS | APPROVAL_ACTIONS | HIGH_IMPACT_ACTIONS
    if action in HIGH_IMPACT_ACTIONS:
        deny.add("high_impact_action")
    elif not isinstance(action, str) or action not in known:
        deny.add("action_not_permitted")

    parsed = _parse(resource)
    if parsed is None:
        deny.add("invalid_resource")
    else:
        bucket, key = parsed
        if config.allowed_bucket and bucket != config.allowed_bucket:
            deny.add("bucket_not_permitted")
        prefix = config.normalized_prefix
        if config.allowed_prefix and (not key.startswith(prefix) or len(key) <= len(prefix)):
            deny.add("prefix_not_permitted")
        if any(key.startswith(p) for p in config.sensitive_prefixes):
            approval.add("sensitive_resource")

    if action in APPROVAL_ACTIONS:
        approval.add("mutating_action")

    if deny:
        return Decision(DECISION_DENY, tuple(sorted(deny)))
    if approval:
        return Decision(DECISION_APPROVAL_REQUIRED, tuple(sorted(approval)))
    if action in READ_ACTIONS:
        return Decision(DECISION_ALLOW, ("read_in_scope",))
    return Decision(DECISION_DENY, ("default_deny",))
