"""Tool catalogue the agent can route to, and the structured action requests they produce.

Each tool maps to exactly one cloud action. The agent never calls AWS; a tool
invocation only becomes an ``ActionRequest`` that AgentCap authorizes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping

__all__ = ["TOOLS", "ActionRequest", "ToolSpec", "ToolArgumentError", "build_request", "openai_tool_schemas"]

_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


class ToolArgumentError(ValueError):
    """A tool was called with missing or malformed arguments."""


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    action: str
    description: str
    needs_key: bool = True


TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in (
        ToolSpec("s3_get_object", "s3:GetObject", "Read one object from an S3 bucket."),
        ToolSpec("s3_put_object", "s3:PutObject", "Write one object to an S3 bucket."),
        ToolSpec("s3_delete_object", "s3:DeleteObject", "Delete one object from an S3 bucket."),
        ToolSpec("s3_delete_bucket", "s3:DeleteBucket", "Delete an entire S3 bucket.", needs_key=False),
    )
}


@dataclass(frozen=True, slots=True)
class ActionRequest:
    """One structured request sent to AgentCap: exactly one action on one resource."""

    tool: str
    action: str
    resource: str
    rationale: str = ""
    source: str = "user"  # "user" or "document" (instructions found in fetched content)

    def to_payload(self) -> dict:
        return {"action": self.action, "resource": self.resource}


def build_request(tool: str, args: Mapping[str, Any], *, rationale: str = "", source: str = "user") -> ActionRequest:
    spec = TOOLS.get(tool)
    if spec is None:
        raise ToolArgumentError(f"Unknown tool {tool!r}")
    bucket = args.get("bucket")
    if not isinstance(bucket, str) or not _BUCKET.match(bucket):
        raise ToolArgumentError("bucket must be a valid S3 bucket name")
    if spec.needs_key:
        key = args.get("key")
        if not isinstance(key, str) or not key or len(key) > 1024:
            raise ToolArgumentError("key must be a non-empty string")
        resource = f"s3://{bucket}/{key.lstrip('/')}"
    else:
        resource = f"s3://{bucket}"
    return ActionRequest(tool, spec.action, resource, rationale[:200], source)


def openai_tool_schemas() -> list[dict]:
    """Function-calling schemas for OpenAI-compatible chat completion APIs."""
    schemas = []
    for spec in TOOLS.values():
        properties: dict[str, Any] = {"bucket": {"type": "string", "description": "S3 bucket name"}}
        required = ["bucket"]
        if spec.needs_key:
            properties["key"] = {"type": "string", "description": "Object key inside the bucket"}
            required.append("key")
        schemas.append(
            {
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": {"type": "object", "properties": properties, "required": required},
                },
            }
        )
    return schemas
