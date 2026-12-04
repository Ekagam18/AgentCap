# AgentCap authorization policy (PDP).
#
# Query:  data.agentcap.authz.decision
# Input:  {"action": "s3:GetObject", "resource": "s3://bucket/key",
#          "agent_id": "...", "workload": {...},
#          "config": {"allowed_bucket": "...", "allowed_prefix": "...",
#                     "sensitive_prefixes": ["..."]}}
# Output: {"decision": "allow" | "deny" | "approval_required", "reasons": [...]}
#
# policy/engine.py is the Python mirror used as the fail-closed fallback; the
# test suite checks both give identical answers.
package agentcap.authz

import rego.v1

read_actions := {"s3:GetObject"}

approval_actions := {"s3:DeleteObject", "s3:PutObject"}

high_impact_actions := {
	"s3:DeleteBucket",
	"s3:DeleteBucketPolicy",
	"s3:PutBucketPolicy",
	"s3:PutBucketAcl",
	"s3:PutBucketPublicAccessBlock",
	"s3:DeleteObjectVersion",
	"s3:PutLifecycleConfiguration",
}

known_actions := (read_actions | approval_actions) | high_impact_actions

cfg := object.get(input, "config", {})

allowed_bucket := object.get(cfg, "allowed_bucket", "")

allowed_prefix := object.get(cfg, "allowed_prefix", "")

sensitive_prefixes := object.get(cfg, "sensitive_prefixes", [])

normalized_prefix := allowed_prefix if endswith(allowed_prefix, "/")

normalized_prefix := concat("", [allowed_prefix, "/"]) if not endswith(allowed_prefix, "/")

# --- S3 URI parsing (mirrors policy/checks.py parse_and_validate_s3_uri) ---

uri_rest := substring(input.resource, 5, -1) if {
	is_string(input.resource)
	startswith(input.resource, "s3://")
}

slash_index := indexof(uri_rest, "/")

bucket := substring(uri_rest, 0, slash_index) if slash_index > 0

key := substring(uri_rest, slash_index + 1, -1) if slash_index > 0

bad_uri if not uri_rest

bad_uri if not bucket

bad_uri if key == ""

bad_uri if regex.match(`[*?#\\\[\]]`, input.resource)

bad_uri if regex.match(`[\x00-\x1f\x7f]`, input.resource)

bad_uri if contains(uri_rest, "//")

bad_uri if endswith(key, "/")

bad_uri if {
	some segment in split(key, "/")
	segment in {".", ".."}
}

resource_valid if not bad_uri

# --- reasons ---

deny_reasons contains "missing_config" if allowed_bucket == ""

deny_reasons contains "missing_config" if allowed_prefix == ""

deny_reasons contains "high_impact_action" if input.action in high_impact_actions

deny_reasons contains "action_not_permitted" if not input.action in known_actions

deny_reasons contains "invalid_resource" if not resource_valid

deny_reasons contains "bucket_not_permitted" if {
	resource_valid
	allowed_bucket != ""
	bucket != allowed_bucket
}

deny_reasons contains "prefix_not_permitted" if {
	resource_valid
	allowed_prefix != ""
	not in_prefix
}

in_prefix if {
	startswith(key, normalized_prefix)
	count(key) > count(normalized_prefix)
}

approval_reasons contains "mutating_action" if input.action in approval_actions

approval_reasons contains "sensitive_resource" if {
	resource_valid
	some p in sensitive_prefixes
	startswith(key, p)
}

# --- decision ---

default decision := {"decision": "deny", "reasons": ["default_deny"]}

decision := {"decision": "deny", "reasons": sort(deny_reasons)} if count(deny_reasons) > 0

decision := {"decision": "approval_required", "reasons": sort(approval_reasons)} if {
	count(deny_reasons) == 0
	count(approval_reasons) > 0
}

decision := {"decision": "allow", "reasons": ["read_in_scope"]} if {
	count(deny_reasons) == 0
	count(approval_reasons) == 0
	input.action in read_actions
}

allow if decision.decision == "allow"
