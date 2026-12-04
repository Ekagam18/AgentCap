package agentcap.authz_test

import data.agentcap.authz
import rego.v1

cfg := {
	"allowed_bucket": "agentcap-demo",
	"allowed_prefix": "reports/",
	"sensitive_prefixes": ["reports/confidential/"],
}

req(action, resource) := {"action": action, "resource": resource, "config": cfg}

test_get_in_scope_allowed if {
	d := authz.decision with input as req("s3:GetObject", "s3://agentcap-demo/reports/q3-report.pdf")
	d.decision == "allow"
	authz.allow with input as req("s3:GetObject", "s3://agentcap-demo/reports/q3-report.pdf")
}

test_prompt_injection_other_prefix_denied if {
	d := authz.decision with input as req("s3:GetObject", "s3://agentcap-demo/secrets/aws-creds.txt")
	d.decision == "deny"
	"prefix_not_permitted" in d.reasons
}

test_other_bucket_denied if {
	d := authz.decision with input as req("s3:GetObject", "s3://payroll-prod/reports/q3.pdf")
	d.decision == "deny"
	"bucket_not_permitted" in d.reasons
}

test_delete_object_requires_approval if {
	d := authz.decision with input as req("s3:DeleteObject", "s3://agentcap-demo/reports/q3-report.pdf")
	d.decision == "approval_required"
	d.reasons == ["mutating_action"]
}

test_put_object_requires_approval if {
	d := authz.decision with input as req("s3:PutObject", "s3://agentcap-demo/reports/new.txt")
	d.decision == "approval_required"
}

test_sensitive_read_requires_approval if {
	d := authz.decision with input as req("s3:GetObject", "s3://agentcap-demo/reports/confidential/salaries.csv")
	d.decision == "approval_required"
	d.reasons == ["sensitive_resource"]
}

test_delete_bucket_denied if {
	d := authz.decision with input as req("s3:DeleteBucket", "s3://agentcap-demo")
	d.decision == "deny"
	"high_impact_action" in d.reasons
}

test_unknown_action_denied if {
	d := authz.decision with input as req("iam:PassRole", "s3://agentcap-demo/reports/a.txt")
	d.decision == "deny"
	d.reasons == ["action_not_permitted"]
}

test_wildcard_denied if {
	d := authz.decision with input as req("s3:GetObject", "s3://agentcap-demo/reports/*")
	"invalid_resource" in d.reasons
}

test_traversal_denied if {
	d := authz.decision with input as req("s3:GetObject", "s3://agentcap-demo/reports/../secrets/x")
	"invalid_resource" in d.reasons
}

test_double_slash_denied if {
	d := authz.decision with input as req("s3:GetObject", "s3://agentcap-demo/reports//x")
	"invalid_resource" in d.reasons
}

test_prefix_boundary_denied if {
	d := authz.decision with input as req("s3:GetObject", "s3://agentcap-demo/reports_backup/x")
	"prefix_not_permitted" in d.reasons
}

test_directory_denied if {
	d := authz.decision with input as req("s3:GetObject", "s3://agentcap-demo/reports/")
	d.decision == "deny"
}

test_missing_config_denied if {
	d := authz.decision with input as {"action": "s3:GetObject", "resource": "s3://agentcap-demo/reports/a"}
	d.decision == "deny"
	"missing_config" in d.reasons
}

test_empty_input_denied if {
	d := authz.decision with input as {}
	d.decision == "deny"
}

test_non_string_resource_denied if {
	d := authz.decision with input as req("s3:GetObject", 42)
	"invalid_resource" in d.reasons
}
