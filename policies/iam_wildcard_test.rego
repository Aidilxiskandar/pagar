# Unit tests for the IAM wildcard guardrail.
# Fixtures are shaped like `terraform show -json` output.
package pagar.iam.wildcard_test

import data.pagar.iam.wildcard

plan(resources) := {"planned_values": {"root_module": {"resources": resources}}}

resource(type, values) := {
	"address": sprintf("%s.x", [type]),
	"type": type,
	"mode": "managed",
	"values": values,
}

statement(effect, action, target) := {"Effect": effect, "Action": action, "Resource": target}

policy_json(statements) := json.marshal({"Version": "2012-10-17", "Statement": statements})

iam_policy(statements) := resource("aws_iam_policy", {"policy": policy_json(statements)})

admin := statement("Allow", "*", "*")

# An aws_iam_policy_document that Terraform cannot resolve until apply.
document(statements) := {
	"address": "data.aws_iam_policy_document.x",
	"type": "aws_iam_policy_document",
	"mode": "data",
	"values": {"statement": statements},
}

document_statement(overrides) := object.union(
	{"effect": null, "actions": ["*"], "resources": ["*"], "principals": []},
	overrides,
)

# --- Denied ---

test_deny_full_wildcard_in_every_policy_resource if {
	every type in ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"] {
		result := wildcard.deny with input as plan([resource(type, {"policy": policy_json([admin])})])
		count(result) == 1
	}
}

test_deny_role_inline_policy if {
	role := resource("aws_iam_role", {"inline_policy": [{"name": "in", "policy": policy_json([admin])}]})
	result := wildcard.deny with input as plan([role])
	count(result) == 1
}

# IAM accepts one statement object in place of a list.
test_deny_single_statement_object if {
	result := wildcard.deny with input as plan([iam_policy(admin)])
	count(result) == 1
}

test_deny_wildcards_inside_lists if {
	s := statement("Allow", ["s3:GetObject", "*"], ["arn:aws:s3:::b", "*"])
	result := wildcard.deny with input as plan([iam_policy([s])])
	count(result) == 1
}

test_deny_equivalent_wildcard_spellings if {
	every action in ["*:*", "**"] {
		result := wildcard.deny with input as plan([iam_policy([statement("Allow", action, "*")])])
		count(result) == 1
	}
}

test_deny_wildcard_among_safe_statements if {
	safe := statement("Allow", "s3:GetObject", "arn:aws:s3:::b/*")
	result := wildcard.deny with input as plan([iam_policy([safe, admin])])
	count(result) == 1
}

test_deny_in_child_module if {
	p := {"planned_values": {"root_module": {"child_modules": [{"resources": [iam_policy([admin])]}]}}}
	result := wildcard.deny with input as p
	count(result) == 1
}

# --- Allowed ---

test_allow_when_only_one_side_is_wildcard if {
	every s in [
		statement("Allow", "*", "arn:aws:s3:::b"),
		statement("Allow", "ec2:DescribeInstances", "*"),
		statement("Allow", "s3:*", "*"),
	] {
		result := wildcard.deny with input as plan([iam_policy([s])])
		count(result) == 0
	}
}

# The two wildcards must be in the same statement.
test_allow_wildcards_in_separate_statements if {
	p := plan([iam_policy([
		statement("Allow", "*", "arn:aws:s3:::b"),
		statement("Allow", "ec2:DescribeInstances", "*"),
	])])
	result := wildcard.deny with input as p
	count(result) == 0
}

test_allow_deny_effect if {
	result := wildcard.deny with input as plan([iam_policy([statement("Deny", "*", "*")])])
	count(result) == 0
}

test_ignores_other_resources if {
	result := wildcard.deny with input as plan([resource("aws_vpc", {"policy": policy_json([admin])})])
	count(result) == 0
}

# --- Policy documents not resolved until apply ---

test_deny_unresolved_document if {
	every overrides in [{}, {"effect": "Allow"}, {"resources": [null, "*"]}] {
		result := wildcard.deny with input as plan([document([document_statement(overrides)])])
		count(result) == 1
	}
}

test_allow_safe_unresolved_document if {
	every overrides in [
		{"effect": "Deny"},
		{"actions": ["s3:GetObject"]},
		{"resources": [null]},
		{"actions": null, "not_actions": ["iam:*"]},
	] {
		result := wildcard.deny with input as plan([document([document_statement(overrides)])])
		count(result) == 0
	}
}

# Statements with principals belong to resource or trust policies, not IAM policies.
test_ignores_unresolved_document_with_principals if {
	s := document_statement({"principals": [{"type": "AWS", "identifiers": ["*"]}]})
	result := wildcard.deny with input as plan([document([s])])
	count(result) == 0
}

# --- Warnings for text that cannot be read at plan time ---

unreadable_plan(references) := object.union(
	plan([resource("aws_iam_policy", {"path": "/"})]),
	{"configuration": {"root_module": {"resources": [{
		"address": "aws_iam_policy.x",
		"type": "aws_iam_policy",
		"mode": "managed",
		"expressions": {"policy": {"references": references}},
	}]}}},
)

test_warn_when_policy_text_is_unknown if {
	result := wildcard.warn with input as unreadable_plan(["aws_s3_bucket.b.arn", "aws_s3_bucket.b"])
	count(result) == 1
}

# Terraform reports `values: null` when nothing about the resource is known.
test_warn_when_all_values_are_unknown if {
	result := wildcard.warn with input as plan([resource("aws_iam_role_policy", null)])
	count(result) == 1
}

test_no_warning_when_document_is_checked_directly if {
	refs := ["data.aws_iam_policy_document.x.json", "data.aws_iam_policy_document.x"]
	result := wildcard.warn with input as unreadable_plan(refs)
	count(result) == 0
}

test_no_warning_when_policy_text_is_known if {
	result := wildcard.warn with input as plan([iam_policy([admin])])
	count(result) == 0
}

# --- SSO permission sets and unreadable text ---

sso_plan(values) := {"planned_values": {"root_module": {"resources": [{
	"address": "aws_ssoadmin_permission_set_inline_policy.main",
	"type": "aws_ssoadmin_permission_set_inline_policy",
	"mode": "managed",
	"values": values,
}]}}}

test_deny_sso_inline_policy if {
	text := json.marshal({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
	result := wildcard.deny with input as sso_plan({"inline_policy": text})
	count(result) == 1
}

test_warn_sso_inline_policy_unknown if {
	result := wildcard.warn with input as sso_plan({})
	count(result) == 1
}

test_warn_policy_text_not_valid_json if {
	result := wildcard.warn with input as sso_plan({"inline_policy": "not json"})
	count(result) == 1
	some msg in result
	contains(msg, "not valid JSON")
}
