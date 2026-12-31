# Guardrail: no IAM policy may allow every action on every resource (full admin).
# Maps to CIS AWS Foundations v5.0.0 1.15 / NIST CSF 2.0 PR.AA-05 (see docs/CONTROL_MAPPING.md).
#
# Policy text is read from:
#   - `policy` on aws_iam_policy and aws_iam_{role,user,group}_policy
#   - `inline_policy` blocks on aws_iam_role
#   - `inline_policy` on aws_ssoadmin_permission_set_inline_policy
#   - aws_iam_policy_document data sources that Terraform cannot resolve until apply. The
#     finished JSON is unknown then, but the statements are still visible in the plan.
#
# Policy text built another way (e.g. jsonencode) that includes a value unknown until apply
# is not visible at all. That, or text that is not valid JSON, produces a warning
# rather than a silent pass.
#
# Known limitations:
#   - Attaching the AWS-managed AdministratorAccess policy is not checked.
#   - Allow + NotAction / NotResource, which can be nearly as broad, is not evaluated.
#   - Service-wide wildcards such as "s3:*" are allowed.
#   - Conditions are ignored: a conditional full wildcard is still reported.
#   - No warning is given for unreadable `inline_policy` blocks, or for unresolved documents
#     that merge in other documents (source_/override_policy_documents).
package pagar.iam.wildcard

import data.pagar.lib.plan

# Resource type -> the argument holding its policy text.
policy_arguments := {
	"aws_iam_policy": "policy",
	"aws_iam_role_policy": "policy",
	"aws_iam_user_policy": "policy",
	"aws_iam_group_policy": "policy",
	"aws_ssoadmin_permission_set_inline_policy": "inline_policy",
}

deny contains msg if {
	some statement in _allow_statements
	some action in statement.actions
	regex.match(`^\*+(:\*+)?$`, action)
	some target in statement.resources
	regex.match(`^\*+$`, target)
	msg := sprintf(
		"IAM policy %q allows every action on every resource (CIS 1.15 / NIST PR.AA-05)",
		[statement.address],
	)
}

warn contains msg if {
	some resource in plan.resources
	argument := policy_arguments[resource.type]
	not resource.values[argument]
	not _built_from_document(resource, argument)
	msg := sprintf(
		"IAM policy %q is not known until apply, so it was not checked for wildcards",
		[resource.address],
	)
}

warn contains msg if {
	some source in _policy_texts
	is_string(source.text)
	not json.is_valid(source.text)
	msg := sprintf(
		"IAM policy %q is not valid JSON, so it was not checked for wildcards",
		[source.address],
	)
}

# Every Allow statement in one shape: {address, actions, resources}.
_allow_statements contains statement if {
	some source in _policy_texts
	some raw in _as_list(json.unmarshal(source.text).Statement)
	raw.Effect == "Allow"
	statement := {
		"address": source.address,
		"actions": _as_list(raw.Action),
		"resources": _as_list(raw.Resource),
	}
}

# Statements with principals belong to resource or trust policies, so they are skipped.
_allow_statements contains statement if {
	some document in plan.data_sources
	document.type == "aws_iam_policy_document"
	some raw in document.values.statement
	raw.effect in {null, "Allow"} # unset means Allow
	count(object.get(raw, "principals", [])) == 0
	statement := {
		"address": document.address,
		"actions": raw.actions,
		"resources": raw.resources,
	}
}

_policy_texts contains {"address": resource.address, "text": resource.values[argument]} if {
	some resource in plan.resources
	argument := policy_arguments[resource.type]
}

_policy_texts contains {"address": resource.address, "text": inline.policy} if {
	some resource in plan.resources
	resource.type == "aws_iam_role"
	some inline in resource.values.inline_policy
}

# IAM JSON allows a single value wherever a list is expected.
_as_list(value) := value if is_array(value)

_as_list(value) := [value] if not is_array(value)

# The document's own statements are checked above, so no warning is needed.
_built_from_document(resource, argument) if {
	some config in plan.config_resources
	concat("", [config.module_prefix, config.address]) == plan.strip_index(resource.address)
	some reference in config.expressions[argument].references
	startswith(reference, "data.aws_iam_policy_document.")
}
