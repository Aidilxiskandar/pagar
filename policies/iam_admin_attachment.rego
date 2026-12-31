# Guardrail: the AWS-managed AdministratorAccess policy must not be attached to anything.
# Maps to CIS AWS Foundations v5.0.0 1.15 / NIST CSF 2.0 PR.AA-05 (see docs/CONTROL_MAPPING.md).
#
# Companion to iam_wildcard.rego: attaching this policy grants the same full admin access
# without any wildcard appearing in the Terraform code.
#
# Known limitations:
#   - Other powerful AWS-managed policies (e.g. IAMFullAccess, PowerUserAccess) are allowed.
#   - An ARN unknown until apply is not reported. That is normally a policy created in the
#     same plan, whose text iam_wildcard.rego checks.
#   - AdministratorAccess used as a permissions boundary is not reported: a boundary limits
#     access and grants none.
package pagar.iam.admin_attachment

import data.pagar.lib.plan

# Resource type -> the argument naming the attached policy or policies.
attachment_arguments := {
	"aws_iam_role_policy_attachment": "policy_arn",
	"aws_iam_user_policy_attachment": "policy_arn",
	"aws_iam_group_policy_attachment": "policy_arn",
	"aws_iam_policy_attachment": "policy_arn",
	"aws_ssoadmin_managed_policy_attachment": "managed_policy_arn",
	"aws_iam_role": "managed_policy_arns",
	"aws_iam_role_policy_attachments_exclusive": "policy_arns",
	"aws_iam_user_policy_attachments_exclusive": "policy_arns",
	"aws_iam_group_policy_attachments_exclusive": "policy_arns",
}

deny contains msg if {
	some resource in plan.resources
	value := resource.values[attachment_arguments[resource.type]]
	some arn in _as_list(value)
	regex.match(`^arn:aws[a-z-]*:iam::aws:policy/AdministratorAccess$`, arn)
	msg := sprintf(
		"%q attaches the AWS-managed AdministratorAccess policy (CIS 1.15 / NIST PR.AA-05)",
		[resource.address],
	)
}

_as_list(value) := value if is_array(value)

_as_list(value) := [value] if is_string(value)
