# Unit tests for the AdministratorAccess attachment guardrail.
# Fixtures are shaped like `terraform show -json` output.
package pagar.iam.admin_attachment_test

import data.pagar.iam.admin_attachment

admin_arn := "arn:aws:iam::aws:policy/AdministratorAccess"

read_only_arn := "arn:aws:iam::aws:policy/ReadOnlyAccess"

denials(type, values) := result if {
	resource := {"address": sprintf("%s.main", [type]), "type": type, "mode": "managed", "values": values}
	result := admin_attachment.deny with input as {"planned_values": {"root_module": {"resources": [resource]}}}
}

test_deny_every_single_attachment_type if {
	every type in [
		"aws_iam_role_policy_attachment",
		"aws_iam_user_policy_attachment",
		"aws_iam_group_policy_attachment",
		"aws_iam_policy_attachment",
	] {
		result := denials(type, {"policy_arn": admin_arn})
		count(result) == 1
		some msg in result
		contains(msg, type)
	}
}

test_deny_sso_permission_set_attachment if {
	count(denials("aws_ssoadmin_managed_policy_attachment", {"managed_policy_arn": admin_arn})) == 1
}

test_deny_role_managed_policy_arns if {
	count(denials("aws_iam_role", {"managed_policy_arns": [read_only_arn, admin_arn]})) == 1
}

test_deny_exclusive_attachments if {
	every type in [
		"aws_iam_role_policy_attachments_exclusive",
		"aws_iam_user_policy_attachments_exclusive",
		"aws_iam_group_policy_attachments_exclusive",
	] {
		count(denials(type, {"policy_arns": [admin_arn]})) == 1
	}
}

test_deny_other_aws_partitions if {
	every partition in ["aws-cn", "aws-us-gov"] {
		arn := sprintf("arn:%s:iam::aws:policy/AdministratorAccess", [partition])
		count(denials("aws_iam_role_policy_attachment", {"policy_arn": arn})) == 1
	}
}

test_allow_other_policies if {
	every arn in [
		read_only_arn,
		"arn:aws:iam::aws:policy/AdministratorAccess-Amplify",
		"arn:aws:iam::123456789012:policy/AdministratorAccess",
	] {
		count(denials("aws_iam_role_policy_attachment", {"policy_arn": arn})) == 0
	}
}

# The ARN of a policy created in the same plan is unknown until apply, so the key is missing.
test_allow_unknown_arn if {
	count(denials("aws_iam_role_policy_attachment", {})) == 0
}

test_ignores_other_resources if {
	count(denials("aws_vpc", {"policy_arn": admin_arn})) == 0
}
