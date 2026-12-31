# Checks that each guardrail's messages cite the controls listed in docs/CONTROL_MAPPING.md.
package pagar.control_numbers_test

import data.pagar.cloudtrail.multiregion
import data.pagar.ebs.encryption as ebs
import data.pagar.iam.admin_attachment
import data.pagar.iam.wildcard
import data.pagar.rds.encryption as rds
import data.pagar.s3.encryption as s3_encryption
import data.pagar.s3.public_access
import data.pagar.secrets.hardcoded
import data.pagar.security_group.ingress

plan(type, values) := {"planned_values": {"root_module": {"resources": [{
	"address": sprintf("%s.main", [type]),
	"type": type,
	"mode": "managed",
	"values": values,
}]}}}

# At least one message, and every message ends with exactly this citation.
all_cite(messages, citation) if {
	count(messages) > 0
	every msg in messages {
		endswith(msg, sprintf(" (%s)", [citation]))
	}
}

test_s3_public_access if {
	every type in ["aws_s3_bucket", "aws_s3_bucket_public_access_block"] {
		messages := public_access.deny with input as plan(type, {})
		all_cite(messages, "CIS 2.1.4 / NIST PR.AA-05")
	}
}

# CIS v5.0.0 has no requirement for bucket encryption or versioning.
test_s3_encryption_and_versioning if {
	every type in [
		"aws_s3_bucket",
		"aws_s3_bucket_server_side_encryption_configuration",
		"aws_s3_bucket_versioning",
	] {
		messages := s3_encryption.deny with input as plan(type, {})
		all_cite(messages, "NIST PR.DS-01")
	}
}

# IPv4 and IPv6 are separate CIS requirements.
test_security_group if {
	cases := [
		{"cidrs": {"cidr_blocks": ["0.0.0.0/0"]}, "citation": "CIS 5.3 / NIST PR.IR-01"},
		{"cidrs": {"ipv6_cidr_blocks": ["::/0"]}, "citation": "CIS 5.4 / NIST PR.IR-01"},
		{
			"cidrs": {"cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": ["::/0"]},
			"citation": "CIS 5.3, 5.4 / NIST PR.IR-01",
		},
	]
	every case in cases {
		rule := object.union({"from_port": 22, "to_port": 22, "protocol": "tcp"}, case.cidrs)
		messages := ingress.deny with input as plan("aws_security_group", {"ingress": [rule]})
		all_cite(messages, case.citation)
	}
}

test_iam_wildcard if {
	policy := json.marshal({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
	messages := wildcard.deny with input as plan("aws_iam_policy", {"policy": policy})
	all_cite(messages, "CIS 1.15 / NIST PR.AA-05")
}

test_iam_admin_attachment if {
	values := {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}
	messages := admin_attachment.deny with input as plan("aws_iam_role_policy_attachment", values)
	all_cite(messages, "CIS 1.15 / NIST PR.AA-05")
}

test_rds_encryption if {
	messages := rds.deny with input as plan("aws_db_instance", {"publicly_accessible": false})
	all_cite(messages, "CIS 2.2.1 / NIST PR.DS-01")
}

test_rds_public_access if {
	messages := rds.deny with input as plan("aws_db_instance", {"storage_encrypted": true})
	all_cite(messages, "CIS 2.2.3 / NIST PR.IR-01")
}

test_ebs if {
	messages := ebs.deny with input as plan("aws_ebs_volume", {})
	all_cite(messages, "CIS 5.1.1 / NIST PR.DS-01")
}

test_cloudtrail if {
	messages := multiregion.deny with input as plan("aws_cloudtrail", {})
	all_cite(messages, "CIS 3.1 / NIST PR.PS-04")
}

# CIS v5.0.0 has no requirement about secrets in source code.
test_hardcoded_secrets if {
	messages := hardcoded.deny with input as {"db_password": "made-up"}
	all_cite(messages, "NIST PR.AA-01")
}
