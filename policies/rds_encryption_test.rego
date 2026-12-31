# Unit tests for the RDS encryption + public access guardrail.
# Fixtures are shaped like `terraform show -json` output.
package pagar.rds.encryption_test

import data.pagar.rds.encryption

resource(type, values) := {
	"address": sprintf("%s.main", [type]),
	"type": type,
	"mode": "managed",
	"values": values,
}

denials(type, values) := result if {
	p := {"planned_values": {"root_module": {"resources": [resource(type, values)]}}}
	result := encryption.deny with input as p
}

secure := {"storage_encrypted": true, "publicly_accessible": false}

# --- Passing cases ---

test_allow_encrypted_private_instance if {
	count(denials("aws_db_instance", secure)) == 0
}

test_allow_encrypted_cluster if {
	count(denials("aws_rds_cluster", {"storage_encrypted": true})) == 0
}

# Aurora members inherit encryption from their cluster, so only public access is checked.
test_allow_private_cluster_instance if {
	count(denials("aws_rds_cluster_instance", {"publicly_accessible": false})) == 0
}

test_ignores_other_resources if {
	count(denials("aws_vpc", {})) == 0
}

# --- Encryption ---

# null: how Terraform plans an unset value on aws_db_instance.
test_deny_unencrypted_instance if {
	every value in [false, null] {
		result := denials("aws_db_instance", object.union(secure, {"storage_encrypted": value}))
		count(result) == 1
		some msg in result
		contains(msg, "aws_db_instance.main")
		contains(msg, "storage_encrypted")
	}
}

test_deny_unencrypted_cluster if {
	count(denials("aws_rds_cluster", {"storage_encrypted": false})) == 1
}

# Unset on aws_rds_cluster is unknown until apply, so the key is missing.
test_deny_cluster_with_encryption_missing if {
	count(denials("aws_rds_cluster", {})) == 1
}

# --- Public access ---

test_deny_public_instance if {
	result := denials("aws_db_instance", object.union(secure, {"publicly_accessible": true}))
	count(result) == 1
	some msg in result
	contains(msg, "publicly_accessible")
}

test_deny_public_cluster_instance if {
	count(denials("aws_rds_cluster_instance", {"publicly_accessible": true})) == 1
}

test_deny_cluster_instance_with_public_access_missing if {
	count(denials("aws_rds_cluster_instance", {})) == 1
}

test_deny_reports_both_mistakes if {
	count(denials("aws_db_instance", {"storage_encrypted": false, "publicly_accessible": true})) == 2
}
