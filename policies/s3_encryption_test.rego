# Unit tests for the S3 encryption + versioning guardrail.
# Fixtures are shaped like `terraform show -json` output.
package pagar.s3.encryption_test

import data.pagar.s3.encryption

sse_type := "aws_s3_bucket_server_side_encryption_configuration"

versioning_type := "aws_s3_bucket_versioning"

plan(resources, config_resources) := {
	"planned_values": {"root_module": {"resources": resources}},
	"configuration": {"root_module": {"resources": config_resources}},
}

resource(type, name, values) := {
	"address": sprintf("%s.%s", [type, name]),
	"type": type,
	"mode": "managed",
	"values": values,
}

# Config-side resource whose bucket argument references `aws_s3_bucket.<name>`.
config(type, name) := {
	"address": sprintf("%s.%s", [type, name]),
	"type": type,
	"mode": "managed",
	"expressions": {"bucket": {"references": [
		sprintf("aws_s3_bucket.%s.id", [name]),
		sprintf("aws_s3_bucket.%s", [name]),
	]}},
}

bucket(name) := resource("aws_s3_bucket", name, {"bucket": name})

sse(name, algorithm) := resource(sse_type, name, {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": algorithm}]}]})

versioning(name, status) := resource(versioning_type, name, {"versioning_configuration": [{"status": status}]})

both_configs(name) := [config(sse_type, name), config(versioning_type, name)]

# --- Passing cases ---

test_allow_encrypted_and_versioned_bucket if {
	p := plan([bucket("data"), sse("data", "AES256"), versioning("data", "Enabled")], both_configs("data"))
	result := encryption.deny with input as p
	count(result) == 0
}

test_every_approved_algorithm_is_allowed if {
	every algorithm in ["AES256", "aws:kms", "aws:kms:dsse"] {
		result := encryption.deny with input as plan([sse("data", algorithm)], [])
		count(result) == 0
	}
}

test_ignores_other_resources if {
	result := encryption.deny with input as plan([resource("aws_vpc", "main", {})], [])
	count(result) == 0
}

test_ignores_bucket_data_source if {
	lookup := object.union(bucket("data"), {"mode": "data"})
	result := encryption.deny with input as plan([lookup], [])
	count(result) == 0
}

# --- Missing companion resources ---

test_deny_bucket_with_neither if {
	result := encryption.deny with input as plan([bucket("data")], [])
	count(result) == 2
}

test_deny_bucket_without_encryption if {
	p := plan([bucket("data"), versioning("data", "Enabled")], [config(versioning_type, "data")])
	result := encryption.deny with input as p
	count(result) == 1
	some msg in result
	contains(msg, "aws_s3_bucket.data")
	contains(msg, "encryption")
}

test_deny_bucket_without_versioning if {
	p := plan([bucket("data"), sse("data", "AES256")], [config(sse_type, "data")])
	result := encryption.deny with input as p
	count(result) == 1
	some msg in result
	contains(msg, "aws_s3_bucket.data")
	contains(msg, "versioning")
}

# Companions for one bucket do not cover another.
test_deny_only_the_uncovered_bucket if {
	p := plan(
		[bucket("data"), bucket("logs"), sse("logs", "AES256"), versioning("logs", "Enabled")],
		both_configs("logs"),
	)
	result := encryption.deny with input as p
	count(result) == 2
	every msg in result {
		contains(msg, "aws_s3_bucket.data")
	}
}

# --- Companion present but wrong ---

test_deny_versioning_not_enabled if {
	every status in ["Suspended", "Disabled"] {
		result := encryption.deny with input as plan([versioning("data", status)], [])
		count(result) == 1
	}
}

# Fail closed: missing or empty settings count as insecure.
test_deny_versioning_without_status if {
	every values in [{}, {"versioning_configuration": []}, {"versioning_configuration": [{}]}] {
		result := encryption.deny with input as plan([resource(versioning_type, "data", values)], [])
		count(result) == 1
	}
}

test_deny_encryption_without_approved_algorithm if {
	every values in [
		{},
		{"rule": []},
		{"rule": [{"bucket_key_enabled": true, "apply_server_side_encryption_by_default": []}]},
		{"rule": [{"apply_server_side_encryption_by_default": [{}]}]},
		{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "none"}]}]},
	] {
		result := encryption.deny with input as plan([resource(sse_type, "data", values)], [])
		count(result) == 1
	}
}

# --- Modules ---

test_deny_child_module_bucket_with_neither if {
	b := object.union(bucket("data"), {"address": "module.m.aws_s3_bucket.data"})
	p := {"planned_values": {"root_module": {"child_modules": [{"resources": [b]}]}}}
	result := encryption.deny with input as p
	count(result) == 2
}
