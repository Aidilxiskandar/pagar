# Unit tests for the S3 public-access guardrail.
# Fixtures are shaped like `terraform show -json` output.
package pagar.s3.public_access_test

import data.pagar.s3.public_access

# Helper: wrap resources (and optional config resources) in the plan-JSON shape.
plan(resources) := plan_with_config(resources, [])

plan_with_config(resources, config_resources) := {
	"planned_values": {"root_module": {"resources": resources}},
	"configuration": {"root_module": {"resources": config_resources}},
}

pab(address, values) := {
	"address": address,
	"type": "aws_s3_bucket_public_access_block",
	"mode": "managed",
	"name": "x",
	"values": values,
}

bucket(address) := {
	"address": address,
	"type": "aws_s3_bucket",
	"mode": "managed",
	"name": "x",
	"values": {"bucket": "b"},
}

# Config-side PAB whose bucket argument references the given addresses.
config_pab(refs) := {
	"address": "aws_s3_bucket_public_access_block.x",
	"type": "aws_s3_bucket_public_access_block",
	"mode": "managed",
	"expressions": {"bucket": {"references": refs}},
}

all_true := {
	"block_public_acls": true,
	"block_public_policy": true,
	"ignore_public_acls": true,
	"restrict_public_buckets": true,
}

# Passes: every flag is true -> no denials.
test_allow_when_all_flags_true if {
	result := public_access.deny with input as plan([pab("aws_s3_bucket_public_access_block.ok", all_true)])
	count(result) == 0
}

# Fails: one flag is explicitly false -> exactly one denial.
test_deny_when_flag_false if {
	bad := object.union(all_true, {"block_public_acls": false})
	result := public_access.deny with input as plan([pab("aws_s3_bucket_public_access_block.bad", bad)])
	count(result) == 1
}

# Fails closed: a missing flag is treated as not-true -> denial.
test_deny_when_flag_absent if {
	partial := {
		"block_public_acls": true,
		"block_public_policy": true,
		"ignore_public_acls": true,
	}
	result := public_access.deny with input as plan([pab("aws_s3_bucket_public_access_block.partial", partial)])
	count(result) == 1
}

# Ignores unrelated resource types.
test_ignores_other_resources if {
	other := {"address": "aws_vpc.main", "type": "aws_vpc", "name": "main", "values": {}}
	result := public_access.deny with input as plan([other])
	count(result) == 0
}

# Fails: a bucket with no public-access-block at all.
test_deny_bucket_without_pab if {
	result := public_access.deny with input as plan([bucket("aws_s3_bucket.data")])
	count(result) == 1
}

# Fails: the only PAB covers a different bucket.
test_deny_bucket_when_pab_covers_other_bucket if {
	p := plan_with_config(
		[bucket("aws_s3_bucket.data"), bucket("aws_s3_bucket.logs"), pab("aws_s3_bucket_public_access_block.x", all_true)],
		[config_pab(["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"])],
	)
	result := public_access.deny with input as p
	count(result) == 1
	some msg in result
	contains(msg, "aws_s3_bucket.data")
}

# Passes: bucket covered by a PAB whose flags are all true.
test_allow_bucket_with_covering_pab if {
	p := plan_with_config(
		[bucket("aws_s3_bucket.data"), pab("aws_s3_bucket_public_access_block.x", all_true)],
		[config_pab(["aws_s3_bucket.data.id", "aws_s3_bucket.data"])],
	)
	result := public_access.deny with input as p
	count(result) == 0
}

# Coverage still matches when the bucket uses count/for_each (indexed address).
test_allow_indexed_bucket_with_covering_pab if {
	p := plan_with_config(
		[bucket("aws_s3_bucket.data[0]"), pab("aws_s3_bucket_public_access_block.x[0]", all_true)],
		[config_pab(["aws_s3_bucket.data[0].id", "aws_s3_bucket.data[0]", "aws_s3_bucket.data"])],
	)
	result := public_access.deny with input as p
	count(result) == 0
}

# A bucket inside a child module with no PAB is caught.
test_deny_child_module_bucket_without_pab if {
	p := {
		"planned_values": {"root_module": {"child_modules": [{"resources": [bucket("module.m.aws_s3_bucket.data")]}]}},
		"configuration": {"root_module": {}},
	}
	result := public_access.deny with input as p
	count(result) == 1
}

# A child-module bucket covered by a PAB in the same child module is allowed.
test_allow_child_module_bucket_with_pab if {
	p := {
		"planned_values": {"root_module": {"child_modules": [{"resources": [
			bucket("module.m.aws_s3_bucket.data"),
			pab("module.m.aws_s3_bucket_public_access_block.x", all_true),
		]}]}},
		"configuration": {"root_module": {"module_calls": {"m": {"module": {"resources": [config_pab(["aws_s3_bucket.data"])]}}}}},
	}
	result := public_access.deny with input as p
	count(result) == 0
}

# A bad PAB inside a child module is caught (module walker).
test_deny_flag_false_in_child_module if {
	bad := object.union(all_true, {"block_public_policy": false})
	p := {
		"planned_values": {"root_module": {"child_modules": [{"resources": [pab("module.m.aws_s3_bucket_public_access_block.x", bad)]}]}},
		"configuration": {"root_module": {}},
	}
	result := public_access.deny with input as p
	count(result) == 1
}

# A PAB with `count = 0` is in the configuration but never created, so it covers nothing.
test_deny_bucket_when_pab_is_not_planned if {
	p := plan_with_config([bucket("aws_s3_bucket.data")], [config_pab(["aws_s3_bucket.data"])])
	result := public_access.deny with input as p
	count(result) == 1
}

# A PAB in the root module does not cover a same-named bucket in a child module.
test_deny_child_bucket_not_covered_by_root_pab if {
	p := {
		"planned_values": {"root_module": {
			"resources": [pab("aws_s3_bucket_public_access_block.x", all_true)],
			"child_modules": [{"resources": [bucket("module.m.aws_s3_bucket.data")]}],
		}},
		"configuration": {"root_module": {"resources": [config_pab(["aws_s3_bucket.data"])]}},
	}
	result := public_access.deny with input as p
	count(result) == 1
}

# A data-source lookup of an existing bucket is not a managed bucket.
test_ignores_bucket_data_source if {
	ds := object.union(bucket("data.aws_s3_bucket.x"), {"mode": "data"})
	result := public_access.deny with input as plan([ds])
	count(result) == 0
}
