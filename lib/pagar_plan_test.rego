# Unit tests for the shared plan walker.
package pagar.lib.plan_test

import data.pagar.lib.plan

res(address, type) := {"address": address, "type": type, "mode": "managed", "values": {}}

nested_plan := {"planned_values": {"root_module": {
	"resources": [res("aws_vpc.main", "aws_vpc")],
	"child_modules": [{
		"address": "module.net",
		"resources": [res("module.net.aws_subnet.a", "aws_subnet")],
		"child_modules": [{
			"address": "module.net.module.deep",
			"resources": [res("module.net.module.deep.aws_subnet.b", "aws_subnet")],
		}],
	}],
}}}

addresses(rs) := {r.address | some r in rs}

test_resources_includes_root_module if {
	rs := plan.resources with input as nested_plan
	"aws_vpc.main" in addresses(rs)
}

test_resources_includes_child_module if {
	rs := plan.resources with input as nested_plan
	"module.net.aws_subnet.a" in addresses(rs)
}

test_resources_includes_grandchild_module if {
	rs := plan.resources with input as nested_plan
	"module.net.module.deep.aws_subnet.b" in addresses(rs)
}

test_resources_total_count if {
	rs := plan.resources with input as nested_plan
	count(rs) == 3
}

test_resources_empty_plan if {
	rs := plan.resources with input as {"planned_values": {"root_module": {}}}
	count(rs) == 0
}

test_resources_excludes_data_sources if {
	data_src := {"address": "data.aws_s3_bucket.x", "type": "aws_s3_bucket", "mode": "data", "values": {}}
	p := {"planned_values": {"root_module": {"resources": [data_src]}}}
	rs := plan.resources with input as p
	count(rs) == 0
}

# A "resources" key buried inside a resource's own values must not be mistaken for a module.
test_resources_ignores_lookalike_nested_key if {
	trap := {"address": "aws_x.y", "type": "aws_x", "mode": "managed", "values": {"resources": [res("fake.addr", "aws_fake")]}}
	p := {"planned_values": {"root_module": {"resources": [trap]}}}
	rs := plan.resources with input as p
	addresses(rs) == {"aws_x.y"}
}

config_plan := {"configuration": {"root_module": {
	"resources": [{"address": "aws_s3_bucket.a", "type": "aws_s3_bucket", "mode": "managed"}],
	"module_calls": {"net": {"module": {
		"resources": [{"address": "aws_s3_bucket.b", "type": "aws_s3_bucket", "mode": "managed"}],
		"module_calls": {"deep": {"module": {"resources": [{"address": "aws_s3_bucket.c", "type": "aws_s3_bucket", "mode": "managed"}]}}},
	}}},
}}}

test_config_resources_carry_module_prefix if {
	rs := plan.config_resources with input as config_plan
	prefixes := {r.address: r.module_prefix | some r in rs}
	prefixes == {
		"aws_s3_bucket.a": "",
		"aws_s3_bucket.b": "module.net.",
		"aws_s3_bucket.c": "module.net.module.deep.",
	}
}

test_config_resources_excludes_data_sources if {
	d := {"address": "aws_s3_bucket.d", "type": "aws_s3_bucket", "mode": "data"}
	p := {"configuration": {"root_module": {"resources": [d]}}}
	rs := plan.config_resources with input as p
	count(rs) == 0
}

test_config_resources_without_configuration if {
	rs := plan.config_resources with input as {}
	count(rs) == 0
}

test_strip_index_removes_numeric_and_key_indexes if {
	plan.strip_index("module.a[\"k\"].aws_s3_bucket.b[0]") == "module.a.aws_s3_bucket.b"
}

test_strip_index_leaves_plain_address if {
	plan.strip_index("aws_s3_bucket.b") == "aws_s3_bucket.b"
}

# --- buckets_covered_by ---

pab_type := "aws_s3_bucket_public_access_block"

config_pab(refs) := {
	"address": "aws_s3_bucket_public_access_block.x",
	"type": pab_type,
	"mode": "managed",
	"expressions": {"bucket": {"references": refs}},
}

test_buckets_covered_by_planned_resource if {
	p := {
		"planned_values": {"root_module": {"resources": [res("aws_s3_bucket_public_access_block.x[0]", pab_type)]}},
		"configuration": {"root_module": {"resources": [config_pab(["aws_s3_bucket.a"])]}},
	}
	covered := plan.buckets_covered_by(pab_type) with input as p
	covered == {"aws_s3_bucket.a"}
}

# `count = 0` leaves the resource in the configuration but never creates it.
test_buckets_not_covered_by_unplanned_resource if {
	p := {"configuration": {"root_module": {"resources": [config_pab(["aws_s3_bucket.a"])]}}}
	covered := plan.buckets_covered_by(pab_type) with input as p
	covered == set()
}

test_buckets_covered_by_carries_module_prefix if {
	p := {
		"planned_values": {"root_module": {"child_modules": [{"resources": [res("module.m.aws_s3_bucket_public_access_block.x", pab_type)]}]}},
		"configuration": {"root_module": {"module_calls": {"m": {"module": {"resources": [config_pab(["aws_s3_bucket.a"])]}}}}},
	}
	covered := plan.buckets_covered_by(pab_type) with input as p
	covered == {"module.m.aws_s3_bucket.a"}
}

test_buckets_not_covered_by_other_type if {
	p := {
		"planned_values": {"root_module": {"resources": [res("aws_s3_bucket_public_access_block.x", pab_type)]}},
		"configuration": {"root_module": {"resources": [config_pab(["aws_s3_bucket.a"])]}},
	}
	covered := plan.buckets_covered_by("aws_s3_bucket_versioning") with input as p
	covered == set()
}

# --- data_sources ---

test_data_sources_only_returns_data_mode if {
	d := {"address": "data.aws_x.y", "type": "aws_x", "mode": "data", "values": {}}
	p := {"planned_values": {"root_module": {"child_modules": [{"resources": [d, res("aws_x.z", "aws_x")]}]}}}
	ds := plan.data_sources with input as p
	addresses(ds) == {"data.aws_x.y"}
}

# --- ambiguous bucket references ---

bucket_plan(references) := {
	"planned_values": {"root_module": {"resources": [res("aws_x.p", "aws_x")]}},
	"configuration": {"root_module": {"resources": [{
		"address": "aws_x.p",
		"type": "aws_x",
		"mode": "managed",
		"expressions": {"bucket": {"references": references}},
	}]}},
}

# `var.x ? a.id : b.id` protects one bucket, but the plan does not say which.
test_reference_to_two_buckets_covers_neither if {
	references := ["var.x", "aws_s3_bucket.a.id", "aws_s3_bucket.a", "aws_s3_bucket.b.id", "aws_s3_bucket.b"]
	covered := plan.buckets_covered_by("aws_x") with input as bucket_plan(references)
	covered == set()
}

test_reference_to_one_bucket_covers_it if {
	every references in [
		["aws_s3_bucket.a.id", "aws_s3_bucket.a"],
		["aws_s3_bucket.a[0].id", "aws_s3_bucket.a[0]", "aws_s3_bucket.a"],
	] {
		covered := plan.buckets_covered_by("aws_x") with input as bucket_plan(references)
		covered == {"aws_s3_bucket.a"}
	}
}
