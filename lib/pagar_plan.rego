# Shared helpers for reading `terraform show -json` plan output.
#
# Terraform nests resources: the root module holds `resources` and `child_modules`, and
# each child module can hold more of both. Policies that read only the root module miss
# everything defined inside `module "..." {}` blocks, so all policies iterate through
# `resources` here instead.
package pagar.lib.plan

# Every managed resource in the planned values: root module and all nested child modules.
# Data sources (mode "data") are lookups, not infrastructure being created, so they are skipped.
resources contains resource if {
	some resource in _planned_entries
	object.get(resource, "mode", "managed") == "managed"
}

# Data sources Terraform cannot read until apply. Ones already read during planning are not
# listed in planned_values; their results are already filled in wherever they are used.
data_sources contains resource if {
	some resource in _planned_entries
	resource.mode == "data"
}

_planned_entries contains entry if {
	walk(object.get(input, ["planned_values", "root_module"], {}), [path, module])
	_is_planned_module_path(path)
	some entry in object.get(module, "resources", [])
}

# Every managed resource in the configuration (the un-evaluated source view), across all
# module calls. `module_prefix` is the address prefix of the module it lives in
# ("" for root, "module.net." for a child) so addresses and references can be made absolute.
# The configuration view is the only place that shows what a resource references.
config_resources contains object.union(resource, {"module_prefix": prefix}) if {
	walk(object.get(input, ["configuration", "root_module"], {}), [path, module])
	_is_config_module_path(path)
	prefix := _config_prefix(path)
	some resource in object.get(module, "resources", [])
	object.get(resource, "mode", "managed") == "managed"
}

# Absolute, index-free addresses of every bucket that a resource of `type` points at through
# its `bucket` argument. That argument is unknown until apply, so the link is read from the
# configuration view. The resource must also be planned: with `count = 0` it still appears in
# the configuration but is never created, so it covers nothing.
#
# Limitations:
#   - Indirect references (via a variable, local or module output) are not followed, so the
#     bucket is reported as uncovered (fails closed).
#   - An argument that could mean several buckets (`var.x ? a.id : b.id`) covers none of them.
#   - Indexes are ignored: covering one instance of a count/for_each bucket counts for all.
buckets_covered_by(type) := {address |
	some resource in config_resources
	resource.type == type
	concat("", [resource.module_prefix, resource.address]) in _planned_addresses
	buckets := _referenced_buckets(resource.expressions.bucket.references)
	count(buckets) == 1
	some bucket in buckets
	address := concat("", [resource.module_prefix, bucket])
}

# Terraform lists `aws_s3_bucket.a.id` and `aws_s3_bucket.a` for one reference: both mean bucket a.
_referenced_buckets(references) := {bucket |
	some reference in references
	some bucket in regex.find_n(`^aws_s3_bucket\.[^.\[]+`, reference, 1)
}

_planned_addresses contains strip_index(resource.address) if some resource in resources

# Remove count/for_each index suffixes: `module.a["k"].aws_s3_bucket.b[0]` -> `module.a.aws_s3_bucket.b`.
strip_index(address) := regex.replace(address, `\[[^\]]*\]`, "")

# A planned module sits at path [] (root) or ["child_modules", <n>, "child_modules", <n>, ...].
# Anything else (e.g. a "child_modules" key inside a resource's values) is not a module.
_is_planned_module_path(path) if {
	count(path) % 2 == 0
	every i, segment in path {
		_planned_segment_ok(i, segment)
	}
}

_planned_segment_ok(i, "child_modules") if i % 2 == 0

_planned_segment_ok(i, segment) if {
	i % 2 == 1
	is_number(segment)
}

# A configuration module sits at path [] or ["module_calls", <name>, "module", ...].
_is_config_module_path(path) if {
	count(path) % 3 == 0
	every i, segment in path {
		_config_segment_ok(i, segment)
	}
}

_config_segment_ok(i, "module_calls") if i % 3 == 0

_config_segment_ok(i, segment) if {
	i % 3 == 1
	is_string(segment)
}

_config_segment_ok(i, "module") if i % 3 == 2

_config_prefix(path) := concat("", [sprintf("module.%s.", [path[i + 1]]) | some i, segment in path; segment == "module_calls"])
