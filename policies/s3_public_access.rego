# Guardrail: S3 buckets must block all public access.
# Maps to CIS AWS Foundations 2.1.x / NIST CSF 2.0 PR.DS (exact numbers in Phase 3).
#
# Two checks:
#   1. Every aws_s3_bucket must be covered by an aws_s3_bucket_public_access_block (PAB).
#   2. Every PAB must set all four flags to true. A flag that is absent is treated as
#      false (fail closed) — a missing control is an insecure control.
#
# At plan time a PAB's `bucket` value is null (it is the bucket id, unknown until apply),
# so coverage cannot be checked in planned_values. It is checked in the `configuration`
# section instead, where the PAB lists what its `bucket` argument references.
#
# Known limitations (Phase 2):
#   - Account-level PAB (aws_s3_account_public_access_block) is not considered.
#   - Public exposure through bucket ACLs or bucket policies is not evaluated.
#   - A PAB whose flag values are unknown/computed at plan time is read as "not true".
#   - A PAB that references its bucket indirectly (via a variable or local) is not seen
#     as covering it, so such a bucket is reported (fails closed).
#   - A PAB applied to a bucket in a different module than the PAB is not matched.
package pagar.s3.public_access

import data.pagar.lib.plan

# The four flags that together block public access on a bucket.
required_flags := {
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
}

# Deny a public-access-block resource that leaves any flag unset or not true.
deny contains msg if {
	some resource in plan.resources
	resource.type == "aws_s3_bucket_public_access_block"
	some flag in required_flags
	not resource.values[flag] == true
	msg := sprintf(
		"S3 public access block %q must set %s = true (CIS 2.1.x / NIST PR.DS)",
		[resource.address, flag],
	)
}

# Deny a bucket that no public-access-block references.
deny contains msg if {
	some bucket in plan.resources
	bucket.type == "aws_s3_bucket"
	not plan.strip_index(bucket.address) in _covered_buckets
	msg := sprintf(
		"S3 bucket %q has no public access block (CIS 2.1.x / NIST PR.DS)",
		[bucket.address],
	)
}

# Absolute, index-free addresses of every bucket some PAB points at.
_covered_buckets contains address if {
	some pab in plan.config_resources
	pab.type == "aws_s3_bucket_public_access_block"
	some reference in pab.expressions.bucket.references
	address := concat("", [pab.module_prefix, plan.strip_index(reference)])
}
