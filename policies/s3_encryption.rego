# Guardrail: S3 buckets must have encryption configured and versioning enabled.
# Maps to CIS AWS Foundations 2.1.x / NIST CSF 2.0 PR.DS (exact numbers in Phase 3).
#
# Two checks for each of the two settings:
#   1. Every aws_s3_bucket must be covered by the companion resource
#      (aws_s3_bucket_server_side_encryption_configuration / aws_s3_bucket_versioning).
#   2. The companion must be set securely. An absent value fails closed.
#
# AWS already encrypts new objects with SSE-S3 by default. This guardrail asks for the
# choice to be written down in code, so it is reviewable and drift can be detected.
#
# Known limitations:
#   - The deprecated inline `versioning` and `server_side_encryption_configuration` blocks
#     on aws_s3_bucket are not read, so buckets relying on them are reported (fails closed).
#   - Coverage matching has the limits described on `buckets_covered_by` in lib/.
package pagar.s3.encryption

import data.pagar.lib.plan

approved_algorithms := {"AES256", "aws:kms", "aws:kms:dsse"}

# Companion resource type -> the setting it provides, as worded in messages.
required_companions := {
	"aws_s3_bucket_server_side_encryption_configuration": "encryption configuration",
	"aws_s3_bucket_versioning": "versioning configuration",
}

# Deny a bucket that is missing either companion resource.
deny contains msg if {
	some bucket in plan.resources
	bucket.type == "aws_s3_bucket"
	some companion_type, setting in required_companions
	not plan.strip_index(bucket.address) in plan.buckets_covered_by(companion_type)
	msg := sprintf(
		"S3 bucket %q has no %s (CIS 2.1.x / NIST PR.DS)",
		[bucket.address, setting],
	)
}

# Deny an encryption configuration that does not name an approved algorithm.
deny contains msg if {
	some resource in plan.resources
	resource.type == "aws_s3_bucket_server_side_encryption_configuration"
	not _has_approved_algorithm(resource)
	msg := sprintf(
		"S3 encryption configuration %q must set sse_algorithm to one of %s (CIS 2.1.x / NIST PR.DS)",
		[resource.address, concat(", ", sort(approved_algorithms))],
	)
}

# Deny versioning that is suspended, disabled or left unset.
deny contains msg if {
	some resource in plan.resources
	resource.type == "aws_s3_bucket_versioning"
	not _versioning_enabled(resource)
	msg := sprintf(
		"S3 versioning %q must set status = \"Enabled\" (CIS 2.1.x / NIST PR.DS)",
		[resource.address],
	)
}

_has_approved_algorithm(resource) if {
	some rule in resource.values.rule
	some default_encryption in rule.apply_server_side_encryption_by_default
	default_encryption.sse_algorithm in approved_algorithms
}

_versioning_enabled(resource) if {
	some versioning in resource.values.versioning_configuration
	versioning.status == "Enabled"
}
