# Guardrail: CloudTrail trails must cover every region and be switched on.
# Maps to CIS AWS Foundations v5.0.0 3.1 / NIST CSF 2.0 PR.PS-04 (see docs/CONTROL_MAPPING.md).
#
# Unset or unknown until apply fails closed.
#
# Known limitations:
#   - A plan with no trail at all is not reported. One trail usually covers a whole account
#     and lives in its own stack, so most plans correctly have none.
#   - Every trail must be multi-region, including an extra single-region one.
#   - Event selectors, log file validation and the log bucket's own policy are not checked.
package pagar.cloudtrail.multiregion

import data.pagar.lib.plan

required_settings := {"is_multi_region_trail", "enable_logging"}

deny contains msg if {
	some resource in plan.resources
	resource.type == "aws_cloudtrail"
	some setting in required_settings
	object.get(resource.values, setting, null) != true
	msg := sprintf(
		"CloudTrail %q must set %s = true (CIS 3.1 / NIST PR.PS-04)",
		[resource.address, setting],
	)
}
