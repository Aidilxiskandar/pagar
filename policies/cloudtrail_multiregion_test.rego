# Unit tests for the CloudTrail guardrail.
# Fixtures are shaped like `terraform show -json` output.
package pagar.cloudtrail.multiregion_test

import data.pagar.cloudtrail.multiregion

denials(type, values) := result if {
	resource := {"address": sprintf("%s.main", [type]), "type": type, "mode": "managed", "values": values}
	result := multiregion.deny with input as {"planned_values": {"root_module": {"resources": [resource]}}}
}

secure := {"is_multi_region_trail": true, "enable_logging": true}

test_allow_multi_region_logging_trail if {
	count(denials("aws_cloudtrail", secure)) == 0
}

test_ignores_other_resources if {
	count(denials("aws_vpc", {})) == 0
}

test_deny_single_region_trail if {
	result := denials("aws_cloudtrail", object.union(secure, {"is_multi_region_trail": false}))
	count(result) == 1
	some msg in result
	contains(msg, "aws_cloudtrail.main")
	contains(msg, "is_multi_region_trail")
}

test_deny_trail_with_logging_off if {
	result := denials("aws_cloudtrail", object.union(secure, {"enable_logging": false}))
	count(result) == 1
	some msg in result
	contains(msg, "enable_logging")
}

test_deny_when_both_settings_missing if {
	count(denials("aws_cloudtrail", {})) == 2
}
