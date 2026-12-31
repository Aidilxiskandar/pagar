# Unit tests for the plan input check.
package pagar.plan_input_test

import data.pagar.plan_input

test_allow_plan if {
	result := plan_input.deny with input as {"planned_values": {"root_module": {"resources": []}}}
	count(result) == 0
}

# A plan that leaves nothing behind (e.g. a full destroy) is still a plan.
test_allow_plan_without_resources if {
	result := plan_input.deny with input as {"planned_values": {"root_module": {}}}
	count(result) == 0
}

test_deny_anything_else if {
	state := {"format_version": "1.0", "values": {"root_module": {"resources": []}}}
	source := {"resource": {"aws_vpc": {"main": [{}]}}}
	combined := [{"path": "plan.json", "contents": {"planned_values": {}}}]
	every wrong_input in [{}, [], state, source, combined, {"planned_values": null}] {
		result := plan_input.deny with input as wrong_input
		count(result) == 1
	}
}

# Terraform marks a plan that stopped part-way, so some resources may be missing from it.
test_deny_errored_plan if {
	result := plan_input.deny with input as {"errored": true, "planned_values": {"root_module": {}}}
	count(result) == 1
}

test_allow_plan_marked_not_errored if {
	result := plan_input.deny with input as {"errored": false, "planned_values": {"root_module": {}}}
	count(result) == 0
}
