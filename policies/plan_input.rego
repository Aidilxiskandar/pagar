# Input check: the file must be a Terraform plan.
#
# The other plan policies look for resources in `planned_values`. Given a state file, an empty
# file or raw .tf source they would find nothing and pass, which looks like a clean result.
# This makes the wrong file fail instead.
#
# Known limitation: the hardcoded secrets scan reads .tf source, not plans, and is not covered.
package pagar.plan_input

deny contains msg if {
	not _is_plan
	msg := "input is not a Terraform plan, so nothing was checked: create it with `terraform show -json <planfile>`"
}

deny contains msg if {
	input.errored == true
	msg := "the Terraform plan stopped with an error, so resources may be missing from it: fix the error and plan again"
}

# Kept separate: `not is_object(input.planned_values)` is undefined, not true, when the key is missing.
_is_plan if is_object(input.planned_values)
