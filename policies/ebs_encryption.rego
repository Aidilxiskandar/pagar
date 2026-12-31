# Guardrail: EBS volumes must be encrypted.
# Maps to CIS AWS Foundations v5.0.0 5.1.1 / NIST CSF 2.0 PR.DS-01 (see docs/CONTROL_MAPPING.md).
#
# Checks standalone volumes, the disks declared on instances
# (including spot requests), and launch template mappings.
# Encryption must be set to true. Unset or unknown until apply fails closed.
#
# An instance with no root_block_device still gets a root disk, but the plan says nothing
# about it. That produces a warning rather than a silent pass.
#
# Known limitations:
#   - Account-wide default encryption (aws_ebs_encryption_by_default) is not considered:
#     each volume must say so itself.
#   - A launch template that does not map its AMI's root disk is not warned about.
#   - Other resources that create volumes (e.g. aws_launch_configuration, aws_spot_fleet_request,
#     aws_ebs_snapshot_copy) are not checked.
package pagar.ebs.encryption

import data.pagar.lib.plan

instance_types := {"aws_instance", "aws_spot_instance_request"}

deny contains msg if {
	some volume in _volumes
	not _is_true(volume.settings)
	msg := sprintf(
		"EBS volume %s must set encrypted = true (CIS 5.1.1 / NIST PR.DS-01)",
		[volume.label],
	)
}

warn contains msg if {
	some resource in plan.resources
	resource.type in instance_types
	count(object.get(resource.values, "root_block_device", [])) == 0
	msg := sprintf(
		"EC2 instance %q has no root_block_device, so its root disk was not checked for encryption",
		[resource.address],
	)
}

# Every EBS volume in one shape: {label, settings}.
_volumes contains {"label": sprintf("%q", [resource.address]), "settings": resource.values} if {
	some resource in plan.resources
	resource.type == "aws_ebs_volume"
}

_volumes contains {"label": label, "settings": disk} if {
	some resource in plan.resources
	resource.type in instance_types
	some disk in resource.values.root_block_device
	label := sprintf("root_block_device of %q", [resource.address])
}

_volumes contains {"label": label, "settings": disk} if {
	some resource in plan.resources
	resource.type in instance_types
	some i, disk in resource.values.ebs_block_device
	label := sprintf("%v (disk %d) of %q", [object.get(disk, "device_name", "unnamed"), i, resource.address])
}

_volumes contains {"label": label, "settings": disk} if {
	some resource in plan.resources
	resource.type == "aws_launch_template"
	some i, mapping in resource.values.block_device_mappings
	some disk in mapping.ebs
	label := sprintf("%v (mapping %d) of %q", [object.get(mapping, "device_name", "unnamed"), i, resource.address])
}

# Launch templates hold `encrypted` as a string, everything else as a boolean.
_is_true(settings) if settings.encrypted in {true, "true"}
