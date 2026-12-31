# Unit tests for the EBS encryption guardrail.
# Fixtures are shaped like `terraform show -json` output.
package pagar.ebs.encryption_test

import data.pagar.ebs.encryption

plan(type, values) := {"planned_values": {"root_module": {"resources": [{
	"address": sprintf("%s.main", [type]),
	"type": type,
	"mode": "managed",
	"values": values,
}]}}}

denials(type, values) := result if {
	result := encryption.deny with input as plan(type, values)
}

warnings(type, values) := result if {
	result := encryption.warn with input as plan(type, values)
}

encrypted_root := {"root_block_device": [{"encrypted": true}]}

mapping(name, ebs) := {"block_device_mappings": [{"device_name": name, "ebs": ebs}]}

# --- Standalone volumes ---

test_allow_encrypted_volume if {
	count(denials("aws_ebs_volume", {"encrypted": true})) == 0
}

test_deny_unencrypted_volume if {
	result := denials("aws_ebs_volume", {"encrypted": false})
	count(result) == 1
	some msg in result
	contains(msg, "aws_ebs_volume.main")
}

# Unset is unknown until apply, so the key is missing.
test_deny_volume_with_encryption_missing if {
	count(denials("aws_ebs_volume", {})) == 1
}

test_ignores_other_resources if {
	count(denials("aws_vpc", {})) == 0
	count(warnings("aws_vpc", {})) == 0
}

# --- Instance disks ---

test_allow_instance_with_encrypted_disks if {
	values := object.union(encrypted_root, {"ebs_block_device": [{"device_name": "/dev/sdf", "encrypted": true}]})
	count(denials("aws_instance", values)) == 0
	count(warnings("aws_instance", values)) == 0
}

test_deny_instance_root_disk if {
	every disk in [{"encrypted": false}, {"volume_size": 10}] {
		result := denials("aws_instance", {"root_block_device": [disk]})
		count(result) == 1
		some msg in result
		contains(msg, "root_block_device")
	}
}

test_deny_instance_extra_disk if {
	values := object.union(encrypted_root, {"ebs_block_device": [{"device_name": "/dev/sdf"}]})
	result := denials("aws_instance", values)
	count(result) == 1
	some msg in result
	contains(msg, "/dev/sdf")
}

test_deny_reports_each_extra_disk if {
	disks := [{"device_name": "/dev/sdf"}, {"device_name": "/dev/sdg"}]
	count(denials("aws_instance", object.union(encrypted_root, {"ebs_block_device": disks}))) == 2
}

# A device name unknown until apply must not hide the disk.
test_deny_extra_disks_with_unknown_names if {
	disks := [{"encrypted": false}, {"encrypted": false}]
	count(denials("aws_instance", object.union(encrypted_root, {"ebs_block_device": disks}))) == 2
}

# The root disk exists but is not described in the plan, so nothing can be proven either way.
test_warn_instance_without_root_block if {
	every values in [{}, {"root_block_device": []}] {
		count(denials("aws_instance", values)) == 0
		result := warnings("aws_instance", values)
		count(result) == 1
		some msg in result
		contains(msg, "aws_instance.main")
	}
}

# --- Launch templates ---

# Launch templates hold `encrypted` as a string.
test_allow_launch_template_encrypted if {
	every value in ["true", true] {
		count(denials("aws_launch_template", mapping("/dev/sda1", [{"encrypted": value}]))) == 0
	}
}

test_deny_launch_template_unencrypted if {
	every value in ["false", null] {
		result := denials("aws_launch_template", mapping("/dev/sda1", [{"encrypted": value}]))
		count(result) == 1
		some msg in result
		contains(msg, "/dev/sda1")
	}
}

# A mapping without an ebs block (instance store, no_device) creates no EBS volume.
test_allow_launch_template_without_ebs if {
	count(denials("aws_launch_template", mapping("/dev/sdc", []))) == 0
}

# --- Spot instances ---

test_spot_instance_checked_like_instance if {
	type := "aws_spot_instance_request"
	count(denials(type, encrypted_root)) == 0
	count(denials(type, {"root_block_device": [{"encrypted": false}]})) == 1
	count(denials(type, object.union(encrypted_root, {"ebs_block_device": [{"device_name": "/dev/sdf"}]}))) == 1
	count(warnings(type, {})) == 1
}
