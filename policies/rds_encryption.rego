# Guardrail: RDS storage must be encrypted and databases must not be publicly accessible.
# Maps to CIS AWS Foundations 2.3.x / NIST CSF 2.0 PR.DS (exact numbers in Phase 3).
#
# Each setting must hold the secure value. Unset or unknown until apply fails closed.
#
# Known limitations:
#   - A read replica or a restore from snapshot can inherit encryption from its source. The
#     plan does not show that, so it is reported unless storage_encrypted = true is written.
#   - Aurora sets public access per cluster instance, and Terraform cannot show its default
#     at plan time, so publicly_accessible = false must be written there.
#   - publicly_accessible on Multi-AZ DB clusters (aws_rds_cluster) is not checked.
package pagar.rds.encryption

import data.pagar.lib.plan

# Resource type -> the settings it must have.
required_settings := {
	"aws_db_instance": {"storage_encrypted": true, "publicly_accessible": false},
	"aws_rds_cluster": {"storage_encrypted": true},
	"aws_rds_cluster_instance": {"publicly_accessible": false},
}

deny contains msg if {
	some resource in plan.resources
	some setting, secure_value in required_settings[resource.type]
	object.get(resource.values, setting, null) != secure_value
	msg := sprintf(
		"RDS resource %q must set %s = %v (CIS 2.3.x / NIST PR.DS)",
		[resource.address, setting, secure_value],
	)
}
