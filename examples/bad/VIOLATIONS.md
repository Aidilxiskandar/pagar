# Answer key — `examples/bad`

Each resource below plants one guardrail mistake. Running Pagar against this stack
should produce one failure per entry (entry 4 produces two, one per exposed port: 22 and
3389), 18 findings in total: 17 from the plan and 1 (entry 17)
from scanning the `.tf` source. This is the "answer key": the planted
mistakes double as documentation of what each guardrail catches.

| # | Resource | Planted mistake | Caught by | Control (by number) |
|---|----------|-----------------|-----------|---------------------|
| 1 | `aws_s3_bucket_public_access_block.data` | `block_public_acls = false` | `pagar.s3.public_access` | CIS 2.1.x / NIST PR.DS |
| 2 | `aws_security_group.admin` | SSH (port 22) open to `0.0.0.0/0` | `pagar.security_group.ingress` | CIS 5.x / NIST PR.AC |
| 3 | `aws_s3_bucket.logs` | Bucket has no `aws_s3_bucket_public_access_block` | `pagar.s3.public_access` | CIS 2.1.x / NIST PR.DS |
| 4 | `aws_security_group.wide_open` | All traffic (`protocol = "-1"`) open to `0.0.0.0/0`; covers SSH and RDP, so it yields 2 findings (ports 22 and 3389) | `pagar.security_group.ingress` | CIS 5.x / NIST PR.AC |
| 5 | `aws_security_group_rule.ssh_from_anywhere` | Standalone ingress rule: SSH (port 22) open to `0.0.0.0/0` | `pagar.security_group.ingress` | CIS 5.x / NIST PR.AC |
| 6 | `aws_vpc_security_group_ingress_rule.rdp_from_anywhere` | Standalone ingress rule: RDP (port 3389) open to `0.0.0.0/0` | `pagar.security_group.ingress` | CIS 5.x / NIST PR.AC |
| 7 | `aws_s3_bucket_versioning.data` | Versioning `status = "Suspended"` | `pagar.s3.encryption` | CIS 2.1.x / NIST PR.DS |
| 8 | `aws_s3_bucket.logs` | Bucket has no `aws_s3_bucket_server_side_encryption_configuration` | `pagar.s3.encryption` | CIS 2.1.x / NIST PR.DS |
| 9 | `aws_iam_policy.admin` | `Action = "*"` on `Resource = "*"` | `pagar.iam.wildcard` | CIS 1.x / NIST PR.AC |
| 10 | `aws_db_instance.unencrypted` | `storage_encrypted` not set | `pagar.rds.encryption` | CIS 2.3.x / NIST PR.DS |
| 11 | `aws_db_instance.public` | `publicly_accessible = true` | `pagar.rds.encryption` | CIS 2.3.x / NIST PR.DS |
| 12 | `aws_ebs_volume.data` | `encrypted` not set | `pagar.ebs.encryption` | CIS 2.2.x / NIST PR.DS |
| 13 | `aws_instance.web` | Root disk has `encrypted = false` | `pagar.ebs.encryption` | CIS 2.2.x / NIST PR.DS |
| 14 | `aws_cloudtrail.single_region` | `is_multi_region_trail` not set | `pagar.cloudtrail.multiregion` | CIS 3.x / NIST DE.AE |
| 15 | `aws_cloudtrail.switched_off` | `enable_logging = false` | `pagar.cloudtrail.multiregion` | CIS 3.x / NIST DE.AE |
| 16 | `aws_iam_role_policy_attachment.admin` | Attaches `AdministratorAccess` | `pagar.iam.admin_attachment` | CIS 1.x / NIST PR.AC |
| 17 | `aws_db_instance.hardcoded_password` | `password` written in the code | `pagar.secrets.hardcoded` (source scan) | CIS 1.x / NIST PR.DS |

> More violations are added here as the guardrail set grows (Phase 2), one planted
> mistake per new policy. The matching secure versions live in `examples/good`.
