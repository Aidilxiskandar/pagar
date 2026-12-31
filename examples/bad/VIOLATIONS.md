# Answer key — `examples/bad`

Each resource below plants one guardrail mistake. Running Pagar against this stack
should produce one failure per entry (entry 4 produces two, one per exposed port: 22 and
3389), 18 findings in total: 17 from the plan and 1 (entry 17)
from scanning the `.tf` source. This is the "answer key": the planted
mistakes double as documentation of what each guardrail catches.

| # | Resource | Planted mistake | Caught by | Control (by number) |
|---|----------|-----------------|-----------|---------------------|
| 1 | `aws_s3_bucket_public_access_block.data` | `block_public_acls = false` | [`pagar.s3.public_access`](../../policies/s3_public_access.rego) | CIS 2.1.4 / NIST PR.AA-05 |
| 2 | `aws_security_group.admin` | SSH (port 22) open to `0.0.0.0/0` | [`pagar.security_group.ingress`](../../policies/security_group_ingress.rego) | CIS 5.3 / NIST PR.IR-01 |
| 3 | `aws_s3_bucket.logs` | Bucket has no `aws_s3_bucket_public_access_block` | [`pagar.s3.public_access`](../../policies/s3_public_access.rego) | CIS 2.1.4 / NIST PR.AA-05 |
| 4 | `aws_security_group.wide_open` | All traffic (`protocol = "-1"`) open to `0.0.0.0/0`; covers SSH and RDP, so it yields 2 findings (ports 22 and 3389) | [`pagar.security_group.ingress`](../../policies/security_group_ingress.rego) | CIS 5.3 / NIST PR.IR-01 |
| 5 | `aws_security_group_rule.ssh_from_anywhere` | Standalone ingress rule: SSH (port 22) open to `0.0.0.0/0` | [`pagar.security_group.ingress`](../../policies/security_group_ingress.rego) | CIS 5.3 / NIST PR.IR-01 |
| 6 | `aws_vpc_security_group_ingress_rule.rdp_from_anywhere` | Standalone ingress rule: RDP (port 3389) open to `0.0.0.0/0` | [`pagar.security_group.ingress`](../../policies/security_group_ingress.rego) | CIS 5.3 / NIST PR.IR-01 |
| 7 | `aws_s3_bucket_versioning.data` | Versioning `status = "Suspended"` | [`pagar.s3.encryption`](../../policies/s3_encryption.rego) | NIST PR.DS-01 |
| 8 | `aws_s3_bucket.logs` | Bucket has no `aws_s3_bucket_server_side_encryption_configuration` | [`pagar.s3.encryption`](../../policies/s3_encryption.rego) | NIST PR.DS-01 |
| 9 | `aws_iam_policy.admin` | `Action = "*"` on `Resource = "*"` | [`pagar.iam.wildcard`](../../policies/iam_wildcard.rego) | CIS 1.15 / NIST PR.AA-05 |
| 10 | `aws_db_instance.unencrypted` | `storage_encrypted` not set | [`pagar.rds.encryption`](../../policies/rds_encryption.rego) | CIS 2.2.1 / NIST PR.DS-01 |
| 11 | `aws_db_instance.public` | `publicly_accessible = true` | [`pagar.rds.encryption`](../../policies/rds_encryption.rego) | CIS 2.2.3 / NIST PR.IR-01 |
| 12 | `aws_ebs_volume.data` | `encrypted` not set | [`pagar.ebs.encryption`](../../policies/ebs_encryption.rego) | CIS 5.1.1 / NIST PR.DS-01 |
| 13 | `aws_instance.web` | Root disk has `encrypted = false` | [`pagar.ebs.encryption`](../../policies/ebs_encryption.rego) | CIS 5.1.1 / NIST PR.DS-01 |
| 14 | `aws_cloudtrail.single_region` | `is_multi_region_trail` not set | [`pagar.cloudtrail.multiregion`](../../policies/cloudtrail_multiregion.rego) | CIS 3.1 / NIST PR.PS-04 |
| 15 | `aws_cloudtrail.switched_off` | `enable_logging = false` | [`pagar.cloudtrail.multiregion`](../../policies/cloudtrail_multiregion.rego) | CIS 3.1 / NIST PR.PS-04 |
| 16 | `aws_iam_role_policy_attachment.admin` | Attaches `AdministratorAccess` | [`pagar.iam.admin_attachment`](../../policies/iam_admin_attachment.rego) | CIS 1.15 / NIST PR.AA-05 |
| 17 | `aws_db_instance.hardcoded_password` | `password` written in the code | [`pagar.secrets.hardcoded`](../../policies/no_hardcoded_secrets.rego) (source scan) | NIST PR.AA-01 |

Control numbers are CIS AWS Foundations v5.0.0 and NIST CSF 2.0. See the
[control mapping](../../docs/CONTROL_MAPPING.md). The secure versions live in `examples/good`.
