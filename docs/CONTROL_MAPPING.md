# Control mapping

Which published controls each guardrail relates to, **by number only**
([ADR 0003](adr/0003-control-number-only-mapping.md) explains why no benchmark text is copied).
Messages cite the CIS v5.0.0 and NIST numbers. `policies/control_numbers_test.rego` checks
the messages against its own copy of those numbers, so update it together with this table.

| Guardrail | Policy file | CIS AWS v5.0.0 | CIS AWS v7.0.0 | NIST CSF 2.0 |
|-----------|-------------|----------------|----------------|--------------|
| S3 public access | `s3_public_access.rego` | 2.1.4 | 3.1.4 | PR.AA-05 |
| S3 encryption | `s3_encryption.rego` | none | 3.1.5 | PR.DS-01 |
| S3 versioning | `s3_encryption.rego` | none | none | PR.DS-01 |
| Security group ingress, IPv4 | `security_group_ingress.rego` | 5.3 | 6.3 | PR.IR-01 |
| Security group ingress, IPv6 | `security_group_ingress.rego` | 5.4 | 6.4 | PR.IR-01 |
| IAM full admin policy | `iam_wildcard.rego` | 1.15 | 2.14 | PR.AA-05 |
| IAM `AdministratorAccess` attached | `iam_admin_attachment.rego` | 1.15 | 2.14 | PR.AA-05 |
| RDS encryption | `rds_encryption.rego` | 2.2.1 | 3.2.1 | PR.DS-01 |
| RDS public access | `rds_encryption.rego` | 2.2.3 | 3.2.3 | PR.IR-01 |
| EBS encryption | `ebs_encryption.rego` | 5.1.1 | 6.1.1 | PR.DS-01 |
| CloudTrail in every region, logging on | `cloudtrail_multiregion.rego` | 3.1 | 4.1 | PR.PS-04 |
| Hardcoded secrets | `no_hardcoded_secrets.rego` | none | none | PR.AA-01 |

"None" means no matching requirement was found in that version. The guardrail is still worth
having; it just has no CIS number to cite.

## How to read this

- **Related, not equivalent.** Passing a guardrail is not proof of compliance with a control.
  CIS audits a live account, while Pagar checks Terraform before anything exists. For example,
  the CIS EBS requirement is about an account-wide default, and Pagar checks each volume.
- **The NIST column is the author's judgement.** CSF 2.0 describes outcomes, not AWS settings,
  so another reader could reasonably choose a different subcategory.

## Why CIS v5.0.0

It is the newest version in AWS Security Hub's published mapping, so the numbers can be checked
for free. CIS has released newer versions, and they renumber the sections. The v7.0.0 column is
there to help with that, but it rests on one third-party source. v7.1.0 was not checked. Confirm
against the official benchmark before using any number in an audit.

## Sources (checked 31 December 2026)

- [AWS Security Hub: CIS AWS Foundations Benchmark](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html):
  v5.0.0 numbers, except 1.15, which Security Hub does not check.
- [Prowler compliance definitions](https://github.com/prowler-cloud/prowler/tree/master/prowler/compliance/aws):
  second source for v5.0, and the only source for 1.15 and for v7.0.
- [NIST CSWP 29, Cybersecurity Framework 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf):
  subcategory numbers.
