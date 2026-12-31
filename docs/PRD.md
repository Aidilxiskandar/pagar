# Pagar — Product Requirements

## What it is
Pagar ("fence" in Malay) is a policy-as-code library that enforces secure-by-default
rules on Terraform for AWS. Policies are authored in **Rego** and run by **Conftest**
inside CI. When infrastructure-as-code would create an insecure cloud resource, the
build fails — before anything is deployed.

This is a guardrail, not a scanner wrapper: the value is in authoring the policies,
not shelling out to Checkov/tfsec.

## Problem
Insecure cloud resources (public S3 buckets, SSH open to the world, wildcard IAM,
unencrypted databases) are usually caught after deployment, if at all. Teams want a
cheap, auditable gate that blocks the mistake at the pull-request stage. SMEs in
particular lack a security engineer to write these checks.

## Who it's for
- **Hiring managers** reviewing the author's portfolio:
  - security engineering — reads the Rego and CI wiring,
  - SOC / blue team — reads the guardrail set and the bad/good examples,
  - GRC — reads the control-number mapping to CIS AWS Foundations / NIST CSF 2.0.
- **Real SMEs** who can copy the policies into their own Terraform CI.

## Goals
- Author ~8 high-value Rego policies, one concern per file, run by Conftest.
- Every policy has a matching `opa test` file; suite meets the 80% coverage rule.
- A "bad" Terraform stack that fails the guardrails and a "good" stack that passes —
  the planted failures double as documentation (answer-key pattern).
- GitHub Actions runs `conftest test` and `opa test` green on every push.
- Each guardrail maps to CIS AWS Foundations Benchmark / NIST CSF 2.0 **by control
  number only** — no benchmark prose copied.

## Non-goals (v1)
- No clouds other than AWS (ADR records AWS-only scope).
- No wrapping or re-implementing Checkov/tfsec/Terrascan.
- No runtime/CSPM scanning of live accounts — this is pre-deploy, IaC only.
- No auto-remediation or Terraform rewriting — Pagar reports pass/fail, it does not fix.
- No policy coverage beyond the agreed ~8 rules; breadth is a later-phase decision.
- Not a published/distributable package (no registry release) in v1.

## Guardrail set (v1)
| # | Resource | Rule | CIS / NIST (by number) |
|---|----------|------|------------------------|
| 1 | S3 | Block all public access | CIS 2.1.4; NIST PR.AA-05 |
| 2 | S3 | SSE enabled + versioning on | NIST PR.DS-01 |
| 3 | Security groups | Deny 0.0.0.0/0 to SSH (22) and RDP (3389) | CIS 5.3, 5.4; NIST PR.IR-01 |
| 4 | IAM | No policy with Action `*` AND Resource `*` | CIS 1.15; NIST PR.AA-05 |
| 5 | RDS | Storage encrypted + not publicly accessible | CIS 2.2.1, 2.2.3; NIST PR.DS-01, PR.IR-01 |
| 6 | EBS | Encryption enabled | CIS 5.1.1; NIST PR.DS-01 |
| 7 | CloudTrail | Enabled, multi-region | CIS 3.1; NIST PR.PS-04 |
| 8 | .tf hygiene | No hardcoded secrets / plaintext credentials | NIST PR.AA-01 |

(CIS numbers are from v5.0.0; see [CONTROL_MAPPING.md](CONTROL_MAPPING.md). S3 is split into two policies, public-access and encryption/versioning, which
honours one-concern-per-file and gives 8 guardrails.)

## Success criteria
- [ ] `conftest test` against the bad stack fails with one clear violation per planted issue.
- [ ] `conftest test` against the good stack passes with zero violations.
- [ ] `opa test policies/` passes; coverage >= 80%.
- [ ] CI is green on `main` and on PRs; badge in README.
- [ ] README states what Pagar is, how to run it locally in a few commands, the
      control-number mapping table, and the "not security/legal advice" honest note.
- [ ] Repo is public, single `main` branch, commits use the GitHub noreply email.
- [ ] A reader can understand the whole project from docs/ without running anything.
