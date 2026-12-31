# Pagar 🛡️

**Policy-as-code guardrails for Terraform on AWS.** *Pagar* is Malay for "fence".

Pagar is a small library of [Open Policy Agent](https://www.openpolicyagent.org/) (Rego)
policies, run by [Conftest](https://www.conftest.dev/), that fail your CI build when
Terraform would create an insecure AWS resource — a public S3 bucket, SSH open to the
world, an unencrypted database — **before anything is deployed.**

It is a *guardrail*, not a scanner wrapper: the policies are hand-written in Rego, so you
can read exactly what is enforced and why.

[![CI](https://github.com/Aidilxiskandar/pagar/actions/workflows/ci.yml/badge.svg)](https://github.com/Aidilxiskandar/pagar/actions/workflows/ci.yml)

## How it works

```
terraform plan ─► terraform show -json ─► plan.json ─► conftest (Rego policies) ─► pass / fail
```

Policies evaluate the resolved `terraform plan` JSON, so they see concrete values even
when resources come from variables or modules. The one exception is the hardcoded-secrets
guardrail, which scans the raw `.tf` source. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Try it

Requires [`opa`](https://www.openpolicyagent.org/docs/latest/#running-opa),
[`conftest`](https://www.conftest.dev/install/) and `terraform`.

```bash
# 1. Unit-test the policies
opa test policies/ lib/

# 2. Check an example stack (the "bad" one fails on purpose)
bash scripts/plan.sh examples/bad && conftest test examples/bad/plan.json --all-namespaces -p policies -p lib

# 3. Scan the Terraform source for hardcoded secrets
conftest test examples/bad/main.tf --parser hcl2 -n pagar.secrets.hardcoded -p policies -p lib
```

The secure reference stack is `examples/good`; the insecure one with planted mistakes is
`examples/bad` (see its [answer key](examples/bad/VIOLATIONS.md)).

## Guardrails

Each maps to CIS AWS Foundations Benchmark / NIST CSF 2.0 **by control number only** (no
benchmark text is reproduced — see [ADR 0003](docs/adr/0003-control-number-only-mapping.md)).

| Resource | Rule | Control (by number) |
|----------|------|---------------------|
| S3 | Block all public access | CIS 2.1.x / NIST PR.DS |
| S3 | Encryption configured + versioning enabled | CIS 2.1.x / NIST PR.DS |
| Security group | No `0.0.0.0/0` to SSH/RDP | CIS 5.x / NIST PR.AC |
| IAM | No `Action:"*"` + `Resource:"*"` | CIS 1.x / NIST PR.AC |
| IAM | AWS-managed `AdministratorAccess` not attached | CIS 1.x / NIST PR.AC |
| RDS | Encrypted + not public | CIS 2.3.x / NIST PR.DS |
| EBS | Encryption enabled | CIS 2.2.x / NIST PR.DS |
| CloudTrail | Every trail enabled and multi-region | CIS 3.x / NIST DE.AE |
| `.tf` hygiene | No hardcoded secrets in `.tf` / `.tfvars` source | CIS 1.x / NIST PR.DS |

## Project docs

- [PRD](docs/PRD.md) — what it is and who it's for
- [Architecture](docs/ARCHITECTURE.md) — how the pieces fit
- [Task list](docs/TASKS.md) — the phased plan
- [ADRs](docs/adr/) — the decisions and why

## An honest note

Pagar is a learning and portfolio project. The guardrails cover common, high-impact
misconfigurations — they are **not** a complete security review, and passing them does not
mean an account is secure. This is **not security or legal advice**. Treat it as a starting
set of checks to adapt to your own environment.

## Licence

MIT — see [LICENSE](LICENSE).
