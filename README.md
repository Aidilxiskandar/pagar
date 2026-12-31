# Pagar 🛡️

[![CI](https://github.com/Aidilxiskandar/pagar/actions/workflows/ci.yml/badge.svg)](https://github.com/Aidilxiskandar/pagar/actions/workflows/ci.yml)

**Policy-as-code guardrails for Terraform on AWS.** *Pagar* is Malay for "fence".

Pagar fails your CI build when Terraform would create an insecure AWS resource, such as a public
S3 bucket, SSH open to the world or an unencrypted database, **before anything is deployed.**

The rules are written by hand in Rego, the language of
[Open Policy Agent](https://www.openpolicyagent.org/), and run by
[Conftest](https://www.conftest.dev/). Pagar does not wrap an existing scanner, so you can read
exactly what is enforced and why.

## How it works

![Terraform code goes through two checks. Seven guardrails read the finished plan, and a secrets guardrail reads the raw .tf files. Either one can fail the build.](docs/how-it-works.svg)

- **Plan checks** read the output of `terraform plan`, where variables and modules are already
  resolved into real values.
- **The source scan** reads the raw `.tf` files. A plan cannot show whether a password was typed
  into the code or supplied safely, so secrets need their own check.

More detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Guardrails

| Resource | What must be true | CIS AWS v5.0.0 | NIST CSF 2.0 |
|----------|-------------------|----------------|--------------|
| S3 | All public access is blocked | 2.1.4 | PR.AA-05 |
| S3 | Encryption is configured and versioning is on | none | PR.DS-01 |
| Security group | SSH and RDP are not open to the internet | 5.3, 5.4 | PR.IR-01 |
| IAM | No policy allows every action on every resource, and `AdministratorAccess` is not attached | 1.15 | PR.AA-05 |
| RDS | Storage is encrypted and the database is not public | 2.2.1, 2.2.3 | PR.DS-01, PR.IR-01 |
| EBS | Every declared volume is encrypted | 5.1.1 | PR.DS-01 |
| CloudTrail | Every trail covers all regions and is logging | 3.1 | PR.PS-04 |
| `.tf` source | No passwords, keys or tokens in the code | none | PR.AA-01 |

Controls are cited by number only. [docs/CONTROL_MAPPING.md](docs/CONTROL_MAPPING.md) has the
sources, the newer CIS numbering and what the mapping does not claim.

A security setting that is left out counts as a failure. Terraform often shows a missing setting
as blank instead of `false`, so a rule that only looked for `false` would miss it.

## Try it

You need [`opa`](https://www.openpolicyagent.org/docs/latest/#running-opa),
[`conftest`](https://www.conftest.dev/install/) and `terraform`. You do not need an AWS account:
the examples plan offline with fake keys, and nothing is ever created.

```bash
# 1. Unit-test the policies
opa test policies/ lib/

# 2. Check the insecure example (this fails on purpose)
bash scripts/plan.sh examples/bad
conftest test examples/bad/plan.json --all-namespaces -p policies -p lib

# 3. Scan the same example for hardcoded secrets (also fails on purpose)
conftest test examples/bad/main.tf --parser hcl2 -n pagar.secrets.hardcoded -p policies -p lib
```

`examples/bad` holds one planted mistake per entry in its
[answer key](examples/bad/VIOLATIONS.md). `examples/good` is the secure version and passes
everything.

## Use it in your own repo

1. Copy `policies/` and `lib/` into a `pagar/` folder in your repo.
2. Install Conftest and Terraform in your CI job.
   [This repo's workflow](.github/workflows/ci.yml) shows pinned, checksum-verified installs.
3. Add these commands. Either one fails the build if it finds a violation.

```bash
# Plan checks
terraform init -input=false
terraform plan -input=false -out=tfplan
terraform show -json tfplan > plan.json
conftest test plan.json --all-namespaces -p pagar/policies -p pagar/lib

# Secrets scan
git ls-files -z '*.tf' '*.tfvars' |
  xargs -0 conftest test --parser hcl2 -n pagar.secrets.hardcoded -p pagar/policies -p pagar/lib
```

- Planning real infrastructure needs AWS credentials. Give CI a read-only role.
- `plan.json` can contain secrets in plain text. Do not commit it or upload it as a build artifact.
- To drop a guardrail, delete its policy file and its test. `control_numbers_test.rego` covers all
  of them, so remove the matching test there too.

## Who it's for

- **Security engineers:** the [policies](policies/), their tests and the
  [CI workflow](.github/workflows/ci.yml), which also fails if a guardrail stops catching its
  planted mistake.
- **SOC and blue teams:** the [answer key](examples/bad/VIOLATIONS.md), which pairs each
  misconfiguration with the rule that catches it.
- **GRC:** the [control mapping](docs/CONTROL_MAPPING.md) and the
  [decision records](docs/adr/).
- **Small teams without a security engineer:** a short set of checks to copy and adapt.

## Limitations

- **AWS only**, and only the resources in the table above.
- **Terraform only.** Pagar never looks at a live account, so it cannot see changes made by hand
  in the console.
- **Some things only warn.** An EC2 instance with no declared root disk, or an IAM policy that is
  unknown until apply, gives a warning because the plan cannot prove it either way.
- **The wrong file fails.** Plan checks stop with an error if the input is not a Terraform plan. The
  secrets scan has no such check, so make sure it is given your `.tf` files.
- **No trail is not a failure.** CloudTrail usually lives in its own stack, so a plan without one
  is not reported.
- **The secrets scan is basic.** It can miss a secret with an innocent name, and it does not read
  git history. Use a dedicated secret scanner as well.

Each policy file lists its own known limitations at the top.

## Project docs

- [Architecture](docs/ARCHITECTURE.md): how the pieces fit
- [Control mapping](docs/CONTROL_MAPPING.md): CIS and NIST numbers, with sources
- [Decision records](docs/adr/): the main choices and why
- [Product requirements](docs/PRD.md) and [task list](docs/TASKS.md)

## An honest note

Pagar is a learning and portfolio project. The guardrails cover common, high-impact mistakes. They
are **not** a complete security review, and passing them does not mean an account is secure or
compliant. This is **not security or legal advice**.

## Licence

MIT. See [LICENSE](LICENSE).
