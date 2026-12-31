# Pagar — Architecture Overview

## Core idea
Terraform describes intended AWS resources. Conftest loads Rego policies and evaluates
a structured representation of that Terraform, emitting `deny` messages. Any `deny`
fails the build. `opa test` separately proves each policy is correct against tiny
fixtures.

## Input choice: `terraform plan` JSON (recommended) over parsed HCL
Conftest can read either parsed HCL or `terraform plan` JSON. **Use plan JSON** as the
primary input, for these reasons:
- **Resolved values.** Plan JSON expands variables, locals, defaults, and module
  composition into concrete resource attributes. Raw HCL leaves `var.x` and module
  calls unresolved, so policies would have to re-implement Terraform's evaluation —
  brittle and a DRY violation.
- **Stable schema.** `terraform show -json` produces a documented schema
  (`planned_values.root_module.resources[]` with `.type`, `.name`, `.values`), which
  is far easier and safer to write Rego against than HCL's AST.
- **Catches module-sourced misconfig.** A public bucket created via a third-party
  module still shows up resolved in the plan; HCL parsing of the root would miss it.

Trade-off recorded in ADR 0002: plan JSON requires `terraform init` + `terraform plan`
(network/provider access, possibly AWS creds for some plans) in CI, which is heavier
than static HCL parsing. For v1 we generate the plan against the example stacks only —
no real AWS account is touched, so no credentials are needed in CI.

HCL parsing stays available as a documented fallback for users who cannot run `plan`.

## Data flow
```
                    author writes
  policies/*.rego  ───────────────┐
                                   │ loaded by
  examples/bad/*.tf  ─┐            ▼
  examples/good/*.tf ─┤   terraform init && terraform plan -out=tfplan
                      │            │
                      │   terraform show -json tfplan > plan.json
                      │            │
                      └────────────┤ plan.json (resolved resources)
                                   ▼
                        conftest test plan.json
                                   │
                    ┌──────────────┴──────────────┐
                    ▼                              ▼
             deny[] non-empty              deny[] empty
             exit 1 — BUILD FAILS          exit 0 — BUILD PASSES
                 (bad stack)                  (good stack)
```

Separately, correctness of the policies themselves:
```
  policies/foo.rego + policies/foo_test.rego  ──  opa test policies/  ──  pass/fail + coverage
```
`opa test` runs against inline fixtures inside each `_test.rego` file (small JSON
objects shaped like plan resources), so it is fast and needs no Terraform at all.
Conftest validates end-to-end against real plan JSON; `opa test` validates each rule
in isolation. Both run in CI.

## Repo layout (group by feature)
```
pagar/
├── README.md                 # what it is, quickstart, mapping table, honest note
├── LICENSE
├── policies/                 # one concern per file
│   ├── plan_input.rego             # fails if the input is not a plan
│   ├── plan_input_test.rego
│   ├── s3_public_access.rego
│   ├── s3_public_access_test.rego
│   ├── s3_encryption.rego
│   ├── s3_encryption_test.rego
│   ├── security_group_ingress.rego
│   ├── security_group_ingress_test.rego
│   ├── iam_wildcard.rego
│   ├── iam_wildcard_test.rego
│   ├── iam_admin_attachment.rego
│   ├── iam_admin_attachment_test.rego
│   ├── rds_encryption.rego
│   ├── rds_encryption_test.rego
│   ├── ebs_encryption.rego
│   ├── ebs_encryption_test.rego
│   ├── cloudtrail_multiregion.rego
│   ├── cloudtrail_multiregion_test.rego
│   ├── no_hardcoded_secrets.rego
│   ├── no_hardcoded_secrets_test.rego
│   └── control_numbers_test.rego   # every message cites the right controls
├── lib/                      # shared Rego helpers
│   ├── pagar_plan.rego       # plan walker: finds resources in every module
│   └── pagar_plan_test.rego
├── examples/
│   ├── good/                 # passes every guardrail — the "right way" reference
│   │   └── main.tf
│   └── bad/                  # one planted violation per guardrail — the answer key
│       ├── main.tf
│       └── VIOLATIONS.md     # lists which line breaks which rule (documentation)
├── docs/
│   ├── PRD.md
│   ├── ARCHITECTURE.md
│   ├── CONTROL_MAPPING.md    # CIS / NIST numbers and their sources
│   ├── how-it-works.svg      # README diagram
│   ├── TASKS.md
│   └── adr/
│       ├── 0001-engine-opa-conftest.md
│       ├── 0002-input-plan-json-vs-hcl.md
│       ├── 0003-control-number-only-mapping.md
│       └── 0004-aws-only-v1-scope.md
├── scripts/
│   └── plan.sh               # init + plan + show -json for a given example dir
└── .github/
    └── workflows/
        └── ci.yml            # runs opa test + conftest test on push and PR
```
Notes on layout:
- `lib/` holds only helpers with more than one real caller. Everything else stays in its
  policy file (YAGNI; no speculative abstraction).
- Rego test files live beside their policy (co-location), one `_test.rego` per policy.
- Each policy file stays well under the 800-line ceiling; most are tens of lines.

## Policy conventions
- Package per concern, e.g. `package pagar.s3.public_access`.
- Rules emit `deny` with a clear, actionable message that names the resource and the
  control number, e.g. `"S3 bucket <name> allows public access (CIS 2.1.4 / NIST PR.AA-05)"`.
- Keep rules flat with early-exit helper rules instead of deep nesting (>4 levels).
- Comprehensive handling of absent attributes: a missing `server_side_encryption`
  block must be treated as "not encrypted" (fail closed), not skipped.
- Written in Rego v1 syntax, which is the default on OPA 1.x — no `import rego.v1` is
  needed: `deny contains msg if { ... }`, `some x in ...`.

## CI pipeline (.github/workflows/ci.yml)
On every push and PR to `main`:
1. Checkout.
2. Setup: install pinned `opa` and `conftest`, setup Terraform.
3. `opa test policies/ lib/ --coverage --threshold 80` — fails if any test fails or
   coverage drops below 80%.
4. For `examples/good/`: `scripts/plan.sh` → `conftest test plan.json` — expect pass.
5. For `examples/bad/`: `scripts/plan.sh` → `conftest test plan.json` — expect fail,
   so the step asserts the exact number of violations. This proves
   the guardrails actually bite; a bad stack that silently passes is a test failure.
6. Secrets scan of the raw `.tf` source of both examples: none in good, exactly one in bad.
7. (Later phase) Build the static HTML report and publish as an artifact / Pages.

Version pinning of `opa`, `conftest`, and Terraform is explicit (no floating latest)
so CI is reproducible.

## Optional HTML report (later phase)
A single static page in **blue and green** (two distinct colours, not blended) that
renders the guardrail list, each control-number mapping, and a pass/fail summary from a
conftest JSON output (`conftest test --output json`). Static only — no backend, no live
AWS. Nice-to-have for the portfolio, not required for v1 success criteria.

## ADRs to record
- **0001 — Engine: OPA/Rego via Conftest.** Author policies in Rego to demonstrate
  policy-as-code, rather than wrapping an off-the-shelf scanner.
- **0002 — Input: `terraform plan` JSON over parsed HCL.** Resolved values, stable
  documented schema, catches module-sourced misconfig; cost is running `plan` in CI.
- **0003 — Control-number-only mapping.** Map to CIS AWS Foundations / NIST CSF 2.0 by
  control number only; copy no benchmark/standard prose (mirrors the SME toolkit; avoids
  copyright issues).
- **0004 — AWS-only v1 scope.** Single provider keeps the policy surface and plan
  tooling focused; multi-cloud is explicitly out of scope for v1.
