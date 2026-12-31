# Pagar — Phased Task List

Weekend-sized. Each phase is independently mergeable and leaves `main` green.

## Phase 1 — Walking skeleton (CI green end-to-end)
Goal: one or two guardrails proven from Terraform to red/green CI. Everything wired,
nothing broad.
1. **Init repo** — public, single `main`, noreply email, `LICENSE`, `.gitignore`
   (ignore `.terraform/`, `*.tfplan`, `plan.json`). Risk: Low.
2. **First policy: S3 public access** (`policies/s3_public_access.rego`) — deny if a
   bucket / public-access-block allows public access; fail-closed on missing block.
   Risk: Medium (getting the plan-JSON shape right the first time).
3. **Unit test for it** (`policies/s3_public_access_test.rego`) — one failing fixture,
   one passing fixture; run `opa test` RED→GREEN. Risk: Low.
4. **Second policy: security group ingress** (`policies/security_group_ingress.rego`
   + `_test.rego`) — deny 0.0.0.0/0 to 22 and 3389. Proves the pattern generalises.
   Risk: Low.
5. **Example stacks** — `examples/good/main.tf` passing both rules; `examples/bad/main.tf`
   with exactly two planted violations + `examples/bad/VIOLATIONS.md`. Risk: Low.
6. **`scripts/plan.sh`** — `terraform init && plan -out && show -json` for a dir. Risk: Low.
7. **CI** (`.github/workflows/ci.yml`) — `opa test --coverage` (>=80%), conftest pass on
   good, conftest expected-fail on bad. Risk: Medium (inverted-exit assertion for bad).
8. **Minimal README** — what it is, 2-command local quickstart, CI badge, honest note.
   Risk: Low.
Exit: CI green, two guardrails demonstrably bite, bad/good examples in place.

## Phase 2 — Complete the guardrail set
Add the remaining policies, each with its `_test.rego`, each adding one planted
violation to `examples/bad/` and staying clean in `examples/good/`:
9. S3 encryption + versioning (`s3_encryption.rego`).
10. IAM wildcard action+resource (`iam_wildcard.rego`).
11. RDS encrypted + not public (`rds_encryption.rego`).
12. EBS encryption (`ebs_encryption.rego`).
13. CloudTrail multi-region enabled (`cloudtrail_multiregion.rego`).
14. No hardcoded secrets / plaintext creds in `.tf` (`no_hardcoded_secrets.rego`) —
    this one inspects raw `.tf` source rather than plan JSON (decided per policy).
15. **Extract shared helpers into `lib/`** (done: `lib/pagar_plan.rego`) only if a helper now has a real second caller (DRY, but
    only once the second caller exists). Risk: Low–Medium.
Exit: all 8 guardrails pass tests, coverage still >=80%, examples updated, CI green.

## Phase 3 — Docs, mappings, ADRs (the portfolio surface)
16. Fill the **control-number mapping table** in README + PRD (CIS AWS Foundations /
    NIST CSF 2.0 numbers only, no prose).
17. Write the four **ADRs** (0001 engine, 0002 input, 0003 mapping, 0004 scope).
18. Flesh out README: audience framing (SOC/GRC/sec-eng), how to copy policies into
    another repo's CI, limitations, honest "not security/legal advice" note.
19. Polish `examples/bad/VIOLATIONS.md` into a readable answer key cross-linking each
    violation to its policy and control number.
Exit: a reader understands the whole project from docs/ without running it.

## Phase 4 — Optional polish
20. Static **HTML report** page in blue and green (two distinct colours), rendered from
    `conftest test --output json`; publish as CI artifact and/or GitHub Pages.
21. Add a few more fixtures to push coverage comfortably above 80% and cover edge cases
    (missing attributes, count/for_each-expanded resources).
22. Consider a `Makefile` or task runner for the 2-command quickstart.
Exit: nice-to-haves done; none block v1 success criteria.

## Standing rules applied throughout
- TDD per policy: write `_test.rego` RED, implement GREEN, refactor.
- One concern per policy file; files well under 800 lines; no deep nesting.
- Fail closed on missing/absent attributes.
- Commit style: conventional commits, noreply email, push to `main`.

## Decisions locked in (from the planner's open questions)
1. **8 rules** — S3 split into public-access + encryption/versioning.
2. **Secrets policy scans raw `.tf` source**, not plan JSON (the one input exception).
3. **Credential-free CI** — `terraform plan` runs only against local example stacks.
4. **CIS/NIST exact numbers** filled in Phase 3 (by number only, per ADR 0003).
5. **HTML report** is Phase 4, static, blue and green.
6. **Pinned** opa/conftest/Terraform versions in CI.
