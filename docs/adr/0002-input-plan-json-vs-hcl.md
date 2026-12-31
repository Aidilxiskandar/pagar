# ADR 0002 — Policy input: `terraform plan` JSON, not parsed HCL

- **Status:** Accepted
- **Date:** 2026-12-29

## Context
Conftest can evaluate either parsed HCL or the JSON from `terraform show -json`.

## Decision
Evaluate the **`terraform plan` JSON**.

- Plan JSON resolves variables, locals, defaults and module composition into concrete
  values; raw HCL leaves `var.x` and module calls unresolved, forcing policies to
  re-implement Terraform's evaluation.
- It has a documented, stable schema (`planned_values...resources[]`, `resource_changes[]`,
  `configuration`), which is safer to write Rego against than HCL's AST.
- Misconfiguration created inside a module still appears, resolved, in the plan.

## Consequences
- **Good:** accurate, module-aware, resilient to indirection.
- **Cost:** CI must run `terraform init` + `plan`. For Pagar's examples this is done
  offline against local stacks, so no AWS credentials are needed.
- Some values are *unknown at plan time* and are omitted from `planned_values`; policies
  must decide how to treat absent attributes (Pagar fails closed where it can; see the
  per-policy "Known limitations").
- **Exception:** the hardcoded-secrets guardrail reads raw `.tf` source. A plan holds resolved
  values, so it cannot tell a typed-in secret from one supplied safely at run time.
- HCL parsing remains a documented fallback for users who cannot run `plan`.
