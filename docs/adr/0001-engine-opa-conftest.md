# ADR 0001 — Policy engine: OPA / Rego via Conftest

- **Status:** Accepted
- **Date:** 2026-12-29

## Context
Pagar needs to enforce security rules on Terraform. Options included off-the-shelf
scanners (Checkov, tfsec/Trivy, Terrascan) that ship built-in rules, or authoring
policies in a general policy language.

## Decision
Author the policies in **Rego** and run them with **Conftest** (which embeds OPA).

The goal of the project is to *demonstrate policy-as-code*, not to operate a scanner.
Hand-written Rego means a reader can see exactly what is enforced and why, the rules are
unit-testable with `opa test`, and the same engine generalises to any JSON input (not
just Terraform). An off-the-shelf scanner would hide the logic behind a tool's rule IDs.

## Consequences
- **Good:** transparent, testable, versionable rules; one engine; strong portfolio signal.
- **Cost:** we re-implement checks that scanners already provide, and must keep the
  Rego correct ourselves (hence the review + test discipline).
- Not mutually exclusive: a team could run Pagar *and* a scanner.
