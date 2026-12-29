# ADR 0004 — AWS only, for v1

- **Status:** Accepted
- **Date:** 2026-12-29

## Context
Cloud guardrails could target AWS, Azure, GCP or multiple providers. Each provider has a
different Terraform resource schema.

## Decision
Scope v1 to **AWS** only.

A single provider keeps the policy surface, the example stacks and the plan tooling
focused, and AWS is the environment the author works with. Multi-cloud is explicitly a
non-goal for v1.

## Consequences
- **Good:** depth over breadth; every policy is tested against real AWS plan JSON.
- **Cost:** not reusable for Azure/GCP as-is.
- The `pagar.*` package layout and the shared plan walker are provider-agnostic, so a
  future `pagar.azure.*` tree could be added without disturbing the AWS policies.
