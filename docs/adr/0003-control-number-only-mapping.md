# ADR 0003 — Map to controls by number only

- **Status:** Accepted
- **Date:** 2026-12-29

## Context
Each guardrail corresponds to controls in the CIS AWS Foundations Benchmark and NIST
CSF 2.0. Those documents are copyrighted (CIS Benchmarks are distributed under terms
that forbid redistribution; ISO/CIS prose is not freely reproducible).

## Decision
Reference controls **by identifier only** (e.g. "CIS 2.1.x", "NIST PR.DS"). Never copy
the benchmark's descriptive text into this repo. This mirrors the approach used in the
author's SME Compliance Toolkit.

## Consequences
- **Good:** gives auditors a traceable mapping without redistributing protected text.
- **Cost:** a reader must consult the official benchmark for the full wording.
- Exact control numbers are finalised in the Phase 3 mapping task; until then the policy
  headers and the README table carry approximate identifiers, clearly marked.
