# Security Review Lifecycle

## Phase 1 — Initial Review

1. Scoping and mapping: pin repository/commit, determine in/out of scope code, nSLOC/complexity, compiler/build context, roles, dependencies, assets, value flows, invariants, tests, known issues, and deployment assumptions.
2. Reconnaissance: read docs and code, run suitable tools, interact with safe local/fork environments, and form hypotheses.
3. Vulnerability identification: challenge assumptions with manual review, static analysis, fuzzing, invariants, differential/mutation testing, and other appropriate methods.
4. Reporting: report only evidence-supported findings; separate vulnerability severity from informational/gas observations.

## Phase 2 — Protocol Fixes

The protocol changes code, adds/retests tests, and documents mitigation commits. Changed code is unaudited until reviewed.

## Phase 3 — Mitigation Review

Re-map changed paths, rerun original proof, inspect bypasses/regressions, classify mitigation status, and produce a final mitigation-focused report.

## Completion Principles

Good documentation, a solid test suite, readable code, modern practices, clear communication, and an initial walkthrough improve review quality. They do not replace security review. One audit cannot guarantee bug-free code; every subsequent change creates new review surface.
