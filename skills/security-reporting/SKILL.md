---
name: security-reporting
description: Use when verified security-review results must be compiled into an initial audit report or a final mitigation-focused report without overstating evidence or severity.
compatibility: Forge security projects producing evidence-backed reports
metadata:
  owner: forge
  version: "1.0.0"
---

# Security Reporting

## Overview

Report what the evidence proves, distinguish vulnerability findings from quality observations, and preserve reproduction/provenance needed for independent review.

## Initial Report

Use [the initial report template](assets/initial-report-template.md). For each Critical/High/Medium/Low finding include root cause + impact title, description, impact, proof/concrete evidence, and recommended mitigation. Severity requires supported impact and likelihood.

Keep Informational/Non-Critical and Gas/Code-Quality observations separate from exploitable vulnerabilities.

## Final Report

Use [the mitigation report template](assets/final-mitigation-report-template.md) after `mitigation-review`. Focus on the original finding, patch/commit reviewed, retest evidence, and status: fixed, partially fixed, unresolved, regression introduced, or new issue introduced.

## Reporting Discipline

- Never convert static confidence into confirmation.
- Include exact scope/commit and unresolved coverage gaps.
- Keep reproduction concise but complete enough for an authorized reviewer to repeat.
- Do not imply that a clean report proves the protocol bug-free.
