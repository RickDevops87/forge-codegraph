---
name: security-review
description: Use when starting, continuing, or completing an end-to-end smart-contract or protocol security review that needs phase gates and specialist skill selection.
compatibility: Forge security projects and agent runtimes supporting project-root skills
metadata:
  owner: forge
  version: "1.0.0"
---

# Security Review

## Overview

Run a security review as a gated investigation, not as a scanner pass. Preserve scope, provenance, counterevidence, and uncertainty from initial mapping through mitigation review.

## When to Use

Use for full protocol reviews, focused contract audits, or structured bounty investigations that need a repeatable review lifecycle. Do not use this skill to claim that CodeGraph evidence alone proves a vulnerability.

## Review Contract

1. Establish exact repository, commit, scope, compiler/build context, roles, dependencies, invariants, and known issues. **REQUIRED SUB-SKILL:** Use `protocol-mapping`.
2. Perform reconnaissance and candidate generation. **REQUIRED SUB-SKILL:** Use `vulnerability-identification`.
3. Challenge every candidate with source reachability, counterevidence, and reproducible proof. **REQUIRED SUB-SKILL:** Use `finding-verification`.
4. Produce an initial report only from evidence-supported results. **REQUIRED SUB-SKILL:** Use `security-reporting`.
5. When fixes arrive, retest the changed code and original exploit path. **REQUIRED SUB-SKILL:** Use `mitigation-review`.

Read [review lifecycle](references/review-lifecycle.md) when the current phase or completion gate is unclear.

Before vulnerability identification, validate the review state:

```bash
python skills/security-review/scripts/validate_review_state.py review-state.json
```

Use [the example review state](assets/review-state.example.json) as a shape reference, not as target data.

## Hard Gates

- **Pre-audit calibration gate:** confirm the offline `docs.soliditylang.org` PDF and once-per-model 3-repo CodeHawks calibration scorecard (`forge-codegraph calibrate status --calibration-dir <dir> --model-id <model>`) before touching customer code.
- **Stage 1 build & test gate:** verify Foundry or Hardhat compiles and passes tests (`forge-codegraph preflight`) before snapshotting (`fresh-ingest --require-preflight`).
- **Stage 2 & 3 coverage gates:** run CodeGraph (`analyze` + `export-report`) and mandatory live embedded assessment (`embedded-assess --model <model-id>`, customer-selectable with `embeddinggemma` as tested default; confirm `is_live_embedding: true` and model digest in receipt).
- **Stage 4 dual-pass + human gate:** run independent Pass 1 (`workflow record-pass1`), synthesize Pass 2 (`workflow build-pass2-bundle`), execute PoCs/mitigations in isolated copies (`workflow run-poc`, `workflow verify-mitigation`), and require human adjudication (`workflow adjudicate`).
- Mapping precedes vulnerability judgment.
- Tools produce evidence and hypotheses, not automatic findings.
- Confirmed findings require concrete proof appropriate to the claim.
- Severity follows demonstrated impact and supported likelihood.
- A completed audit is not a guarantee that code is bug-free; security continues after code changes and deployment.
