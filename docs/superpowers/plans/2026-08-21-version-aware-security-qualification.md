# Version-Aware Security Qualification Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Make compiler context and historical security failures first-class CodeGraph qualification evidence before live bounty testing.

**Architecture:** Preserve existing snapshot/build-info/provenance boundaries; make compiler context explicit to analysis; qualify benchmark-derived detectors with positive/negative controls; record historical misses as regression evidence.

**Tech Stack:** Python 3.12, SQLite, Foundry build-info, solc AST, pytest, mypy, ruff.

**Spec:** docs/superpowers/specs/2026-08-21-version-aware-security-qualification.md

## Global Constraints

- Never treat a pragma range as an exact compiler version.
- Unknown/ambiguous context becomes an explicit coverage gap.
- Findings remain candidates until independently validated.
- Preserve existing uncommitted work.

---

# Forge CodeGraph Security Engine — 2026-08-21

## Decision

Implement choice B: preserve the proven snapshot, compiler, CodeGraph import,
provenance, lifecycle, and workspace boundaries while replacing the security
analysis layer with a typed evidence-first analysis pipeline.

## Completed in this hardening pass

- Added a single AnalysisResult contract for analyzer output.
- Added nalyze_contract() as the contract-level orchestration boundary.
- Reworked state analysis to cover assignments, compound assignments, unary
  updates, deletes, and modifier bodies with exact AST locations.
- Preserved authorization relationships and added role-requirement evidence.
- Reworked external-call analysis to preserve delegatecall evidence, ignore
  compiler-known internal/array operations, and retain unresolved targets as
  explicit coverage gaps.
- Added candidate findings tagged with the Forge 3 Buckets of Death.
- Added finding confidence and validation state; high/critical candidates are
  not treated as confirmed vulnerabilities.
- Added persistent security_findings storage and schema migration v2 -> v3.
- Added idempotent finding persistence to the analysis run lifecycle.
- Added tests covering finding persistence, bucket coverage, migrations,
  analyzer contracts, provenance, and idempotence.

## Next qualification stages

1. Build positive and negative vulnerability fixtures for WHO / HOW MUCH / WHEN.
2. Add explicit detector tests for false-positive controls.
3. Add path-sensitive WHEN analysis for state-after-call and reentrancy candidates.
4. Add value-flow analysis for balances, shares, fees, prices, and withdrawals.
5. Add cross-function and cross-contract reachability.
6. Run qualification against historical vulnerable contracts.
7. Run qualification against real production targets and record misses.
8. Only after evidence is reproducible, expose reports through Audit Copilot.

## Evidence doctrine

CodeGraph facts are observations. Analyzer findings are hypotheses/candidates.
Runtime evidence and reproducible tests are separate validation layers. The AI
layer may reason over evidence but must never upgrade an unsupported candidate
to a confirmed vulnerability merely from model confidence.
