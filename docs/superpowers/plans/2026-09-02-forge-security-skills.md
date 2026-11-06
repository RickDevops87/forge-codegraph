# Forge Security Skills Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a standards-compliant, progressively disclosed, executable Forge security-review skills package in the root of `forge-codegraph`.

**Architecture:** Add six root-level skills under `skills/`. `security-review` orchestrates the lifecycle; specialist skills own mapping, vulnerability identification, verification, reporting, and mitigation review. Deterministic Python helpers enforce review-state, scope, reference-selection, and finding-evidence gates without changing the CodeGraph engine.

**Tech Stack:** Markdown/YAML frontmatter, Python 3.12 standard library, pytest, existing Ruff configuration.

**Spec:** `docs/superpowers/specs/2026-09-02-forge-security-skills-design.md`

## Global Constraints

- Do not modify CodeGraph engine behavior or trust boundaries.
- Do not add exploit execution, network calls, wallet access, or target-source mutation.
- Skills must live under project-root `skills/` and use standard `SKILL.md` frontmatter.
- Skill descriptions begin with `Use when` and describe triggers only.
- Heavy bug-family material lives in `references/`; scripts/assets load only when needed.
- Python security libraries are optional references, not `forge-codegraph` runtime dependencies.
- Existing dirty/untracked CodeGraph work must not be cleaned, overwritten, or staged by this feature.

---

### Task 1: Skill package contract tests

**Files:**
- Create: `tests/test_security_skills.py`

**Interfaces:**
- Consumes: project-root `skills/` package specified by the design.
- Produces: executable contract tests for discovery, metadata, links, scripts, and validators.

- [ ] Write tests requiring the six skill directories and matching `name` metadata.
- [ ] Require trigger-only descriptions beginning with `Use when`.
- [ ] Require all relative Markdown links from `SKILL.md` to resolve.
- [ ] Require helper scripts to answer `--help` with exit code 0.
- [ ] Test `scope_inventory.py` against a temporary Solidity project.
- [ ] Test valid and invalid review-state validation.
- [ ] Test context-driven reference selection.
- [ ] Test valid and invalid finding validation.
- [ ] Run `pytest tests/test_security_skills.py -q` and confirm RED because `skills/` is absent.

### Task 2: Orchestrator and mapping skills

**Files:**
- Create: `skills/security-review/SKILL.md`
- Create: `skills/security-review/references/review-lifecycle.md`
- Create: `skills/security-review/scripts/validate_review_state.py`
- Create: `skills/security-review/assets/review-state.example.json`
- Create: `skills/protocol-mapping/SKILL.md`
- Create: `skills/protocol-mapping/references/scoping-checklist.md`
- Create: `skills/protocol-mapping/references/map-first-gate.md`
- Create: `skills/protocol-mapping/scripts/scope_inventory.py`

**Interfaces:**
- `validate_review_state.py STATE.json [--phase vulnerability-identification]` returns 0 only when required mapping fields exist and are non-empty.
- `scope_inventory.py PROJECT_ROOT` emits JSON to stdout without mutating the target.

- [ ] Implement minimal orchestrator instructions and explicit required sub-skills.
- [ ] Encode the three-phase review lifecycle and completion gates in references.
- [ ] Implement scope inventory using only Python standard library.
- [ ] Implement review-state validator with machine-readable errors.
- [ ] Run targeted tests and make them GREEN.

### Task 3: Vulnerability-identification skill and technique corpus

**Files:**
- Create: `skills/vulnerability-identification/SKILL.md`
- Create: `skills/vulnerability-identification/scripts/select_references.py`
- Create: `skills/vulnerability-identification/references/access-control.md`
- Create: `skills/vulnerability-identification/references/reentrancy-state-order-dos.md`
- Create: `skills/vulnerability-identification/references/math-accounting.md`
- Create: `skills/vulnerability-identification/references/token-integration.md`
- Create: `skills/vulnerability-identification/references/oracles-mev-governance.md`
- Create: `skills/vulnerability-identification/references/upgradeability-storage.md`
- Create: `skills/vulnerability-identification/references/signatures-bridges.md`
- Create: `skills/vulnerability-identification/references/evm-assembly.md`
- Create: `skills/vulnerability-identification/references/fuzz-invariants-formal.md`
- Create: `skills/vulnerability-identification/references/compiler-awareness.md`
- Create: `skills/vulnerability-identification/references/python-security-tooling.md`

**Interfaces:**
- `select_references.py CONTEXT.json` emits a JSON object containing selected relative reference paths and selection reasons.
- References teach hypotheses, review questions, evidence to collect, counterevidence, and suitable testing methods; they do not claim findings.

- [ ] Encode WHO / HOW MUCH / WHEN / WHERE as the primary review lens.
- [ ] Transform Cyfrin-derived techniques into operational review procedures rather than copied course prose.
- [ ] Implement deterministic context activation for ERC777, fee-on-transfer, rebasing, oracles, proxies, signatures, bridges, AMMs, governance, assembly, and compiler context.
- [ ] Document optional Python tooling: Web3.py, py-solc-x, Brownie, Wake, and solp; do not add them to runtime dependencies.
- [ ] Run targeted tests and make them GREEN.

### Task 4: Verification, reporting, and mitigation skills

**Files:**
- Create: `skills/finding-verification/SKILL.md`
- Create: `skills/finding-verification/references/proof-gates.md`
- Create: `skills/finding-verification/scripts/validate_finding.py`
- Create: `skills/security-reporting/SKILL.md`
- Create: `skills/security-reporting/assets/initial-report-template.md`
- Create: `skills/security-reporting/assets/final-mitigation-report-template.md`
- Create: `skills/mitigation-review/SKILL.md`
- Create: `skills/mitigation-review/references/mitigation-status.md`

**Interfaces:**
- `validate_finding.py FINDING.json` returns 0 only for evidence-complete confirmed/report-ready records and prints JSON validation output.
- Reporting templates keep vulnerability findings separate from informational/non-critical and gas/code-quality observations.

- [ ] Implement evidence and counterevidence gates.
- [ ] Require reproducible PoC when execution proof is necessary.
- [ ] Require impact before severity.
- [ ] Encode fixed/partial/unresolved/regression/new-issue mitigation statuses.
- [ ] Run targeted tests and make them GREEN.

### Task 5: Package validation and CodeGraph regression gate

**Files:**
- Modify only new skill/test/spec/plan files if corrections are required.

**Interfaces:**
- Produces: a validated root skill package with no CodeGraph engine modifications.

- [ ] Run `pytest tests/test_security_skills.py -q`.
- [ ] Run every helper script with `--help`.
- [ ] Run `ruff check tests/test_security_skills.py skills/*/scripts/*.py`.
- [ ] Run `git diff --check` on feature-owned files.
- [ ] Run the existing CodeGraph test suite and record the result without changing unrelated failures.
- [ ] Verify `git status --short` shows existing engine work plus only the intended new skill-layer files.
