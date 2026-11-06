# Forge CodeGraph — Phase 1 Identity Report

**Phase:** 1 — Canonical Identity  
**Date:** 2026-08-26  
**Repository:** `/home/makitu/forge-codegraph`  
**Authority:** Rick + Forge Primary AI Phase 1 Execution Directive  
**Status:** PHASE 1 READY FOR REVIEW  

---

## A. Changes made

| Identity surface | Before | After |
|---|---|---|
| Product / docs brand | Mixed (`sol-codegraph` / Forge CodeGraph) | `Forge CodeGraph` |
| Project name (`pyproject.toml`) | `sol-codegraph` | `forge-codegraph` |
| Console script | `sol-codegraph` | `forge-codegraph` |
| Python module | `forge_codegraph` (unchanged) | `forge_codegraph` |
| CLI `prog` / help | `sol-codegraph` / `.sol-codegraph` | `forge-codegraph` / `.forge-codegraph` |
| Workspace sidecar | `.sol-codegraph/` | `.forge-codegraph/` |
| Database path | `<workspace>/.sol-codegraph/graph/security.db` | `<workspace>/.forge-codegraph/graph/security.db` |
| Snapshot exclusions | `.sol-codegraph` | `.forge-codegraph` |
| Temp readonly prefix | `sol-codegraph-readonly-` | `forge-codegraph-readonly-` |
| `.gitignore` | `.sol-codegraph/` only | `.forge-codegraph/` added; `.sol-codegraph/` retained as safety exclusion |
| Installed package metadata | conflicting `sol-codegraph` + stale `forge-codegraph` | single `forge-codegraph` editable install |
| Legacy CLI alias | accidental primary `sol-codegraph` | **not retained**; canonical CLI only |

Version left at `0.2.0` (unchanged). No Phase 2+ architecture was implemented or altered.

---

## B. Files changed (Phase 1 relevant)

### Implementation

- `pyproject.toml` — project name + console script
- `src/forge_codegraph/cli.py` — prog name + workspace help text
- `src/forge_codegraph/service.py` — sidecar DB path
- `src/forge_codegraph/snapshot.py` — exclusion parts + git pathspec
- `src/forge_codegraph/adapters/codegraph.py` — temp directory prefix
- `.gitignore` — add `.forge-codegraph/`

### Active documentation

- `README.md`
- `ARCHITECTURE.md`
- `SECURITY-MODEL.md`
- `docs/coverage-and-limitations.md`
- `docs/future-auditor-query-contract.md`

`DEVELOPMENT.md` and `docs/evidence-provenance.md` already used Forge CodeGraph identity; no Phase 1 identity edits required.

### Tests

- `tests/conftest.py`
- `tests/test_cli.py`
- `tests/test_source_workspace.py`
- `tests/test_snapshot.py`
- `tests/test_mvp.py`

### Generated / install state (regenerated, not hand-edited)

- Removed stale `src/sol_codegraph.egg-info/`
- Regenerated `src/forge_codegraph.egg-info/` via `pip install -e '.[dev]'`
- Uninstalled `sol-codegraph` from `.venv`; installed `forge-codegraph`
- Cleared `__pycache__` under `src` / `tests` before verification

### Files removed

- `src/sol_codegraph.egg-info/` (stale conflicting metadata)
- Prior conflicting egg-info state under `src/forge_codegraph.egg-info/` (regenerated)

### This report

- `docs/engineering/PHASE_1_IDENTITY_REPORT.md` (created)

---

## C. Legacy references remaining

Every remaining occurrence of `sol-codegraph`, `.sol-codegraph`, or `sol_codegraph` after Phase 1:

### Intentionally retained (safety / historical)

| Location | Classification | Why retained |
|---|---|---|
| `.gitignore` line `.sol-codegraph/` | intentionally retained safety exclusion | Prevents accidental commit of leftover local legacy sidecars. Canonical write path is `.forge-codegraph/`. Active code no longer uses `.sol-codegraph`. |
| `docs/engineering/CURRENT_STATE.md` | historical | Phase 0 inventory of pre-Phase-1 state |
| `docs/engineering/DEPENDENCY_MAP.md` | historical | Phase 0 dependency map of pre-Phase-1 state |
| `docs/engineering/ARCHITECTURE_GAPS.md` | historical | Phase 0 gap analysis identifying identity work |
| `docs/superpowers/plans/2026-07-29-forge-codegraph-implementation.md` | historical | Historical implementation plan |
| `docs/superpowers/plans/2026-07-30-forge-codegraph-hardening.md` | historical | Historical hardening plan |
| External path mentions of `/home/makitu/Real-Time/sol-codegraph` inside Phase 0 docs | historical / out-of-scope pointer | Must remain untouched; not a dependency |
| `pyproject.toml.pre-rename.bak` | historical backup artifact | Pre-existing backup showing earlier forge-codegraph metadata; not active packaging |

### Active code / tests / packaging

| Surface | Remaining defect? |
|---|---|
| `src/` | **None** — no `sol-codegraph` / `.sol-codegraph` / `sol_codegraph` |
| `tests/` | **None** |
| `pyproject.toml` | **None** |
| Active product docs listed in §B | **None** |
| Installed distribution | **None** — `pip show sol-codegraph` → not found; only `forge-codegraph` |

### Compatibility

No permanent `sol-codegraph` CLI alias was introduced. None was required by the implementation.

---

## D. Verification

Commands executed from `/home/makitu/forge-codegraph`.

### 1. Pytest

```bash
.venv/bin/pytest
```

**Result:** `72 passed in 23.86s` (exit 0)

### 2. Ruff lint

```bash
.venv/bin/ruff check src tests
```

**Result:** `All checks passed!` (exit 0)

### 3. Ruff format check

```bash
.venv/bin/ruff format --check src tests
```

**Result:** exit 1 — **10 files would be reformatted**

These are **pre-existing formatting drifts** in files not modified for Phase 1 identity (e.g. `compiler.py`, `ported.py`, `audit.py`, `compiler_context.py`, `detector_registry.py`, `qualification.py`, and several tests). Phase 1 deliberately did **not** apply opportunistic reformatting outside identity scope.

### 4. mypy

```bash
.venv/bin/mypy src
```

**Result:** `Success: no issues found in 24 source files` (exit 0)

### 5. Package / install

```bash
.venv/bin/python -m pip uninstall -y sol-codegraph forge-codegraph
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/pip show forge-codegraph
.venv/bin/pip show sol-codegraph
```

**Result:**

- Installed: `forge-codegraph==0.2.0`
- Console script entry: `forge-codegraph = forge_codegraph.cli:main`
- `sol-codegraph` package: not found
- Egg-info under `src/`: only `forge_codegraph.egg-info/`
- Version unchanged: `0.2.0`

### 6. CLI

```bash
.venv/bin/forge-codegraph --help
```

**Result:** usage starts with `forge-codegraph`; help references `.forge-codegraph` workspace. `.venv/bin/sol-codegraph` does not exist.

### 7. Workspace path / DB creation

Verified via `ForgeCodeGraph(source=..., workspace=...).init()`:

- `db_path` = `<workspace>/.forge-codegraph/graph/security.db`
- Fresh init creates that path successfully

### 8. Snapshot exclusion

- `_EXCLUDED_PARTS` contains `.forge-codegraph`, not `.sol-codegraph`
- Git pathspec excludes `.forge-codegraph/**`
- Capture with a `.forge-codegraph` sidecar present: `dirty_digest is None`; no sidecar paths in snapshot files

### 9. Active code path search

```bash
rg -n 'sol-codegraph|\.sol-codegraph|sol_codegraph' src tests pyproject.toml README.md ARCHITECTURE.md SECURITY-MODEL.md DEVELOPMENT.md docs/coverage-and-limitations.md docs/future-auditor-query-contract.md docs/evidence-provenance.md .gitignore
```

**Result:** only `.gitignore` retains `.sol-codegraph/` as intentional safety exclusion.

### 10. Final repository identity search

Remaining matches are confined to:

- Phase 0 historical engineering docs
- Historical superpowers plans
- `.gitignore` safety exclusion
- (and external Real-Time path mentions inside historical Phase 0 docs)

No remaining active defect.

---

## E. Scope confirmation

Was any Phase 2+ architecture changed?

**No.**

Specifically not done in Phase 1:

- No fresh Solidity repository ingestion pipeline
- No Foundry/solc invocation as ingestion
- No `CodeGraphAdapter` replacement
- No resurrection of `/home/makitu/codegraph`
- No use of `Real-Time/sol-codegraph`
- No graph schema redesign
- No new security relationships
- No bounded query engine
- No AI auditor / LLM dependencies
- No Red/Blue team streams
- No unilateral resolution of Phase 0 architectural questions

---

## F. Phase recommendation

**PHASE 1 READY FOR REVIEW**

Canonical Forge CodeGraph identity is consistently implemented across packaging, CLI, workspace paths, active docs, tests, and install metadata; verified by pytest, ruff check, mypy, install, CLI, workspace, and identity search evidence.

---

## Known limitations (Phase 1)

- `ruff format --check` still fails on pre-existing unrelated formatting drift (not introduced by identity changes; not reformatted to avoid scope expansion).
- Historical Phase 0 docs still describe pre-Phase-1 identity by design.
- `.sol-codegraph/` remains in `.gitignore` only as a leftover-safety exclusion; runtime no longer uses it.

## Unresolved questions

None introduced by Phase 1. Prior Phase 0 architectural questions remain for Rick + Forge Primary AI.

## Architectural concerns

None for Phase 1. Identity cleanup did not require architectural reconsideration.

## Next phase proposed

Phase 2 — Fresh Solidity repository ingestion (only after Rick’s explicit authorization).

---

## 2026-09-03 requalification

The active identity surfaces were rechecked during the factual-graph foundation
work. `pyproject.toml`, the installed console entry point, CLI `prog`, and the
writable sidecar all use `forge-codegraph` / `forge_codegraph` /
`.forge-codegraph`. The only active legacy spelling remains the intentional
`.sol-codegraph/` safety exclusion in `.gitignore`; it is not a runtime path or
CLI alias.

---

**STOPPED — AWAITING RICK'S REVIEW AND AUTHORIZATION.**
