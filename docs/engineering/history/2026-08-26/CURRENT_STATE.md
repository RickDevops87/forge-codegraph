# Forge CodeGraph — Current State Inventory

**Phase:** 0 (inspect only)  
**Inventory date:** 2026-08-26  
**Repository:** `/home/makitu/forge-codegraph`  
**Authority:** Engineering handover directive v1.0  

This document records what exists in the repository as observed. No implementation code was modified during Phase 0.

---

## 1. Executive summary

Forge CodeGraph (module `forge_codegraph`) is a **local, deterministic enrichment and static-analysis engine** for Solidity/EVM security review. It:

1. Snapshots a source origin (Git / directory / archive / file / explorer export / standard-JSON).
2. **Requires** a pre-existing upstream CodeGraph SQLite database and Foundry/solc **build-info** artifacts.
3. Writes a separate Forge security sidecar SQLite database under `<workspace>/.sol-codegraph/graph/security.db`.
4. Runs compiler-AST analyzers that emit security relationships, coverage gaps, and **candidate findings** (hypotheses, not confirmed vulnerabilities).

It is **not** yet a complete protocol auditing system. It does **not** ingest a fresh Solidity repository into an authoritative structural graph without upstream CodeGraph. It has **no AI auditor**, **no bounded auditor query API**, and **no Red/Blue team streams**.

The historical upstream producer at `/home/makitu/codegraph` is **absent** (path does not exist). The unrelated stub at `/home/makitu/Real-Time/sol-codegraph` was not inspected for reuse and must remain untouched.

---

## 2. Repository layout

```text
forge-codegraph/
├── ARCHITECTURE.md, DEVELOPMENT.md, README.md, SECURITY-MODEL.md
├── pyproject.toml                    # package name still "sol-codegraph"
├── pyproject.toml.pre-rename.bak     # prior "forge-codegraph" metadata
├── docs/
│   ├── coverage-and-limitations.md
│   ├── evidence-provenance.md
│   ├── future-auditor-query-contract.md
│   ├── schema.md                     # documents schema v2; code is SCHEMA_VERSION=4
│   ├── qualification/                # USX + security-engine qualification notes
│   ├── superpowers/plans|specs/      # historical implementation plans
│   └── engineering/                  # Phase 0 deliverables (this directory)
├── src/
│   ├── forge_codegraph/              # sole Python package
│   ├── forge_codegraph.egg-info/     # stale install metadata (forge-codegraph CLI)
│   └── sol_codegraph.egg-info/       # install metadata matching current pyproject
└── tests/
    ├── fixtures/Fixture.sol + build-info.json
    ├── qualification/manifest.json   # 18 benchmark control cases
    ├── regressions/manifest.json     # 1 historical failure-mode case
    └── test_*.py                     # 72 collected tests
```

Git: branch `main`, remote none. Two commits exist (`07d1cf8` MVP, `8d85887` USX qualification). Working tree has extensive uncommitted modifications and untracked security-engine / qualification files.

---

## 3. Identity and naming (as-is)

| Identity surface | Expected (canonical) | Actual |
|---|---|---|
| Product / docs brand | Forge CodeGraph | Mixed: README title still `sol-codegraph`; ARCHITECTURE uses Forge CodeGraph |
| Repository directory | `forge-codegraph` | `forge-codegraph` |
| Python module | `forge_codegraph` | `forge_codegraph` |
| PyPI / project name | `forge-codegraph` | `sol-codegraph` in `pyproject.toml` |
| Console script | `forge-codegraph` | `sol-codegraph` |
| Workspace sidecar | `.forge-codegraph/` | `.sol-codegraph/` |
| Upstream structural DB | (to be internalized) | External `.codegraph/codegraph.db` |
| `__version__` in source | — | Source text `0.2.0`; stale `__pycache__` can report `0.1.1` until pyc is rebuilt |
| Dual egg-info | single | Both `forge_codegraph.egg-info` and `sol_codegraph.egg-info` present under `src/` |

`pyproject.toml.pre-rename.bak` shows an earlier state with `name = "forge-codegraph"` and CLI `forge-codegraph`. Current tree appears partially renamed **back** toward `sol-codegraph` for packaging/CLI/workspace while keeping the `forge_codegraph` module.

---

## 4. What is genuinely implemented

### 4.1 CLI (`forge_codegraph.cli`)

Commands: `init`, `ingest`, `analyze`, `audit` (alias of analyze), `status`, `coverage`.

Flags: `--target` / `--source` / `--workspace`, `--source-kind`, `--allow-dirty`, `--scope-path`, `--json`, ingest `--codegraph-db` + `--build-info`, `--dry-run`.

Prog name: `sol-codegraph`.

### 4.2 Service orchestration (`service.py`, ~1600 lines)

`ForgeCodeGraph` owns:

- Workspace / sidecar path resolution
- Snapshot capture coordination
- Ingest: CodeGraph import + compiler build-info load + crosswalks + security node materialization from compiler facts
- Analyze: freshness checks + analyzer pipeline + persistence of edges/evidence/gaps/findings
- Status and coverage reporting against the active completed snapshot/scope

### 4.3 Snapshot system (`snapshot.py`)

Content-addressed `SourceSnapshot` for Git (clean or explicit dirty), directory, archive, single-file, explorer-export, standard-JSON. Scope allowlists. Excludes `.git`, `.sol-codegraph`, `.codegraph`, `out`, `cache`, `__pycache__`.

### 4.4 Database (`db.py`)

`SCHEMA_VERSION = 4`. Sidecar tables include engagements, snapshots, scopes, compilation units, analysis runs, mirrored CodeGraph entities, security nodes/edges, evidence, coverage gaps, **security_findings**, compiler/CodeGraph and ABI crosswalks, run mapping tables. Ordered migrations, transactions, stable content-derived IDs, busy timeout, integrity checks.

### 4.5 Adapters

| Adapter | Role | Status |
|---|---|---|
| `adapters/codegraph.py` | Read-only import of upstream SQLite (copy boundary, `mode=ro`, `query_only`, schema validation) | Implemented; **depends on external producer** |
| `adapters/compiler.py` | Parse Foundry/solc build-info → contracts, AST members, ABI, storage layout, methodIdentifiers, remappings, gaps | Implemented; **does not invoke solc/forge** |

### 4.6 Domain registries (`domain.py`)

Controlled enums for node categories, relationships, evidence sources, confidence, validation. Many relationship/category values are **declared for future use** and not emitted by current analyzers (see §6).

### 4.7 Analyzers (deterministic AST)

| Analyzer | Emits |
|---|---|
| `entrypoint` | Classification + informational findings for payable/mutating entrypoints |
| `state_access` | `reads_state`, `writes_state` (+ gaps) |
| `authorization` | `guarded_by`, `requires_role` (narrow owner/admin/role heuristics) |
| `external_call` | `external_call`, `delegatecalls_to`; value-bearing calls → candidate findings; gaps for unresolved / internal-library hops |
| `ported` | Heuristic detectors: missing-access-control, external-call-order, share-manipulation, missing-min-shares, reward-insolvency |
| `analysis` | Orchestrates all of the above; attaches compiler-context gaps; qualifies high/critical findings |

Pipeline version: `forge-security-analysis/1.2.0`.

### 4.8 Full-audit / qualification scaffolding

- `audit.py`: `run_full_audit` — all severities; surfaces unimplemented benchmark detectors as gaps
- `detector_registry.py`: 15 benchmark detector IDs; 5 marked implemented via `PORTED_DETECTOR_IDS`
- `qualification.py`: TP/FP/FN/unsupported metrics + promotion gate helper
- `compiler_context.py`: version/features/evidence state; fails closed on unknown/ambiguous
- `vulnerability_reference.py`: static reference lookup for finding examples

### 4.9 Evidence / provenance discipline (partially realized)

Every persisted security edge carries evidence source, confidence, validation status, analyzer version, location, snapshot/scope/compilation-unit linkage. Analyzers do not auto-confirm vulnerabilities. Coverage gaps are first-class.

### 4.10 Tests and fixtures

- **72 tests collected; 72 passed** (2026-08-26, `.venv/bin/pytest`, ~25s)
- Ruff: all checks passed; mypy: no issues on 24 source files
- Fixture: single `Fixture.sol` + synthetic CodeGraph DB + compact AST build-info
- Qualification corpus: 18 cases in `tests/qualification/manifest.json` (many detectors unsupported)
- Historical regressions: 1 compiler-context failure-mode case

---

## 5. What currently works (empirically)

Against the **in-repo fixture pipeline** (synthetic `.codegraph` DB + committed build-info):

- Init / migrate / sidecar creation
- Ingest of fixture CodeGraph + build-info
- Compiler/CodeGraph and ABI crosswalks
- Analyze producing relationships, gaps, and security candidates
- Status / coverage
- Snapshot dirty-rejection and `--allow-dirty`
- Source vs workspace separation
- Run lifecycle (running/completed/failed/superseded)
- Migrations from older schemas
- Compiler-context unknown → explicit gap
- Ported detector unit behavior on constructed ASTs
- CLI dry-run smoke

Against a **real repository (USX)** historically documented in `docs/qualification/2026-07-30-usx.md`:

- Ingest/analyze performance after transaction fix (documented ~10s / ~4s on that corpus)
- Classification fixes for array builtins / namespaced storage external calls
- Qualification explicitly **not** cleared for live bounty claims; later docs extend that caution to full security-engine qualification

---

## 6. What fails / cannot do today

| Capability | Status |
|---|---|
| Fresh Solidity repo → authoritative structural graph **without** upstream CodeGraph | **Not implemented** |
| Invoke solc / forge to produce build-info | **Not implemented** (consumes artifacts only) |
| Produce `.codegraph` index | **Not implemented**; `/home/makitu/codegraph` missing |
| Bounded auditor query API (`forge_graph_*`) | **Documented only** |
| AI auditor / LLM integration | **Absent by design so far** |
| Red Team / Blue Team isolated streams | **Absent** |
| Correlation / validation pipeline | **Absent** |
| Audit coverage ledger (UNSEEN…VALIDATED per contract/function/category) | **Absent** (only run-level coverage gaps + audit completeness helper) |
| Emit `transfers_native`, `transfers_token`, `upgrades_to`, oracle/bridge/frontend edges | **Enum only**; not produced by analyzers |
| Complete transitive internal/library effect propagation | Documented gap; emits review gaps |
| Token balance / accounting propagation | Documented gap |
| Full proxy/initializer/storage-layout comparison | Documented gap |
| Malformed Solidity / missing compiler **as product negative-path suite for fresh ingest** | N/A until Phase 2 ingestion exists; compiler adapter does fail on malformed build-info |

---

## 7. Documented vs implemented mismatches

1. **README / DEVELOPMENT** still describe the product as enrichment-only and discourage vulnerability detection; code now includes detectors, findings table, full-audit doctrine, and qualification corpus.
2. **docs/schema.md** documents schema version **2**; code uses **`SCHEMA_VERSION = 4`** including `security_findings`.
3. **README** claims value-flow and upgrade edges; analyzers emit value as **metadata/findings** on external calls and do **not** emit `transfers_native` / `upgrades_to` relationships.
4. **ARCHITECTURE** still centers `/home/makitu/codegraph` as format reference / local producer; that path **does not exist**.
5. **docs/future-auditor-query-contract.md** correctly states queries are unimplemented; no code contradicts this.
6. Package identity docs/commands still say `sol-codegraph` / `.sol-codegraph` while module and some prose say Forge CodeGraph.

---

## 8. AI integration

**None.** SECURITY-MODEL and DEVELOPMENT explicitly forbid HTTP/LLM/MCP in the current foundation. No OpenAI/Anthropic/LangChain/CrewAI dependencies. `SecurityGraph.query` is an internal SQL helper for the service/tests — **not** a bounded AI-facing query engine.

---

## 9. Solidity / compiler / ingestion reality

```text
Required today:

  source tree  +  external codegraph.db  +  Foundry build-info JSON(s)
        │                    │                        │
        ▼                    ▼                        ▼
   SourceSnapshot     CodeGraphAdapter        CompilerArtifactAdapter
        └────────────────────┴────────────────────────┘
                             ▼
              .sol-codegraph/graph/security.db
```

There is **no** tree-sitter / solc-as-subprocess / Foundry orchestration inside this repository. Fresh-protocol operation therefore depends on historical or external CodeGraph caches plus independently generated compiler artifacts — exactly the dependency Phase 2 must eliminate or replace with first-party ingestion.

---

## 10. Test suite results (Phase 0)

```text
Command:  /home/makitu/forge-codegraph/.venv/bin/pytest
Result:   72 passed in ~25s
Exit:     0
Date:     2026-08-26

Also observed:
  ruff check src tests  → All checks passed
  mypy src              → Success: no issues found in 24 source files
```

Collected modules: `test_analyzer_hardening`, `test_cli`, `test_codegraph_provenance`, `test_compiler_context`, `test_compiler_provenance`, `test_detector_registry`, `test_full_audit`, `test_historical_regressions`, `test_migrations`, `test_mvp` (20), `test_ported_detectors`, `test_qualification_corpus`, `test_qualification_metrics`, `test_run_lifecycle`, `test_snapshot` (11), `test_source_workspace`, `test_version_aware_analysis`.

A green suite proves the **fixture-driven enrichment + analyzer path**. It does **not** prove fresh-repository ingestion, multi-contract protocol graphs, or AI audit loops.

---

## 11. Reuse assessment (sound / partial / obsolete / missing)

| Component | Assessment |
|---|---|
| Snapshot / scope / run lifecycle | Sound and reusable |
| Sidecar schema + migrations + evidence tables | Sound foundation; needs Phase 3 node/relationship expansion |
| Compiler build-info adapter | Sound and reusable for Phase 2–4 (artifact consumer) |
| CodeGraph adapter | Sound **as a read adapter**; the **dependency on external CodeGraph producer** is obsolete for the frozen architecture |
| Entrypoint / state / auth / external-call analyzers | Partially correct; reusable with tests; incomplete vs Phase 4 relationship set |
| Ported heuristic detectors | Partial / qualification-stage; not production-qualified |
| Domain relationship enum | Partially aspirational; prune or implement with provenance |
| Future query contract docs | Useful plan; not code |
| Dual identity (`sol-*` vs `forge-*`) | Legacy migration debt (Phase 1) |
| Stale `__pycache__` / dual egg-info | Housekeeping debt |
| `/home/makitu/Real-Time/sol-codegraph` | Out of scope; ignore |

---

## 12. Bottom line for Rick

The repository contains a **working, tested Forge security-graph enrichment MVP** with early security-candidate analysis, strong evidence/lifecycle discipline, and incomplete identity migration. The **architectural gate for Phase 2** is unmet: the system cannot yet accept an unseen Solidity repository and produce a fresh authoritative graph without historical CodeGraph infrastructure that no longer exists on this machine.
