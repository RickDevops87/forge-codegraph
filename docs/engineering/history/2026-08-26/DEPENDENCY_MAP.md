# Forge CodeGraph — Dependency Map

**Phase:** 0 (inspect only)  
**Inventory date:** 2026-08-26  
**Repository:** `/home/makitu/forge-codegraph`

Maps runtime, build, documentation, and historical dependencies. No implementation was modified.

---

## 1. Declared Python package dependencies

From `pyproject.toml`:

| Kind | Package | Notes |
|---|---|---|
| Runtime | *(none)* | stdlib only: `sqlite3`, `argparse`, `json`, `hashlib`, `subprocess`, `pathlib`, `tempfile`, `dataclasses`, `enum`, `uuid`, `re`, `shutil`, `collections` |
| Dev optional | `pytest>=8.0` | test runner |
| Dev optional | `ruff>=0.5` | lint/format |
| Dev optional | `mypy>=1.10` | type check |
| Build | `setuptools>=68` | packaging |

**No** LangChain, CrewAI, OpenAI SDK, HTTP clients, ORMs, or graph libraries are declared or imported.

---

## 2. External / host tooling dependencies

| Tool | Required by | Present on inventory host? | How used |
|---|---|---|---|
| Python ≥ 3.12 | package | Yes (venv 3.12) | runtime |
| `git` | snapshot of Git sources; tests | Assumed available (tests use it) | identity / dirty detection |
| `forge` (Foundry CLI) | optional version stamp in analysis runs | Binary at `~/.foundry/bin/forge` (not on default PATH in Phase 0 shell) | `_run(["forge", "--version"])`; **not** used to compile |
| `solc` | not invoked by product | Present (`0.8.36`) | unused by code; build-info must be supplied externally |
| Upstream CodeGraph CLI / DB producer | **required for ingest** | `/home/makitu/codegraph` **missing** | produces `.codegraph/codegraph.db` consumed by adapter |
| Network / chain RPC | none | N/A | explicitly forbidden |

---

## 3. Input artifact dependencies (runtime contract)

```text
ingest --codegraph-db PATH --build-info PATH [--build-info PATH ...]
```

| Input | Producer | Consumer | Failure mode if absent |
|---|---|---|---|
| Source origin | user | `SourceSnapshot` | path resolve / dirty rejection |
| Writable workspace | user (default: source dir) | sidecar DB path | `UnsafeTarget` |
| Upstream CodeGraph SQLite | deleted historical `/home/makitu/codegraph` or equivalent | `CodeGraphAdapter` | ingest cannot run; schema mismatch → `IncompatibleCodeGraphSchema` |
| Foundry/solc build-info JSON | Foundry `forge build` / solc standard-json (external) | `CompilerArtifactAdapter` | `ArtifactError` |
| Optional scope paths | user | snapshot scope | defaults to whole tree (minus exclusions) |

The product **does not** generate either CodeGraph or build-info itself.

---

## 4. Output / workspace dependencies

| Path | Owner | Written by Forge? |
|---|---|---|
| `<workspace>/.sol-codegraph/graph/security.db` | Forge CodeGraph | Yes (only write target) |
| `.codegraph/**` | Upstream | No — read-only import of a copy |
| Source tree | User | No |
| `out/`, `cache/` | Compiler/Foundry (external) | No |

`.gitignore` excludes `.codegraph/`, `.sol-codegraph/`, `out/`, caches, `*.db`.

---

## 5. Internal module dependency graph

```text
cli.py
  └── service.ForgeCodeGraph
        ├── snapshot.SourceSnapshot
        ├── adapters.codegraph.CodeGraphAdapter
        ├── adapters.compiler.CompilerArtifactAdapter
        │     └── compiler_context.CompilerContext
        ├── analyzers.analyze_contract / materialize_entrypoints
        │     ├── analyzers.state_access
        │     ├── analyzers.authorization
        │     ├── analyzers.external_call
        │     │     └── vulnerability_reference
        │     ├── analyzers.ported
        │     ├── analyzers.entrypoint
        │     ├── analyzers.version
        │     └── analyzers.buckets (Finding / AnalysisResult)
        ├── audit.run_full_audit (library API; CLI analyze uses service path)
        │     └── detector_registry
        └── db.SecurityGraph
              └── domain enums + RelationshipFact / Finding persistence
```

`qualification.py` is used by tests/metrics helpers; not on the CLI critical path.

`SecurityGraph.query` is an internal SQL escape hatch used by `service` and tests — not a public auditor API.

---

## 6. Upstream CodeGraph schema contract

`CodeGraphAdapter.REQUIRED` expects tables/columns:

| Table | Required columns |
|---|---|
| `schema_versions` | `version` |
| `nodes` | id, kind, name, qualified_name, file_path, language, start/end line/column, signature |
| `edges` | source, target, kind, line, col, provenance, metadata |
| `files` | path, content_hash, language, node_count, errors |
| `unresolved_refs` | from_node_id, reference_name, reference_kind, file_path, line, col, status |

Tests synthesize a minimal schema-compatible SQLite fixture. Production ingest historically used a large USX CodeGraph DB (~199 MB) produced outside this repo.

**Dependency status:** hard runtime dependency on an external artifact format whose **canonical producer is gone** from this host.

---

## 7. Documentation and plan dependencies

| Document | Depends on / assumes |
|---|---|
| README, ARCHITECTURE | `/home/makitu/codegraph` as format reference; `.sol-codegraph` sidecar |
| docs/schema.md | schema v2 (stale vs code v4) |
| docs/future-auditor-query-contract.md | future Auditor Plugin / dual-graph queries |
| docs/qualification/2026-07-30-usx.md | disposable USX clone + local CodeGraph + build-info |
| docs/qualification/2026-08-21-security-engine-qualification.md | Audit Copilot benchmark fixtures path (external) |
| tests/qualification/manifest.json | `source` path under `/home/makitu/ForgeW3s_Workspace/repos/audit-copilot/...` (external; not required for unit pass of metrics helpers) |
| Real-Time/sol-codegraph | **Must not** be treated as a dependency |

---

## 8. Install / identity dependency tangle

| Artifact | Claims |
|---|---|
| `pyproject.toml` | project `sol-codegraph`, script `sol-codegraph` |
| `pyproject.toml.pre-rename.bak` | project `forge-codegraph`, script `forge-codegraph` |
| Editable install in `.venv` | both `sol-codegraph` and `forge-codegraph` metadata visible |
| `src/sol_codegraph.egg-info` | CLI `sol-codegraph` |
| `src/forge_codegraph.egg-info` | CLI `forge-codegraph` (stale SOURCES list vs current tree) |
| Import path | always `forge_codegraph` |

Phase 1 must unwind this deliberately without blind global replace.

---

## 9. Dependency risks for frozen architecture

1. **Blocking:** fresh ingestion requires replacing the missing CodeGraph producer or making compiler AST + first-party parsing authoritative for structural facts.
2. **Operational:** build-info still required; without Foundry orchestration, users must supply artifacts.
3. **Qualification:** corpus references external Audit Copilot fixture trees; repository tests do not need them for the green suite, but detector promotion does.
4. **Identity:** dual packaging metadata risks wrong CLI name after reinstall.
5. **Cache:** stale `__pycache__` can disagree with source `__version__`.

---

## 10. What can be reused without resurrecting deleted upstream

Safe to keep and evolve inside Forge CodeGraph:

- Compiler artifact adapter and compiler context
- Sidecar DB, evidence model, run lifecycle, snapshots
- Existing Solidity/EVM analyzers (as consumers of compiler AST)
- Test fixtures pattern (expand for Phase 2–4)

Must **not** treat as required forever:

- Presence of `/home/makitu/codegraph`
- Historical `.codegraph` caches as production foundation
- `Real-Time/sol-codegraph`

Candidate for deliberate Phase 2 redesign (await authorization):

- Whether `CodeGraphAdapter` remains a compatibility importer, becomes optional, or is replaced by first-party structural ingestion that still preserves provenance
