# Forge CodeGraph Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden the existing MVP around source snapshots, scope, CodeGraph/compiler correlation, exact provenance, run lifecycle, migrations, and analyzer coverage without adding plugin, MCP, network, wallet, or vulnerability-detection behavior.

**Architecture:** Add immutable `SourceSnapshot` and `ScopeManifest` boundaries ahead of ingestion, then migrate the sidecar to schema v2 so every fact is owned by a snapshot, scope, compilation unit, and run. Keep upstream CodeGraph SQL isolated in its read-only adapter; preserve compiler authority and store correlation ambiguity instead of guessing.

**Tech Stack:** Python 3.12, stdlib SQLite/hashlib/tarfile/zipfile/subprocess, pytest, Ruff, mypy, existing src-layout package.

## Global Constraints

- Original CodeGraph and its SQLite main/WAL/SHM boundary remain read-only.
- Forge writes only `<workspace>/.sol-codegraph/graph/security.db`.
- Existing `--target` mode remains supported through the same snapshot abstraction.
- Dirty Git sources fail unless `--allow-dirty`; Git failures fail closed.
- Non-Git snapshots have `commit_hash = NULL`.
- No MCP, plugin integration, LLM, network, wallet, telemetry, exploitation, or benchmarking.
- Graph output remains provenance-bearing evidence, never a confirmed vulnerability.

---

### Task 1: Source snapshot and scope manifests

**Files:**
- Create: `src/forge_codegraph/snapshot.py`
- Create: `src/forge_codegraph/scope.py`
- Modify: `src/forge_codegraph/domain.py`
- Test: `tests/test_snapshot.py`

**Interfaces:**
- Produces: `SourceSnapshot.capture(source, source_kind, allow_dirty, scope)`.
- Produces: `ScopeManifest.from_paths(paths, metadata)`.
- Snapshot identity is the SHA-256 of canonical source, scope, compiler, and CodeGraph manifests.

- [x] Write failing tests for Git, directory, single-file, standard-json, null non-Git commit, dirty-state identity, dirty rejection, and Git failure.
- [x] Run the focused tests and verify expected failures.
- [x] Implement normalized paths, per-file hashes, canonical manifest hashing, staged/unstaged/untracked dirty digest, and fail-closed Git subprocess handling.
- [x] Run focused and existing tests.

### Task 2: Workspace decoupling and freshness

**Files:**
- Modify: `src/forge_codegraph/cli.py`
- Modify: `src/forge_codegraph/service.py`
- Test: `tests/test_snapshot.py`

**Interfaces:**
- `ForgeCodeGraph(source, workspace=None, source_kind="auto", allow_dirty=False, scope=None)`.
- Existing `ForgeCodeGraph(target)` and `--target` route through source=workspace=target.

- [x] Write failing CLI/service tests for separate source/workspace and changed source/commit rejection.
- [x] Run focused tests red.
- [x] Implement compatibility argument parsing, workspace-only writes, stored snapshot manifests, and full freshness recomputation before analysis.
- [x] Run focused and regression tests green.

### Task 3: Ordered schema v2 migrations and lifecycle ownership

**Files:**
- Create: `src/forge_codegraph/migrations.py`
- Modify: `src/forge_codegraph/db.py`
- Modify: `docs/schema.md`
- Test: `tests/test_migrations.py`

**Interfaces:**
- `MIGRATIONS: tuple[Migration, ...]`.
- `SecurityGraph.migrate()` applies each missing migration transactionally and runs `PRAGMA foreign_key_check` plus `PRAGMA integrity_check`.

- [x] Write a failing migration test starting from the checked-in v1 schema/data.
- [x] Run it red.
- [x] Implement ordered v1/v2 migrations, nullable non-Git commit ownership, snapshot/scope/compilation-unit tables, FK/index policy, `busy_timeout`, and integrity checks.
- [x] Verify v1 data survives and repeated migration is idempotent.

### Task 4: Persist complete CodeGraph evidence and crosswalk

**Files:**
- Modify: `src/forge_codegraph/adapters/codegraph.py`
- Modify: `src/forge_codegraph/service.py`
- Test: `tests/test_correlation.py`

**Interfaces:**
- Persist CodeGraph files, nodes, edges, metadata, provenance, unresolved refs, schema version, and boundary hashes.
- Persist crosswalk rows with `match_method`, evidence, confidence, validation, and ambiguity.

- [x] Write failing tests for persisted files/edges and resolved/ambiguous/unresolved mappings.
- [x] Run tests red.
- [x] Add bounded adapter iterators and deterministic crosswalk candidate matching by normalized path, symbol name/kind, and exact/overlapping locations.
- [x] Store every candidate when ambiguous and create coverage gaps rather than selecting silently.
- [x] Run focused and regression tests.

### Task 5: ABI identity, exact locations, and multi-build provenance

**Files:**
- Modify: `src/forge_codegraph/domain.py`
- Modify: `src/forge_codegraph/adapters/compiler.py`
- Modify: `src/forge_codegraph/service.py`
- Modify: `src/forge_codegraph/analyzers/common.py`
- Test: `tests/test_compiler_hardening.py`

**Interfaces:**
- Each contract/function carries `compilation_unit_id` and exact build-info hash.
- `CompilerBundle.location(source_path, src)` returns exact operation location from cached source bytes.
- ABI stable key uses canonical signature and compiler `methodIdentifiers`.

- [x] Write failing overload, operation-location, and two-build provenance tests.
- [x] Run tests red.
- [x] Implement canonical ABI signatures, selector import, compiler-function matching, cached line indexes, exact AST operation locations, per-unit settings/remappings/hashes, and duplicate compilation conflicts.
- [x] Run focused and regression tests.

### Task 6: Run lifecycle and active scoped reporting

**Files:**
- Modify: `src/forge_codegraph/db.py`
- Modify: `src/forge_codegraph/service.py`
- Modify: `src/forge_codegraph/cli.py`
- Test: `tests/test_run_scope.py`

**Interfaces:**
- Runs transition `running -> completed|failed|superseded`.
- Status/coverage default to latest completed run for active snapshot and scope.

- [x] Write failing tests for failed-run recording and active-run/scope filtering.
- [x] Run tests red.
- [x] Implement bounded error summaries, completion timestamps, supersession, in-scope flags, and filtered reporting.
- [x] Run focused and regression tests.

### Task 7: Required analyzer corrections and explicit gaps

**Files:**
- Modify: `src/forge_codegraph/adapters/compiler.py`
- Modify: `src/forge_codegraph/analyzers/state_access.py`
- Modify: `src/forge_codegraph/analyzers/authorization.py`
- Modify: `src/forge_codegraph/analyzers/external_call.py`
- Test: `tests/test_analyzer_hardening.py`

**Interfaces:**
- Emit authoritative edges where AST/type facts suffice.
- Otherwise emit explicit coverage gaps for inherited, modifier, assembly/Yul, proxy, import, and internal/library limitations.

- [x] Write failing tests for inherited declarations, modifier effects, increment/decrement/delete, ERC-7201 members, send/transfer/value calls, and required gap categories.
- [x] Run tests red.
- [x] Implement the minimum compiler-backed corrections and explicit gap emission.
- [x] Run focused and regression tests.

### Task 8: Integrity, documentation, and final verification

**Files:**
- Modify: `README.md`
- Modify: `ARCHITECTURE.md`
- Modify: `SECURITY-MODEL.md`
- Modify: `DEVELOPMENT.md`
- Modify: `docs/evidence-provenance.md`
- Modify: `docs/coverage-and-limitations.md`
- Modify: `tests/test_mvp.py`

**Interfaces:**
- Preserve CLI compatibility and immutable CodeGraph boundary tests.

- [x] Extend the boundary test to main/WAL/SHM and repeat idempotence.
- [x] Update documentation for snapshots, scopes, migration v2, concurrency, run lifecycle, and remaining limitations.
- [x] Run `pytest`.
- [x] Run `ruff check src tests`.
- [x] Run `ruff format --check src tests`.
- [x] Run `mypy src`.
- [x] Show Git status, complete diff, migration summary, new tests, verification output, and remaining limitations.
- [x] Stop without benchmark, Auditor Plugin, or MCP work.
