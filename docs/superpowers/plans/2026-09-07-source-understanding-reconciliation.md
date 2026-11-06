# Milestone 6.1 Source Understanding and Reconciliation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add compiler-authoritative source reading, dependency-aware model worklists, separate model-read provenance, deterministic graph/model reconciliation, and compiler-owned overload resolution without giving model output authority over graph truth.

**Architecture:** Exact-version `solc` and the factual graph remain the Solidity authority. M6.1 adds bounded source manifest/read services and an append-only model-reading lane, then reconciles model interpretations against compiler/graph evidence with fixed non-authoritative outcomes. Python remains orchestration, persistence, provenance, policy, and query infrastructure.

**Tech Stack:** Python 3.12, SQLite, local exact-version `solc --standard-json`, existing M6 AES-GCM custody, pytest, Ruff, mypy.

**Spec:** `docs/superpowers/specs/2026-09-07-source-understanding-reconciliation-design.md`

## Global Constraints

- Canonical identity remains `forge-codegraph` / `forge_codegraph` / `.forge-codegraph/`.
- Schema advances from exactly v10 to exactly v11.
- Compiler facts remain authoritative for Solidity structure.
- M6.1 cannot mutate M4 coverage/assessment/review, graph facts/evidence, findings, candidate state, or validation state.
- Pre-compile parsing is bootstrap discovery only and cannot create authoritative semantics.
- Source reads are snapshot/scope bound, path safe, hash verified, and bounded.
- Worklist persistence carries progress across bounded M6 invocations; no unbounded agent loop.
- Provider adapters receive no filesystem, SQL, shell, Foundry, RPC, wallet, or arbitrary-network capability.
- Reconciliation outcomes are only `MATCHED`, `GRAPH_GAP`, `MODEL_UNSUPPORTED`, `AMBIGUOUS`.
- `GRAPH_GAP` never writes a model-proposed graph edge.
- Overload resolution uses compiler canonical signatures/selectors, never model judgment.
- Work in an isolated worktree because the main checkout contains unrelated uncommitted changes.
- Each task is TDD-first and ends with a focused commit.

## File Structure

- `fresh.py`: bootstrap source/import discovery only.
- `adapters/compiler.py`: compiler AST/ABI/storage facts and canonical function identity.
- `source_access.py` (new): source manifest and exact source reads.
- `model_reading.py` (new): persisted dependency-aware worklists and append-only events.
- `reconciliation.py` (new): four-outcome deterministic reconciliation.
- `db.py`: v11 schema/migration only for model-read/reconciliation provenance.
- `investigation_context.py`: bounded M6 `source_manifest`, `source_read`, `model_worklist_next`.
- `investigation.py`: reuse existing M6 invocation/custody limits.
- `service.py`: thin public facades.
- Tests: `test_source_access.py`, `test_model_reading.py`, `test_reconciliation.py` plus focused existing suites.

---

### Task 1: Make `solc` the Declaration Authority

**Files:** modify `src/forge_codegraph/fresh.py`, `tests/test_fresh_declarations.py`, `tests/test_fresh_ingestion.py`.

**Produces:** `FreshRepository` no longer publishes declaration semantics; compiler-backed `ContractFact.declarations` remains unchanged.

- [ ] **Step 1: Write failing tests.**

```python
def test_fresh_repository_does_not_publish_declarations(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Example.sol").write_text(
        "pragma solidity ^0.8.24;\ncontract Example {}\n", encoding="utf-8"
    )
    assert not hasattr(discover_repository(tmp_path), "declarations")
```

Keep a separate test proving bootstrap import closure still resolves local imports.

- [ ] **Step 2: Run red gate.**

```bash
.venv/bin/pytest -q tests/test_fresh_declarations.py tests/test_fresh_ingestion.py -x
```

Expected: fail because `FreshRepository.declarations` and `_extract_declarations()` still exist.

- [ ] **Step 3: Implement the minimum cleanup.** Remove `FreshRepository.declarations`, `_DECL_RE`, `_extract_declarations()`, and declaration-only string stripping if unused. Do not change compiler-adapter declarations. Keep import parsing only as bootstrap discovery.

- [ ] **Step 4: Run green gate.**

```bash
.venv/bin/pytest -q tests/test_fresh_declarations.py tests/test_fresh_ingestion.py \
  tests/test_compiler_provenance.py tests/test_phase4_2.py -x
```

- [ ] **Step 5: Commit.**

```bash
git add src/forge_codegraph/fresh.py tests/test_fresh_declarations.py tests/test_fresh_ingestion.py
git commit -m "refactor: make compiler authoritative for declarations"
```

---

### Task 2: Add `SourceManifestService` and `SourceReadService`

**Files:** create `src/forge_codegraph/source_access.py`, `tests/test_source_access.py`; modify `src/forge_codegraph/service.py`.

**Produces:**

```python
class SourceAccessError(ValueError): ...
@dataclass(frozen=True)
class SourceManifestEntry: ...
@dataclass(frozen=True)
class SourceManifest: ...
@dataclass(frozen=True)
class SourceRead: ...

SourceManifestService.manifest(max_items: int = 1000) -> SourceManifest
SourceReadService.read_file(file_path: str, max_characters: int = 20000) -> SourceRead
SourceReadService.read_range(
    file_path: str, start_offset: int, end_offset: int, *, ast_id: int | None = None
) -> SourceRead
```

- [ ] **Step 1: Write failing tests** for deterministic manifest ordering; exact UTF-8/hash-preserving reads; traversal/absolute/out-of-scope/unknown rejection; invalid ranges; whole-file cap; and source tamper after snapshot creation.

```python
read = SourceReadService(graph, snapshot_id=snapshot, scope_id=scope).read_range(
    "src/Fixture.sol", 0, len(raw)
)
assert read.text.encode() == raw
assert read.file_hash == hashlib.sha256(raw).hexdigest()
```

- [ ] **Step 2: Run red gate.**

```bash
.venv/bin/pytest -q tests/test_source_access.py -x
```

Expected: module import failure.

- [ ] **Step 3: Implement source access.** Resolve `source_root` from the explicit snapshot; verify the scope belongs to it; require `snapshot_files.in_scope=1`; reject unsafe paths; recompute file SHA-256; verify offsets; return exact provenance. Build the manifest from existing factual `security_nodes`/`security_edges`, never source-text inference.

- [ ] **Step 4: Add thin `ForgeCodeGraph.source_manifest()` / `.source_read()` facades and run:**

```bash
.venv/bin/pytest -q tests/test_source_access.py tests/test_source_workspace.py -x
```

- [ ] **Step 5: Commit.**

```bash
git add src/forge_codegraph/source_access.py src/forge_codegraph/service.py tests/test_source_access.py
git commit -m "feat: add bounded Solidity source access"
```

---

### Task 3: Schema v11 + Dependency-Aware Model Reading Ledger

**Files:** modify `src/forge_codegraph/db.py`, `tests/test_migrations.py`; create `src/forge_codegraph/model_reading.py`, `tests/test_model_reading.py`.

**Produces:** `ModelReadItemState`, `ModelReadEventKind`, `ModelReadWorklistService.create()`, `.next_items()`, `.record_event()`.

- [ ] **Step 1: Write a v10→v11 preservation test.** Seed v10 with an investigation plus representative M4/M5/M6/finding rows, migrate, and assert they remain unchanged. Assert these new tables exist:

```python
{
    "model_read_worklists",
    "model_read_items",
    "model_read_events",
    "reconciliations",
    "reconciliation_references",
}
```

Also test that recording model-read events leaves `audit_coverage_events`, `security_findings`, and `security_edges` unchanged.

- [ ] **Step 2: Run red gate.**

```bash
.venv/bin/pytest -q tests/test_migrations.py tests/test_model_reading.py -x
```

- [ ] **Step 3: Add schema v11.** Set `SCHEMA_VERSION = 11`; add `_migrate_v10_to_v11()` using the existing `BEGIN IMMEDIATE` → `_execute_schema()` → version-row pattern. Add constrained tables for worklists, items, append-only events, reconciliations, and references. No FK/trigger may mutate authoritative/M4/finding tables.

- [ ] **Step 4: Implement worklist ordering/state.** Create stable items from the manifest and factual dependencies in this order: contract → bases → modifiers → public/external entrypoints → callees/libraries → relevant state → external/unresolved relationships. Derive current item state from highest-sequence events; ordering is `(priority, ordinal, stable_key)`.

```python
assert [item.stable_key for item in service.next_items(worklist_id)] == expected_order
```

- [ ] **Step 5: Run green gate and commit.**

```bash
.venv/bin/pytest -q tests/test_migrations.py tests/test_model_reading.py -x
git add src/forge_codegraph/db.py src/forge_codegraph/model_reading.py \
  tests/test_migrations.py tests/test_model_reading.py
git commit -m "feat: add model reading worklist provenance"
```

---

### Task 4: Add Source Tools to the Existing Bounded M6 Contract

**Files:** modify `src/forge_codegraph/investigation_context.py`, `src/forge_codegraph/investigation.py`, `src/forge_codegraph/service.py`, `tests/test_investigation_context.py`, `tests/test_investigation_service.py`.

**Produces:** fixed request kinds `source_manifest`, `source_read`, `model_worklist_next`.

- [ ] **Step 1: Write failing manifest/tool tests.**

```python
manifest = ContextManifest.from_json({
    "snapshot_id": snapshot_id,
    "scope_id": scope_id,
    "requests": [
        {"kind": "source_manifest", "max_items": 50},
        {"kind": "source_read", "file_path": "src/Fixture.sol",
         "start_offset": 0, "end_offset": 80},
        {"kind": "model_worklist_next", "worklist_id": worklist_id, "max_items": 3},
    ],
})
```

Reject absolute/traversal paths, provider-selected snapshot/scope, oversized reads, invalid worklist boundary, and unsupported kinds.

- [ ] **Step 2: Run red gate.**

```bash
.venv/bin/pytest -q tests/test_investigation_context.py tests/test_investigation_service.py -x
```

- [ ] **Step 3: Add typed requests** with caps: manifest 1..500 items, source read <=20,000 characters with ordered non-negative offsets, worklist next 1..20 items. The assembler invokes local source/worklist services and emits canonical JSON with snapshot/scope/hash provenance.

- [ ] **Step 4: Extend `ProviderNeutralRequest.tools` only with the fixed names.** Keep current max completion rounds/tool calls, credential isolation, and transcript encryption unchanged. Adapters still execute nothing themselves.

- [ ] **Step 5: Run green/security gates and commit.**

```bash
.venv/bin/pytest -q tests/test_investigation_context.py tests/test_investigation_service.py \
  tests/test_investigation_security.py -x
git add src/forge_codegraph/investigation_context.py src/forge_codegraph/investigation.py \
  src/forge_codegraph/service.py tests/test_investigation_context.py \
  tests/test_investigation_service.py
git commit -m "feat: add bounded source tools to M6"
```

---

### Task 5: Deterministic Reconciliation

**Files:** create `src/forge_codegraph/reconciliation.py`, `tests/test_reconciliation.py`; modify `src/forge_codegraph/service.py`.

**Produces:**

```python
class ReconciliationOutcome(StrEnum):
    MATCHED = "matched"
    GRAPH_GAP = "graph_gap"
    MODEL_UNSUPPORTED = "model_unsupported"
    AMBIGUOUS = "ambiguous"

ReconciliationService.reconcile(request: ReconciliationRequest) -> ReconciliationResult
```

- [ ] **Step 1: Write four outcome tests** and snapshot counts for graph edges, M4 coverage, and findings before/after each call.

```python
result = service.reconcile(request)
assert result.outcome is ReconciliationOutcome.MATCHED
assert after_edges == before_edges
assert after_coverage == before_coverage
assert after_findings == before_findings
```

- [ ] **Step 2: Run red gate.**

```bash
.venv/bin/pytest -q tests/test_reconciliation.py -x
```

- [ ] **Step 3: Implement a fixed relationship registry** backed by `GraphQueryService` operations (`callees`, `state-readers`, `state-writers`, `external-calls`, `dependencies`). Reject arbitrary relationships/SQL. Persist request hash, query/result hash, source/reference hashes, explicit outcome, and deterministic reason code.

`GRAPH_GAP` requires a locally supported unresolved/gap condition; it never writes an edge. `MODEL_UNSUPPORTED` preserves the originating claim/proposal provenance.

- [ ] **Step 4: Add `ForgeCodeGraph.reconcile()` facade and run:**

```bash
.venv/bin/pytest -q tests/test_reconciliation.py tests/test_audit_coverage_ledger.py \
  tests/test_investigation_acceptance.py -x
```

- [ ] **Step 5: Commit.**

```bash
git add src/forge_codegraph/reconciliation.py src/forge_codegraph/service.py \
  tests/test_reconciliation.py
git commit -m "feat: reconcile model claims with graph evidence"
```

---

### Task 6: Resolve ABI Overloads With Compiler Canonical Identity

**Files:** modify `src/forge_codegraph/domain.py`, `src/forge_codegraph/adapters/compiler.py`, `src/forge_codegraph/service.py`, `tests/test_compiler_provenance.py`.

**Produces:** `FunctionFact.canonical_signature: str | None`, `FunctionFact.selector: str | None`; crosswalk match method `compiler-canonical-signature`.

- [ ] **Step 1: Strengthen the overload test.** Existing `setValue(uint256)` / `setValue(address)` ABI nodes must each resolve to one compiler function, with high confidence, `unreviewed`, no ambiguity JSON, and no `ambiguous-abi-compiler-crosswalk` gap. Add a second fixture where compiler evidence is intentionally insufficient and name-only fallback stays explicit `needs-review`.

- [ ] **Step 2: Run red gate.**

```bash
.venv/bin/pytest -q \
  tests/test_compiler_provenance.py::test_overloaded_abi_functions_have_distinct_nodes_and_explicit_ambiguity -x
```

Expected: fail because the current crosswalk matches compiler functions by name.

- [ ] **Step 3: Add canonical compiler identity.** For named externally callable functions, derive canonical parameter types from compiler `typeDescriptions`, require that the resulting signature exists in `contract.method_identifiers`, and store that compiler-provided selector. If evidence is insufficient, leave signature/selector `None`; do not guess.

- [ ] **Step 4: Change crosswalk priority:** exact canonical signature → unique compiler function; multiple exact matches → ambiguity; absent canonical evidence → current name-only compatibility fallback.

```python
assert match_method == "compiler-canonical-signature"
assert confidence == "high"
```

- [ ] **Step 5: Run green gates and commit.**

```bash
.venv/bin/pytest -q tests/test_compiler_provenance.py tests/test_relationship_identity.py -x
git add src/forge_codegraph/domain.py src/forge_codegraph/adapters/compiler.py \
  src/forge_codegraph/service.py tests/test_compiler_provenance.py
git commit -m "fix: resolve ABI overloads with compiler signatures"
```

---

### Task 7: Qualification and Current-State Update

**Files:** modify `docs/engineering/CURRENT_STATE.md`, `docs/engineering/REFACTORED_ROADMAP.md`; modify `README.md` only if the public workflow changes.

- [ ] **Step 1: Run focused M6.1 acceptance tests.**

```bash
.venv/bin/pytest -q tests/test_fresh_declarations.py tests/test_fresh_ingestion.py \
  tests/test_source_access.py tests/test_model_reading.py \
  tests/test_investigation_context.py tests/test_investigation_service.py \
  tests/test_reconciliation.py tests/test_compiler_provenance.py \
  tests/test_migrations.py -x
```

- [ ] **Step 2: Run full quality gates.**

```bash
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/mypy src
.venv/bin/pytest -q -x
git diff --check
```

All must exit 0.

- [ ] **Step 3: Verify authority invariants** with focused assertions after model-read/reconciliation operations:

```python
assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 11
assert human_coverage_after == human_coverage_before
assert findings_after == findings_before
assert authoritative_edges_after == authoritative_edges_before
```

- [ ] **Step 4: Update docs only after gates pass.** Record: compiler authority; bounded hash-verified source access; separate model-read provenance; bounded M6 source tools; four-outcome reconciliation; canonical overload resolution; schema v11. Do not call M6.1 autonomous auditing or vulnerability validation.

- [ ] **Step 5: Commit docs and rerun final gates.**

```bash
git add docs/engineering/CURRENT_STATE.md docs/engineering/REFACTORED_ROADMAP.md
git commit -m "docs: qualify M6.1 source reconciliation"

.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/mypy src
.venv/bin/pytest -q -x
git diff --check
git status --short
```

## Stopping Conditions

Return to design instead of widening scope if M6.1 would require arbitrary provider filesystem/SQL/shell access, model-written graph facts, model-driven M4/finding transitions, unverified snapshot source, model-selected compiler identity, broad symbolic execution, non-Solidity parsing, exploit execution, or report-generation machinery.

## Completion Definition

M6.1 is complete only when one fixed Solidity snapshot can be compiled into deterministic graph evidence, exposed through bounded hash-verified source reads, traversed across multiple bounded model invocations through a persisted dependency-aware worklist, reconciled against graph/compiler evidence with one of four outcomes, proven not to mutate human coverage or authoritative findings/edges, and qualified by Ruff, formatting, mypy, the full pytest suite, and `git diff --check`.
