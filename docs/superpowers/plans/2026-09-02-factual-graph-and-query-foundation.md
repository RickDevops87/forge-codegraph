# Factual Graph and Query Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver an evidence-explainable, deterministic Forge CodeGraph with correct run history and a bounded auditor query API before any AI or detector expansion.

**Architecture:** Preserve immutable source snapshots and materialized graph facts.  Model each ingest/analyze attempt as a separate run linked to any superseded predecessor.  Add a typed query layer above the internal SQLite helper; it accepts stable keys and bounded traversal options, returns graph facts plus provenance and gaps, and never exposes arbitrary SQL.

**Tech Stack:** Python 3.12, standard-library `sqlite3`, dataclasses, argparse, pytest, Ruff, mypy.

**Spec:** `docs/superpowers/specs/2026-09-02-factual-graph-and-query-foundation.md`

## Global Constraints

- Canonical identity is `Forge CodeGraph`, `forge-codegraph`, `forge_codegraph`, and `.forge-codegraph/`.
- Preserve `SourceSnapshot` identity, stable keys, source locations, compiler/CodeGraph provenance, scope, and compilation-unit identity.
- Compiler identity is required for semantic facts; ambiguous evidence becomes an unresolved relationship or coverage gap.
- Never expose `SecurityGraph.query()` as a public or agent-facing SQL escape hatch.
- Do not add AI, new detector families, source-text semantic fallback, or Phase 6+ behavior in this plan.
- Use named-file staging only; make one focused commit per completed task.

---

### Task 1: Make analysis-run history append-only and explicit

**Files:**
- Modify: `src/forge_codegraph/db.py`
- Modify: `src/forge_codegraph/service.py`
- Modify: `tests/test_run_lifecycle.py`
- Test: `tests/test_migrations.py`

**Interfaces:**
- Produces `analysis_runs.superseded_by_run_id: str | None` and a distinct UUID-based run id for every attempt.
- Produces `ForgeCodeGraph._supersede_prior_completed_run(graph, *, kind, snapshot_id, scope_id, replacement_run_id) -> None`.
- Consumes the existing `ForgeCodeGraph._start_run()` and `_finish_run()` lifecycle.

- [ ] **Step 1: Add a failing lifecycle test for distinct identical ingest attempts.**

```python
def test_repeated_identical_ingests_keep_two_run_records(target, codegraph_db, build_info):
    app = ForgeCodeGraph(target)
    first = app.ingest(codegraph_db, [build_info])
    second = app.ingest(codegraph_db, [build_info])
    rows = SecurityGraph(app.db_path).query(
        "SELECT id, status, superseded_by_run_id FROM analysis_runs "
        "WHERE run_kind='ingest' ORDER BY rowid"
    )
    assert rows == [
        (first["run_id"], "superseded", second["run_id"]),
        (second["run_id"], "completed", None),
    ]
    assert first["run_id"] != second["run_id"]
```

- [ ] **Step 2: Verify the test fails for the expected reason.**

Run: `.venv/bin/pytest -q tests/test_run_lifecycle.py::test_repeated_identical_ingests_keep_two_run_records -x`

Expected: failure because the prior completed row is reused or lacks `superseded_by_run_id`.

- [ ] **Step 3: Add the schema migration and lifecycle helper.**

```python
def _supersede_prior_completed_run(
    self,
    graph: SecurityGraph,
    *,
    kind: str,
    snapshot_id: str,
    scope_id: str | None,
    replacement_run_id: str,
) -> None:
    graph.execute(
        "UPDATE analysis_runs SET status='superseded', superseded_by_run_id=? "
        "WHERE id=(SELECT id FROM analysis_runs WHERE run_kind=? AND snapshot_id=? "
        "AND scope_id IS ? AND status='completed' ORDER BY rowid DESC LIMIT 1)",
        (replacement_run_id, kind, snapshot_id, scope_id),
    )
```

Create a forward-only migration that adds the nullable foreign key and index.
Call the helper only after a replacement run finishes successfully; a failed
attempt must leave the prior completed run active.

- [ ] **Step 4: Verify lifecycle and migration behavior.**

Run: `.venv/bin/pytest -q tests/test_run_lifecycle.py tests/test_migrations.py -x`

Expected: every lifecycle and migration test passes.

- [ ] **Step 5: Commit the isolated lifecycle fix.**

```bash
git add src/forge_codegraph/db.py src/forge_codegraph/service.py \
  tests/test_run_lifecycle.py tests/test_migrations.py
git commit -m "fix: preserve superseded analysis run history"
```

### Task 2: Requalify canonical product identity

**Files:**
- Modify: `pyproject.toml`, only if active metadata disagrees with canonical identity
- Modify: `src/forge_codegraph/cli.py`, only if help or executable name disagrees
- Modify: `tests/test_cli.py`, `tests/test_source_workspace.py`, `tests/test_snapshot.py`
- Modify: `docs/engineering/PHASE_1_IDENTITY_REPORT.md`

**Interfaces:**
- Produces an installed distribution and console command named `forge-codegraph`.
- Produces sidecar paths under `.forge-codegraph/` only.

- [ ] **Step 1: Write explicit active-surface tests before changing identity code.**

```python
def test_canonical_cli_and_workspace_identity(tmp_path: Path) -> None:
    app = ForgeCodeGraph(source=tmp_path, workspace=tmp_path)
    assert app.db_path == tmp_path / ".forge-codegraph" / "graph" / "security.db"
    assert _parser().prog == "forge-codegraph"
```

- [ ] **Step 2: Verify any discovered active mismatch fails the new test.**

Run: `.venv/bin/pytest -q tests/test_cli.py tests/test_source_workspace.py tests/test_snapshot.py -x`

Expected: failure only when an active code or packaging surface still uses the legacy identity.

- [ ] **Step 3: Apply only targeted identity corrections.**

Set the package and console entry point to `forge-codegraph`; retain
`.sol-codegraph/` only as an explicitly documented ignore compatibility path.
Do not rewrite historical engineering records or backup files.

- [ ] **Step 4: Verify installation, CLI, workspace, and active-name search.**

Run:

```bash
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/forge-codegraph --help
rg -n 'sol-codegraph|\.sol-codegraph|sol_codegraph' \
  src tests pyproject.toml README.md ARCHITECTURE.md SECURITY-MODEL.md \
  DEVELOPMENT.md docs/coverage-and-limitations.md \
  docs/future-auditor-query-contract.md docs/evidence-provenance.md .gitignore
```

Expected: only documented historical or ignore-file compatibility references remain.

- [ ] **Step 5: Commit the identity qualification.**

```bash
git add pyproject.toml src/forge_codegraph/cli.py tests/test_cli.py \
  tests/test_source_workspace.py tests/test_snapshot.py \
  docs/engineering/PHASE_1_IDENTITY_REPORT.md
git commit -m "test: requalify canonical Forge CodeGraph identity"
```

### Task 3: Make semantic-edge derivation classes queryable evidence

**Files:**
- Modify: `src/forge_codegraph/domain.py`
- Modify: `src/forge_codegraph/db.py`
- Modify: `src/forge_codegraph/service.py`
- Modify: `tests/test_compiler_provenance.py`
- Create: `tests/test_semantic_provenance.py`

**Interfaces:**
- Produces `DerivationKind` values: `compiler_direct`, `structural`, and `semantic_derived`.
- Extends `RelationshipFact` with `derivation_kind: DerivationKind` and `evidence_node_ids: tuple[int, ...]`.
- Persists `derivation_kind` and sorted evidence IDs on every security edge.

- [ ] **Step 1: Write failing provenance tests for direct and derived edges.**

```python
def test_semantic_edge_records_derivation_and_ast_evidence(graph: SecurityGraph) -> None:
    row = graph.query(
        "SELECT derivation_kind, evidence_node_ids_json FROM security_edges "
        "WHERE relationship='delegatecalls_to'"
    )[0]
    assert row[0] == "semantic_derived"
    assert json.loads(row[1]) == [330, 310]
```

- [ ] **Step 2: Verify the new test fails because the columns and fact fields do not exist.**

Run: `.venv/bin/pytest -q tests/test_semantic_provenance.py -x`

Expected: schema or attribute failure naming the missing derivation fields.

- [ ] **Step 3: Add the typed fields, migration, and persistence defaults.**

```python
class DerivationKind(StrEnum):
    COMPILER_DIRECT = "compiler_direct"
    STRUCTURAL = "structural"
    SEMANTIC_DERIVED = "semantic_derived"
```

Make analyzer constructors specify `SEMANTIC_DERIVED`; structural materializers
specify `STRUCTURAL`.  Persist an empty sorted list only where a compiler node
id is genuinely unavailable, and record a coverage gap for semantic facts that
cannot identify their required evidence.

- [ ] **Step 4: Verify edge provenance across legacy and fresh ingestion.**

Run: `.venv/bin/pytest -q tests/test_semantic_provenance.py tests/test_compiler_provenance.py tests/test_fresh_ingestion.py -x`

Expected: all tests pass and every queried semantic edge reports a derivation class.

- [ ] **Step 5: Commit the evidence-contract change.**

```bash
git add src/forge_codegraph/domain.py src/forge_codegraph/db.py \
  src/forge_codegraph/service.py tests/test_compiler_provenance.py \
  tests/test_semantic_provenance.py
git commit -m "feat: persist semantic edge derivation evidence"
```

### Task 4: Close the factual graph acceptance matrix

**Files:**
- Modify: `tests/test_fresh_ingestion.py`
- Modify: `tests/test_analyzer_hardening.py`
- Modify: `tests/test_phase4.py`, `tests/test_phase4_1.py`, `tests/test_phase4_2.py`, `tests/test_phase4_3.py`
- Modify: `docs/evidence-provenance.md`, `docs/schema.md`, `docs/coverage-and-limitations.md`

**Interfaces:**
- Produces a documented matrix mapping each supported node and relationship to a positive, negative, location, provenance, determinism, and idempotence test.
- Produces coverage gaps for unsupported dispatch, aliasing, or ambiguous compiler evidence.

- [ ] **Step 1: Add the acceptance-matrix test table to the documentation.**

```markdown
| Fact family | Positive | Negative | Location | Provenance | Determinism | Known gap |
| --- | --- | --- | --- | --- | --- | --- |
| `delegatecalls_to` | phase4 proxy fixture | non-proxy fixture | AST call node | AST ids | repeated analysis | multi-hop aliases |
```

- [ ] **Step 2: Add one failing test for every supported relationship lacking a negative or provenance assertion.**

```python
def test_unresolved_interface_dispatch_creates_a_gap_not_a_target_edge(...):
    result = app.analyze()
    assert result["new_coverage_gaps"] >= 1
    assert unresolved_external_edges(graph) == []
```

- [ ] **Step 3: Implement only missing evidence handling, not new detector heuristics.**

Use `RelationshipFact.unresolved_target` and `coverage_gaps` for unknown
targets.  Do not infer contract identity from a variable or function name.

- [ ] **Step 4: Run the factual-graph qualification suite.**

Run:

```bash
.venv/bin/pytest -q tests/test_fresh_ingestion.py tests/test_analyzer_hardening.py \
  tests/test_compiler_provenance.py tests/test_phase4.py tests/test_phase4_1.py \
  tests/test_phase4_2.py tests/test_phase4_3.py -x
```

Expected: all selected tests pass; unsupported cases are explicit gaps rather than false facts.

- [ ] **Step 5: Commit qualification documentation and tests.**

```bash
git add tests/test_fresh_ingestion.py tests/test_analyzer_hardening.py \
  tests/test_compiler_provenance.py tests/test_phase4.py tests/test_phase4_1.py \
  tests/test_phase4_2.py tests/test_phase4_3.py docs/evidence-provenance.md \
  docs/schema.md docs/coverage-and-limitations.md
git commit -m "test: qualify factual graph evidence matrix"
```

### Task 5: Build the bounded read-only query domain

**Files:**
- Create: `src/forge_codegraph/queries.py`
- Modify: `src/forge_codegraph/domain.py`
- Modify: `tests/test_graph_queries.py`
- Modify: `docs/future-auditor-query-contract.md`

**Interfaces:**
- Produces `QueryLimits(max_depth: int = 4, max_results: int = 100)`.
- Produces `GraphPath(nodes: tuple[GraphNodeRef, ...], edges: tuple[GraphEdgeRef, ...])`.
- Produces `GraphQueryService(graph: SecurityGraph, snapshot_id: str, scope_id: str | None)`.
- Produces `callers`, `callees`, `state_readers`, `state_writers`, `external_calls`, `privileged_functions`, `dependencies`, `upgrade_paths`, and `paths` methods.

- [ ] **Step 1: Write failing API tests without direct SQL in callers.**

```python
def test_paths_rejects_unbounded_requests(query_service: GraphQueryService) -> None:
    with pytest.raises(QueryLimitError, match="max_depth must be between 1 and 8"):
        query_service.paths("source", "target", QueryLimits(max_depth=9))

def test_state_readers_return_edge_provenance(query_service: GraphQueryService) -> None:
    result = query_service.state_readers("state-key")
    assert result.edges[0].relationship == Relationship.READS_STATE
    assert result.edges[0].evidence_source == EvidenceSource.SOLC_AST
```

- [ ] **Step 2: Verify the API tests fail because the public query module is absent.**

Run: `.venv/bin/pytest -q tests/test_graph_queries.py -x`

Expected: import failure for `forge_codegraph.queries`.

- [ ] **Step 3: Implement fixed query operations and bounded traversal.**

```python
def paths(
    self, source_key: str, target_key: str, limits: QueryLimits
) -> QueryResult[GraphPath]:
    limits.validate()
    return self._bounded_paths(source_key, target_key, limits)
```

Resolve stable keys inside the service, bind all SQL parameters, constrain every
query to the selected snapshot and scope, return results in stable order, and
return `truncated=True` when the result cap is reached.

- [ ] **Step 4: Verify valid, invalid, empty, cyclic, and capped queries.**

Run: `.venv/bin/pytest -q tests/test_graph_queries.py tests/test_phase4_2.py tests/test_phase4_3.py -x`

Expected: tests prove result bounds, cycle avoidance, stable ordering, and edge provenance.

- [ ] **Step 5: Commit the query domain.**

```bash
git add src/forge_codegraph/queries.py src/forge_codegraph/domain.py \
  tests/test_graph_queries.py docs/future-auditor-query-contract.md
git commit -m "feat: add bounded factual graph queries"
```

### Task 6: Expose bounded queries through the CLI and qualify the release gate

**Files:**
- Modify: `src/forge_codegraph/service.py`
- Modify: `src/forge_codegraph/cli.py`
- Modify: `tests/test_cli.py`
- Modify: `tests/test_graph_queries.py`
- Modify: `README.md`, `DEVELOPMENT.md`, `docs/coverage-and-limitations.md`

**Interfaces:**
- Produces `ForgeCodeGraph.query(operation: str, *, subject: str, target: str | None, max_depth: int, max_results: int) -> dict[str, object]`.
- Produces `forge-codegraph query --operation ... --subject ... --target ... --max-depth ... --max-results ... --json`.

- [ ] **Step 1: Write CLI contract tests for accepted and rejected operations.**

```python
def test_query_cli_rejects_unknown_operation(capsys):
    assert main(["query", "--operation", "raw-sql", "--subject", "x"]) == 2
    assert "invalid choice" in capsys.readouterr().err
```

- [ ] **Step 2: Verify the command is absent before implementation.**

Run: `.venv/bin/pytest -q tests/test_cli.py::test_query_cli_rejects_unknown_operation -x`

Expected: failure because `query` is not a registered subcommand.

- [ ] **Step 3: Register only the fixed query operation choices.**

```python
query = subparsers.add_parser("query", help="run a bounded read-only graph query")
query.add_argument("--operation", choices=QUERY_OPERATIONS, required=True)
query.add_argument("--subject", required=True)
query.add_argument("--target")
query.add_argument("--max-depth", type=int, default=4)
query.add_argument("--max-results", type=int, default=100)
```

Do not add a SQL parameter, file-based query language, or write operation.

- [ ] **Step 4: Verify CLI JSON output, bounds, provenance, and full regression suite.**

Run:

```bash
.venv/bin/pytest -q tests/test_cli.py tests/test_graph_queries.py -x
.venv/bin/ruff check src tests
.venv/bin/mypy src
.venv/bin/pytest -q -x
```

Expected: all commands exit zero.  Do not declare the query foundation
qualified if any test is skipped or the full suite stops at a failure.

- [ ] **Step 5: Commit the query interface and release documentation.**

```bash
git add src/forge_codegraph/service.py src/forge_codegraph/cli.py \
  tests/test_cli.py tests/test_graph_queries.py README.md DEVELOPMENT.md \
  docs/coverage-and-limitations.md
git commit -m "feat: expose bounded read-only graph queries"
```

## Plan Self-Review

- Spec coverage: Tasks 1-4 establish immutable history and factual graph
  evidence; Tasks 5-6 establish the bounded read-only auditor interface.
- Non-goals: no task adds AI, broad detectors, unrestricted SQL, or a source
  parser used for semantic inference.
- Type consistency: `QueryLimits`, `GraphQueryService`, and
  `ForgeCodeGraph.query()` are introduced before CLI use; run lineage fields
  are introduced before lifecycle assertions.
