# Fresh Solidity Ingestion Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement Phase 2 only: deterministic fresh Solidity repository discovery, controlled local compiler artifact production, and compiler-backed ingestion without requiring a historical CodeGraph SQLite database.

**Architecture:** Add a small first-party fresh-ingestion layer that discovers Solidity source roots and import/remapping context, invokes local `solc --standard-json` only, writes build-info evidence into `.forge-codegraph/artifacts/build-info`, then reuses `CompilerArtifactAdapter` and existing compiler materialization. Keep `CodeGraphAdapter` isolated as an optional compatibility input for the existing `ingest` path.

**Tech Stack:** Python 3.12, pytest, sqlite3, local `solc --standard-json`, existing Forge CodeGraph domain/schema/service modules.

**Spec:** User-supplied "Forge CodeGraph - Phase 2 Engineering Assignment / Fresh Solidity Repository Ingestion" pasted into this session.

## Global Constraints

- Implement Phase 2 only.
- Do not begin Phase 3.
- Do not implement the authoritative graph foundation beyond what is strictly necessary to establish fresh ingestion.
- Do not implement the bounded query engine.
- Do not add AI.
- Do not add Red Team / Blue Team.
- Do not redesign the architecture.
- Do not resurrect `/home/makitu/codegraph`.
- Do not use `~/Real-Time/sol-codegraph`.
- Do not execute tests, deployment scripts, arbitrary project scripts, network activity, live RPCs, deployments, transactions, or blockchain state changes.
- Fail explicitly and preserve failure evidence when discovery or compilation cannot proceed deterministically.

---

### Task 1: Fresh Repository Discovery

**Files:**
- Create: `src/forge_codegraph/fresh.py`
- Test: `tests/test_fresh_ingestion.py`

**Interfaces:**
- Produces: `FreshIngestionError`, `DiscoveryError`, `FreshRepository`, `discover_repository(root: Path) -> FreshRepository`
- Later tasks rely on `FreshRepository.source_files`, `source_roots`, `import_roots`, `remappings`, `foundry_toml`, and `compiler_version`.

- [ ] **Step 1: Write failing discovery tests**

```python
def test_discovers_solidity_layout_and_remappings(phase2_repo: Path) -> None:
    repo = discover_repository(phase2_repo)
    assert repo.source_roots == ("src", "lib", "test", "script")
    assert repo.import_roots == ("src", "lib", "test", "script")
    assert repo.remappings == ("@lib/=lib/",)
    assert repo.source_files == (
        "lib/MathLib.sol",
        "src/BaseVault.sol",
        "src/IVault.sol",
        "src/Vault.sol",
    )
```

- [ ] **Step 2: Verify red**

Run: `.venv/bin/pytest tests/test_fresh_ingestion.py::test_discovers_solidity_layout_and_remappings -q`
Expected: FAIL because `forge_codegraph.fresh` is missing.

- [ ] **Step 3: Implement discovery**

Create immutable dataclasses in `fresh.py`. Recognize `src/`, `contracts/`, `lib/`, `test/`, `script/`, `foundry.toml`, `remappings.txt`, and `.sol` files. Parse remappings line-by-line, parse a minimal `solc_version` string from `foundry.toml` when present, sort all outputs, reject roots with no Solidity files, and reject layouts that have Solidity only under unsupported top-level directories.

- [ ] **Step 4: Verify green**

Run: `.venv/bin/pytest tests/test_fresh_ingestion.py::test_discovers_solidity_layout_and_remappings -q`
Expected: PASS.

### Task 2: Controlled Compiler Artifact Production

**Files:**
- Modify: `src/forge_codegraph/fresh.py`
- Test: `tests/test_fresh_ingestion.py`

**Interfaces:**
- Produces: `CompilationError`, `MissingCompilerError`, `UnsupportedCompilerVersionError`, `compile_repository(repo: FreshRepository, output_root: Path, compiler: str = "solc") -> FreshBuild`
- `FreshBuild.build_info_path` is passed to `CompilerArtifactAdapter`.

- [ ] **Step 1: Write failing compiler tests**

```python
def test_compiles_fresh_repo_to_build_info(phase2_repo: Path, tmp_path: Path) -> None:
    repo = discover_repository(phase2_repo)
    build = compile_repository(repo, tmp_path / "build")
    bundle = CompilerArtifactAdapter(phase2_repo, [build.build_info_path]).load()
    assert {contract.name for contract in bundle.contracts} >= {
        "IVault",
        "MathLib",
        "BaseVault",
        "Vault",
    }
```

- [ ] **Step 2: Verify red**

Run: `.venv/bin/pytest tests/test_fresh_ingestion.py::test_compiles_fresh_repo_to_build_info -q`
Expected: FAIL because compilation is missing.

- [ ] **Step 3: Implement controlled `solc --standard-json`**

Build standard-json with embedded source content, deterministic optimizer/storage-layout/ABI/AST/methodIdentifiers output selection, remappings, and include paths limited to discovered import roots. Run only `[compiler, "--standard-json", "--allow-paths", <root>]`, bounded by timeout, with captured stdout/stderr. Write build-info JSON and failure evidence under the output root. Reject compiler absence, non-0.8.x compiler versions, malformed output, `errors` with severity `error`, missing AST, or unresolved imports.

- [ ] **Step 4: Verify green**

Run: `.venv/bin/pytest tests/test_fresh_ingestion.py::test_compiles_fresh_repo_to_build_info -q`
Expected: PASS with local `solc`.

### Task 3: Fresh Ingestion Service And CLI

**Files:**
- Modify: `src/forge_codegraph/service.py`
- Modify: `src/forge_codegraph/cli.py`
- Test: `tests/test_fresh_ingestion.py`

**Interfaces:**
- Produces: `ForgeCodeGraph.ingest_fresh() -> dict[str, object]`
- CLI adds `fresh-ingest` with optional `--compiler`.

- [ ] **Step 1: Write failing integration and CLI tests**

```python
def test_fresh_ingest_materializes_compiler_nodes_without_codegraph(phase2_repo: Path) -> None:
    result = ForgeCodeGraph(source=phase2_repo, workspace=phase2_repo).ingest_fresh()
    graph = SecurityGraph(phase2_repo / ".forge-codegraph/graph/security.db")
    assert result["codegraph_nodes_imported"] == 0
    assert graph.scalar("SELECT COUNT(*) FROM codegraph_nodes") == 0
    assert graph.scalar("SELECT COUNT(*) FROM security_nodes WHERE category='contract'") >= 4
```

- [ ] **Step 2: Verify red**

Run: `.venv/bin/pytest tests/test_fresh_ingestion.py::test_fresh_ingest_materializes_compiler_nodes_without_codegraph -q`
Expected: FAIL because `ingest_fresh` is missing.

- [ ] **Step 3: Implement service path**

Factor current compiler-unit/gap persistence into a shared private helper. Implement `ingest_fresh` to initialize/migrate, discover, compile, load bundle, capture source snapshot with compiler hashes and empty CodeGraph hashes, persist repository/scope, start an `ingest` run with no CodeGraph path/schema, persist compilation units and compiler security nodes, persist ABI crosswalks, persist compiler gaps and discovery/build metadata gaps, finish run, and fail the run explicitly on errors.

- [ ] **Step 4: Add CLI command**

Add `fresh-ingest` with `--compiler` and `--dry-run`. Dry run reports source/workspace/discovered files/remappings without writing the graph or invoking compile.

- [ ] **Step 5: Verify green**

Run: `.venv/bin/pytest tests/test_fresh_ingestion.py -q`
Expected: PASS.

### Task 4: Negative Tests

**Files:**
- Modify: `tests/test_fresh_ingestion.py`

**Interfaces:**
- Consumes: exceptions and evidence files from Task 2 and `ingest_fresh` failure status from Task 3.

- [ ] **Step 1: Add failure tests**

Cover malformed Solidity, unsupported Solidity version, missing compiler, missing dependency, unresolved import, duplicate/conflicting symbols where applicable, and compiler/build failure.

- [ ] **Step 2: Verify red/green per failure class**

Run each test before and after the matching implementation adjustment. Expected final command: `.venv/bin/pytest tests/test_fresh_ingestion.py -q` PASS.

### Task 5: Documentation And Phase Verification

**Files:**
- Modify: `README.md`
- Modify: `ARCHITECTURE.md`
- Modify: `docs/coverage-and-limitations.md`

**Interfaces:**
- Consumes implemented CLI/API names and observed test evidence.

- [ ] **Step 1: Update narrow Phase 2 docs**

Document fresh-ingestion architecture, supported layouts, local `solc --standard-json` assumptions, explicit failure behavior/evidence, provenance, CodeGraphAdapter compatibility role, and limitations.

- [ ] **Step 2: Run verification**

Run: `.venv/bin/pytest`
Run: `.venv/bin/ruff check src tests`
Run: `.venv/bin/mypy src`
Run a real CLI fresh ingestion against the Phase 2 fixture and inspect persisted graph counts.

- [ ] **Step 3: Report Phase 2 and stop**

Use the exact report headings required by the assignment and do not continue into Phase 3.
