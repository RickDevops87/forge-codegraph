# Local Semantic Retrieval Implementation Plan

> **For Codex:** Execute only in the linked
> `milestone5-local-semantic-retrieval` worktree.  Do not alter historical
> documents, Milestone 4 coverage/assessment/finding semantics, or begin M6.

**Goal:** Implement snapshot- and model-scoped local retrieval of Solidity
source and evidence descriptions without making similarity authoritative.

**Specification:**
`docs/superpowers/specs/2026-09-03-local-semantic-retrieval-design.md`

1. Write deterministic tests first for identity, source/evidence provenance,
   snapshot/model isolation, stale rejection, bounded/invalid queries,
   dimension mismatch, JSON output, and zero mutation of authoritative tables.
2. Add schema v9's retrieval-only index/chunk/vector tables and transactional
   v8 migration.  Keep them unreferenced by graph, coverage, and finding
   tables.
3. Add a narrow `semantic.py` module containing typed model/chunk/index
   contracts, deterministic line chunking, fake and local-Ollama providers,
   fail-closed coherence checks, SQLite persistence, and bounded cosine search.
4. Expose only fixed service and `semantic build|status|query|benchmark` CLI
   operations.  No raw SQL, active-snapshot default, hosted provider, or
   automatic rebuild on query.
5. Update current schema/state documentation, then run targeted tests and the
   required repository qualification commands.  Run live Ollama evaluation
   only if both requested local models are reachable; report it separately.
+

## Execution detail

The original five-point outline is correct and remains the summary. The
following tasks make it executable without redesigning the approved boundary.

### Task 1: Test and add semantic contracts

Files: create src/forge_codegraph/semantic.py; modify
src/forge_codegraph/domain.py; create tests/test_semantic_retrieval.py.

- [ ] Write failing tests for immutable model identity, deterministic fake
  vectors, unit normalization, and rejection of missing resolved model identity,
  zero vectors, non-finite values, and dimension changes.
- [ ] Run /home/makitu/forge-codegraph/.venv/bin/pytest -q
  tests/test_semantic_retrieval.py -x and confirm it fails because contracts do
  not exist.
- [ ] Add EmbeddingModelIdentity with provider, requested_model,
  resolved_model, dimension, and l2-unit-v1 normalization; an
  EmbeddingProvider protocol; typed build/query/benchmark requests; and
  fake/local-Ollama providers. The fake provider deterministically hashes text
  into finite unit vectors. Ollama uses loopback HTTP only and requires a
  resolved digest/version.
- [ ] Re-run the narrow test and commit the three named Task 1 paths with
  message feat: add local embedding provider contracts.

### Task 2: Test and add schema v9

Files: modify src/forge_codegraph/db.py, tests/test_migrations.py, and
docs/schema.md.

- [ ] Write a failing v8 migration test that asserts version 9 has exactly the
  new semantic_indexes, semantic_chunks, and semantic_embeddings tables while
  preserving an audit event.
- [ ] Run /home/makitu/forge-codegraph/.venv/bin/pytest -q
  tests/test_migrations.py -x and confirm it fails at version 8.
- [ ] Add v9 schema/migration. The index unique identity comprises snapshot and
  scope, provider, requested/resolved model, dimension, normalization, chunker
  fingerprint, and corpus fingerprint. Chunks have kind source or evidence,
  index ordinal, identity/content hashes, and exact provenance. Embeddings key
  by chunk ID with dimension plus canonical vector JSON. The v8-to-v9 migration
  takes an immediate transaction and rolls back fully.
- [ ] Re-run migration tests and commit the three named Task 2 paths with
  message feat: add semantic retrieval schema.

### Task 3: Build the verified corpus

Files: modify src/forge_codegraph/semantic.py, src/forge_codegraph/db.py, and
tests/test_semantic_retrieval.py.

- [ ] Write failing tests that a repeated coherent build retains the same index
  identity, source chunks retain exact source hash/span, evidence chunks retain
  exact evidence/edge/detail hashes, and a changed file rejects the build with
  no partial semantic index.
- [ ] Run the semantic test file and confirm the new build test fails.
- [ ] Build only in-scope Solidity snapshot_files below the recorded source
  root. Reject traversal, invalid UTF-8, missing paths, and SHA-256 mismatch.
  Chunk by a versioned deterministic character limit/overlap and record
  character offsets plus one-based line spans. Build evidence text only through
  matching edge snapshot/scope ownership; canonicalize detail JSON. Sort source
  chunks by path/offset and evidence chunks by ID before deriving the corpus
  fingerprint.
- [ ] Insert a complete index/chunk/vector set in one immediate transaction.
  Return an already completed coherent immutable index; changed identity
  produces a distinct index.
- [ ] Re-run tests and commit the three named Task 3 paths with message feat:
  build deterministic semantic corpora.

### Task 4: Derive freshness and run bounded retrieval

Files: modify src/forge_codegraph/semantic.py and
tests/test_semantic_retrieval.py.

- [ ] Write failing tests for snapshot/scope mismatch, model/dimension mismatch,
  stale source or evidence corpus, max-result validation, deterministic
  tie-breaking, and truncation.
- [ ] Run the semantic test file and confirm these tests fail.
- [ ] Implement status(index_id, snapshot_id, scope_id) and
  query(SemanticQueryRequest). Both recompute every authoritative corpus
  fingerprint and compare stored snapshot/scope/provider/model/dimension/
  normalization/chunker fields. A stored stale value may accelerate rejection,
  but no lifecycle flag may make an incoherent index queryable. Reject before
  vector load, rank by descending score then chunk ID, and cap at 100 results.
- [ ] Re-run tests and commit the two named Task 4 paths with message feat: add
  bounded semantic retrieval.

### Task 5: Fixed service, CLI, and benchmark interfaces

Files: modify src/forge_codegraph/service.py, src/forge_codegraph/cli.py,
src/forge_codegraph/semantic.py, tests/test_cli.py, and
tests/test_semantic_retrieval.py; create
tests/fixtures/semantic_benchmark_questions.json.

- [ ] Write failing tests for ForgeCodeGraph semantic build, status, query, and
  benchmark operations; CLI JSON output must include exact provenance. Snapshot
  graph/coverage/assessment/finding row counts before all four operations and
  assert they are unchanged afterwards.
- [ ] Run semantic and CLI tests; confirm they fail because public operations do
  not exist.
- [ ] Expose only semantic build, status, query, and benchmark. Build accepts
  the local Ollama model request; query and benchmark require index, snapshot,
  and scope. No raw SQL or automatic rebuild is exposed. Benchmark questions
  name exact file/span or evidence references and report recall-at-k, monotonic
  wall latency, process CPU/resident-set metrics where available, and index/
  model/corpus identity.
- [ ] Re-run tests and commit the named Task 5 paths with message feat: expose
  local semantic retrieval.

### Task 6: Qualify and document

Files: modify docs/schema.md, docs/engineering/CURRENT_STATE.md,
docs/engineering/REFACTORED_ROADMAP.md, and docs/coverage-and-limitations.md.

- [ ] Document schema v9, immutable identity, local-only Ollama, stale
  rejection, source/evidence attribution, and the non-authoritative boundary.
- [ ] Run deterministic tests without Ollama:
  /home/makitu/forge-codegraph/.venv/bin/pytest -q
  tests/test_semantic_retrieval.py tests/test_migrations.py tests/test_cli.py -x.
- [ ] If both local models are reachable, benchmark separately built
  nomic-embed-text:v1.5 and embeddinggemma indexes. Report identity, recall,
  latency, and resource use separately; do not select a model if either could
  not be evaluated.
- [ ] Run Ruff check, Ruff format check, strict mypy with MYPYPATH pointing to
  this worktree source, the full pytest suite without PYTHONPATH, and git diff
  --check. Stage only named documentation paths for the focused final commit.

## Plan review

The plan now covers every approved M5 constraint: immutable index/model
identity, derived rather than trusted freshness, source/evidence provenance,
local-only providers, fake-provider tests, cross-boundary rejection, bounded
ranking, benchmark identity/metrics, and zero mutation of authoritative Forge
tables. It does not begin Milestone 6.
