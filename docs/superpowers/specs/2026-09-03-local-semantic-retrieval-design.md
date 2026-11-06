# Local Semantic Retrieval Design

**Date:** 2026-09-03
**Status:** Approved for Milestone 5 implementation

## Purpose and boundary

Milestone 5 adds local semantic retrieval over a fixed Forge CodeGraph source
snapshot. It helps an investigator locate source and evidence; it is not a
graph-analysis, coverage, assessment, finding, or AI-investigation feature.

Every returned result is an attributable retrieval candidate. It contains an
exact source or evidence reference and a similarity score, never a security
claim. No retrieval operation may insert, update, or delete rows in
`security_nodes`, `security_edges`, `evidence`, `coverage_gaps`,
`security_findings`, `audit_coverage_events`, or
`audit_coverage_event_references`.

Milestone 6 remains out of scope. In particular, this milestone has no chat
model, prompt construction, hypothesis creation, detector expansion, or
automatic finding validation.

## Architecture

The security sidecar moves to schema version 9. Semantic data is isolated in
three new tables:

- `semantic_indexes` identifies one build by snapshot, scope, corpus
  fingerprint, chunking configuration fingerprint, and complete embedding
  model identity. It stores `provider`, requested model/tag, resolved model
  digest or version, embedding dimension, and normalization semantics.
- `semantic_chunks` stores deterministic source or evidence corpus items for
  one index. Each source item records the snapshot file path, UTF-8 character
  offsets, one-based line span, source-file SHA-256, chunk-content SHA-256,
  deterministic ordinal, and chunk identity. Each evidence item records the
  exact evidence ID, owning edge ID, edge-derived repository/snapshot/scope
  boundary, file/span when present, canonical detail/content SHA-256, and
  deterministic identity.
- `semantic_embeddings` stores exactly one normalized vector for each chunk,
  with its dimension and canonical JSON encoding. It does not share vectors
  between indexes.

`semantic_indexes` is append-only once a build completes. A completed index is
never rebuilt in place: a coherent rebuild creates a new index identity. A
persisted lifecycle state may be tightened from `ready` to `stale` or
`invalid` as an optimization or diagnostic, but it is not a trust flag. Every
read recomputes and checks the snapshot/corpus/chunk/model compatibility that
made the index ready. A stale or inconsistent index always fails closed; it
cannot become ready again without a new coherent build.

The implementation uses SQLite for durable metadata and vectors and a
deterministic in-process cosine/dot-product scan. This is intentionally a
bounded local index, not an external vector database or approximate-nearest-
neighbour service. Queries cap requested results and corpus candidates, sort by
descending score and then chunk ID, and return a `truncated` flag when a bound
applies.

## Corpus construction

The source corpus includes only in-scope Solidity files listed by
`snapshot_files` for the requested snapshot and scope. Before chunking, the
builder resolves each path under the snapshot's recorded source root, rejects
path escape, reads the UTF-8 source, and verifies its SHA-256 equals the
persisted snapshot-file content hash. Missing, non-UTF-8, or hash-mismatched
files make the build fail; the builder does not silently use current working
tree content.

The source chunker is deterministic and versioned. Its configuration has a
fixed maximum character length and overlap; chunk order is file path followed
by character offset. The configuration and chunker version form part of the
index identity. A source chunk records its exact half-open character range and
line span, so a caller can return to the immutable source snapshot.

The evidence corpus is built from evidence rows owned by the requested
snapshot/scope through their security edge. Its canonical text includes the
evidence source, exact evidence ID, edge ID, file and span when available, and
canonicalized `detail_json`. Evidence that is absent, malformed, or outside
the selected boundary is rejected rather than guessed. Evidence rows are not
claims of vulnerability; their descriptions are retrieval text only.

The corpus fingerprint is a SHA-256 of canonical, sorted source and evidence
chunk identities and content hashes. It is recomputed before build completion
and before every status/query/benchmark read.

## Embedding providers and model identity

`EmbeddingProvider` is a narrow protocol with a provider identity, requested
model, resolved model identity, normalization semantics, and an `embed()`
operation. The production provider is local Ollama only, using its local HTTP
API. It resolves the requested tag through Ollama metadata where available and
captures the model digest/version. If Ollama cannot supply a stable resolved
identity, the build fails rather than treating a mutable display tag as a
model version.

The requested tag and resolved digest/version are both persisted. A query uses
the complete stored model identity; callers cannot substitute a different
model. Every provider output must be finite, non-empty, have the stored
dimension, and be normalized to unit length under the stored normalization
semantics. Zero vectors, dimension changes, non-finite values, provider/model
mismatches, and mixed-model vectors hard-fail.

`nomic-embed-text:v1.5` and `embeddinggemma` are supported as independently
built Ollama model configurations. They are evaluated by the same benchmark
contract and are never combined in one index or query result.

Ordinary tests use a deterministic fake embedding provider. It derives stable,
fixed-dimension vectors from input text without network access, so test results
do not depend on Ollama or installed models.

## Public retrieval contract

The public service exposes four bounded operations:

- `build(snapshot_id, scope_id, provider, chunking)` creates a new index from
  verified source and evidence corpus material.
- `status(index_id, snapshot_id, scope_id)` returns immutable identity,
  recomputed compatibility, and a derived readiness verdict.
- `query(index_id, snapshot_id, scope_id, text, max_results)` embeds text with
  the index's exact model configuration and returns exact chunk provenance,
  scores, and truncation information.
- `benchmark(index_id, snapshot_id, scope_id, questions, max_results)` runs a
  maintained audit-question corpus and returns recall-at-k, per-query and
  aggregate latency, process resource measurements, model identity, and corpus
  identity.

The CLI mirrors these operations under `semantic build`, `semantic status`,
`semantic query`, and `semantic benchmark`. It accepts no raw SQL and emits
JSON-safe values. Query and benchmark require explicit index, snapshot, and
scope IDs, then verify they match exactly.

Benchmark questions name their expected source locations or evidence IDs, not
similarity thresholds. A result counts as a recall hit only when one of those
exact references appears within the requested result bound. Reported timing is
measured with a monotonic clock; local resource reporting uses standard-library
process CPU and resident-set metrics where the platform exposes them.

## Failure behavior and invariants

- A source hash, corpus fingerprint, chunk fingerprint, provider identity,
  model identity, normalization semantics, or dimension mismatch rejects the
  operation without returning results.
- An index for another snapshot or scope cannot be queried, even if a chunk ID
  or source path happens to match.
- A stale index cannot be made ready by changing a lifecycle field; only a new
  build with coherent immutable identity may be ready.
- Retrieval writes only the three semantic tables. It cannot create graph
  facts, coverage events, assessment outcomes, review state, or findings.
- All IDs, corpus order, tie-breaking, canonical JSON, and hashes are
  deterministic for the same snapshot, chunking configuration, and model
  configuration.

## Verification

Tests cover schema migration, source/evidence provenance, deterministic chunk
and index identities, stale rejection, model/dimension/normalization rejection,
cross-snapshot and cross-model rejection, bounded stable ranking, CLI JSON
contracts, and benchmark identity/recall/latency reporting. Mutation-guard
tests snapshot the authoritative graph, coverage, and finding row counts before
each semantic operation and prove they remain unchanged.

Qualification uses the approved linked-worktree commands: Ruff check, Ruff
format check, strict mypy, the complete pytest suite without a `PYTHONPATH`
override, and `git diff --check`.
