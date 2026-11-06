# Forge CodeGraph — Refactored Roadmap

## North star

Forge CodeGraph is a deterministic evidence system for Solidity code.  Its
primary output is an explainable graph, not a collection of detector verdicts.
Every fact must identify its source, derivation, scope, and limitations.

## Milestone 0 — Qualification recovery

**Outcome:** A complete test run is meaningful again.

- Restore append-only analysis-run lifecycle and explicit supersession.
- Re-run the identity install/CLI/workspace checks; close only active identity
  mismatches.
- Reconcile schema and documentation with the actual supported sidecar.

**Gate:** `pytest -q -x`, Ruff, mypy, and package/CLI checks pass.  No
unexplained skip or stale qualification report remains.

## Milestone 1 — Factual graph contract

**Outcome:** Structural and semantic graph rows answer “why does this exist?”

- Classify edges as compiler-direct, structural, or semantic-derived.
- Persist exact compiler evidence IDs where available; preserve source range,
  snapshot, scope, compilation unit, analyzer, confidence, and status.
- Make uncertainty a coverage gap or unresolved relationship.
- Publish an acceptance matrix for every supported node and relationship.

**Gate:** Purpose-built fixtures prove positive, negative, source-location,
provenance, determinism, and idempotence cases for the supported graph.

## Milestone 2 — Semantics freeze

**Outcome:** The supported Phase 4 relationship set is stable enough for
auditor use.

- Keep execution, state, value, authority, and proxy facts evidence-backed.
- Resolve only compiler-identifiable aliases and dispatches.
- Record explicit gaps for multi-hop aliases, unresolved dynamic targets,
interprocedural effects, and unsupported storage indirection.

**Gate:** No new semantic relationship is added without its complete fixture
matrix.  Detector expansion is paused except where needed to prove the graph
contract.

## Milestone 3 — Bounded graph query engine

**Outcome:** A human auditor can use the graph without raw SQL.

- Provide fixed read-only operations for callers, callees, state readers and
writers, external calls, privileged functions, dependencies, upgrade paths,
and bounded paths.
- Require snapshot/scope binding, stable ordering, depth/result limits, cycle
protection, provenance, and truncation reporting.
- Expose those operations via a narrow library API and CLI JSON output.

**Gate:** Query tests cover valid, invalid, empty, cyclic, oversized, and
provenance-bearing results.  There is no public SQL execution surface.

## Milestone 4 — Audit coverage ledger

**Outcome:** The product can state precisely what graph-supported audit work
has and has not occurred.

- Start with contracts, functions, and state variables as the canonical audit
  subject universe. Derive `UNSEEN` when a subject has no audit events.
- Record append-only, explicitly human-authorized audit events. Ingest, graph
  analysis, detector execution, and finding insertion must never create or
  advance an audit-coverage event.
- Derive coverage state as `UNSEEN`, `INSPECTED`, or `INVESTIGATED`.
- Record its assessment outcome separately as `UNASSESSED` or
  `NO_ISSUE_IDENTIFIED`; the latter never means a subject is safe.
- Record review state separately as `NONE` or `REQUIRES_REVIEW`. A review
  requirement includes a reason and cites a gap, unresolved relationship, or
  other evidence where available.
- Coverage records may reference zero or more investigations or findings, but
  finding lifecycle remains separate: `OBSERVATION`, `HYPOTHESIS`,
  `CANDIDATE`, and `VALIDATED`.
- Defer path coverage until Forge has a canonical persisted path identity, and
  defer category coverage until it has a dedicated audit-category taxonomy.
- Make unsupported graph areas visible as unassessed coverage, not a clean
  result.

**Gate:** Coverage is reproducible for a fixed snapshot and cannot be inferred
from a detector merely having run. A finding reference cannot by itself change
coverage state, assessment outcome, or review state.

## Milestone 5 — Local semantic retrieval

**Outcome:** Investigators can retrieve relevant source and evidence efficiently
without treating similarity as an authoritative graph fact.

- Build a snapshot-scoped vector index over Solidity source chunks and
  evidence descriptions. Start by evaluating locally hosted embedding models,
  including `nomic-embed-text:v1.5` and `embeddinggemma`.
- Bind every vector to its snapshot, source hash, file and source span,
  chunking configuration, and embedding-model version. Vectors from different
  models or snapshots are never mixed.
- Rebuild or invalidate the index when its source snapshot changes. Retrieval
  returns exact source locations and evidence references, not security claims.
- Evaluate retrieval against a maintained set of audit questions before
  selecting an active model. Measure correct-source recall, latency, and local
  resource use.

**Gate:** A fixed snapshot, model configuration, and corpus produce attributable
retrieval results; stale or cross-snapshot chunks cannot be returned. Similarity
results cannot create or mutate authoritative graph facts, audit coverage, or
validated findings.

## Milestone 6 — Human-gated AI-assisted investigation

**Outcome:** A named provider profile can receive bounded, attributable graph,
source, and retrieval context and return non-authoritative proposals without
gaining any authority over Forge records.

- The provider-neutral invocation service enforces explicit
  repository/snapshot/scope context, profile policy, credential isolation, and
  bounded read-only graph/retrieval/source/worklist operations before an adapter
  sees a request.
- Exact rendered prompts and observable responses are AES-256-GCM encrypted
  locally with operator-held keys; hashes, model/profile identity, and
  provenance remain inspectable without exposing keys or transcript plaintext.
- Durable proposal rows contain provenance only. An operator must explicitly
  accept one before Forge atomically persists an `observation` or `hypothesis`,
  protected accepted text, and independently resolved references. Dismissal and
  rejection create no claim, and re-encryption appends linked ciphertext rather
  than replacing historical evidence.
- M6 has no `candidate` or `validated` transition. Graph facts, coverage,
  assessment, review state, findings, and validation remain outside provider and
  M6-claim write authority.

### M6.1 — Solidity source understanding and reconciliation

**Qualified:** 2026-09-07. M6.1 strengthens source understanding beside the
authoritative graph; it does not move model reasoning into graph authority.

- Solidity declaration facts are compiler-authoritative. Fresh repository
  discovery retains only bounded import/bootstrap responsibilities rather than
  handwritten declaration parsing as factual authority.
- Snapshot-bound source manifests and reads are deterministic, bounded, and
  SHA-256 verified against the recorded source snapshot before Solidity text is
  exposed.
- Dependency-aware model-read worklists persist multi-invocation progress using
  immutable items plus append-only events. Model-read state is separate from
  Milestone 4 human audit coverage and cannot advance findings or graph facts.
- The M6 tool surface is fixed and bounded: graph query, semantic query, exact
  reference, source manifest, source read, and model worklist next. Providers do
  not select repository/snapshot/scope boundaries or receive filesystem/SQL/shell
  authority.
- Provider-visible Solidity source is excluded from durable plaintext context
  rows and travels only through encrypted prompt/tool-turn transcript custody.
- Reconciliation records one deterministic outcome — `MATCHED`, `GRAPH_GAP`,
  `MODEL_UNSUPPORTED`, or `AMBIGUOUS` — with exact query/source/evidence
  provenance. Gap outcomes require explicit boundary-validated gap references
  and never invent graph facts.
- ABI/compiler overload crosswalks prefer compiler-owned canonical signatures
  and selectors. Name-only compatibility fallback is explicitly `needs-review`
  rather than being treated as equivalent evidence.
- The sidecar schema is version 11, adding separate model-read and reconciliation
  provenance without changing provider authority over graph/M4/finding state.

**Gate:** Profile, custody, context, adapter, proposal-provenance, operator
acceptance, CLI, and no-mutation tests pass. No AI-produced output can mutate
authoritative graph facts or become a confirmed vulnerability automatically.

## Deliberately deferred

- Broad detector catalogues and detector competitions.
- General symbolic execution and unrestricted whole-program data flow.
- Red/Blue/auditor-agent orchestration and report-generation agents.
- Non-Solidity language support.
- Any raw database access granted to an AI consumer.
