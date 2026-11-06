# Forge CodeGraph — Current State

**As of:** 2026-09-07
**Status:** Qualified factual graph, bounded-query foundation, Milestone 4
audit coverage ledger, Milestone 5 local semantic retrieval, Milestone 6
human-gated AI-assisted investigation, and qualified Milestone 6.1 Solidity
source understanding and reconciliation.

## What is authoritative

Forge CodeGraph is a deterministic, evidence-backed Solidity code graph. Its
authoritative records are source snapshots, scopes, compilation units,
compiler/structural evidence, deterministically derived relationships, explicit
gaps, and explicitly attributed audit work. The graph does not assert that code
is safe, vulnerable, or exploitable.

The active sidecar schema is version 11. It records append-only analysis-run
lifecycle and supersession, snapshot/scope ownership, compilation-unit
provenance, factual security nodes and edges, evidence, coverage gaps,
detector-produced candidate findings, and a distinct append-only audit coverage
ledger. It also records immutable, snapshot/scope/model-scoped local semantic
indexes, exact source/evidence chunks, and normalized embeddings.
M6 records separately scoped investigation context, invocation, encrypted
transcript, proposal-provenance, operator-action, claim, and re-encryption
evidence. M6.1 adds immutable dependency-aware model-read worklists/events and
append-only reconciliation records/references. These records are not graph
facts, human audit coverage, assessments, review state, or finding-validation
state.

## Available interfaces

- Fresh Solidity ingestion is compiler-backed and does not require a historical
  CodeGraph sidecar. Solidity declaration authority comes from compiler output;
  fresh discovery no longer treats handwritten declaration regexes as factual
  authority.
- Compiler function facts may carry exact canonical signatures and selectors
  when explicit solc parameter type evidence matches `evm.methodIdentifiers`.
  ABI-to-compiler overload crosswalks prefer that exact identity; name-only
  compatibility fallback remains explicitly `needs-review`.
- Analysis preserves unresolved or unsupported behavior as gaps rather than
  inferring graph facts.
- The public query interface is bounded and read-only. It supports callers,
  callees, state access, external calls, privileged functions, dependencies,
  upgrade paths, and bounded paths with snapshot/scope binding and provenance.
- Snapshot-bound `source_manifest` and `source_read` services expose bounded
  compiler-backed Solidity structure and exact source bytes only after verifying
  the recorded source path, scope membership, byte range, and SHA-256 hash.
- The coverage report presents graph limitations and audit coverage separately.
  The explicit `coverage record` operation records attributed audit work for a
  chosen snapshot/scope; it never advances coverage from detector, ingest, graph,
  model-read, or reconciliation activity.
- Local semantic retrieval provides bounded build, status, query, and benchmark
  operations over source and evidence corpora. It uses a deterministic test
  provider or local-loopback Ollama only, preserves exact source/evidence
  provenance, and rejects stale or cross-boundary/model indexes. Similarity is
  retrieval guidance only and cannot mutate graph facts, coverage, assessments,
  or findings.
- The selected operational Ollama model is `embeddinggemma`. The CLI continues
  to require `--model embeddinggemma` explicitly, rather than applying an
  implicit default, so each index and query remains bound to its full persisted
  model identity.
- AI-assisted investigation uses named provider profiles and a provider-neutral
  invocation service. Its fixed bounded tool surface includes graph, semantic,
  exact-reference, source-manifest, source-read, and model-worklist-next
  operations. Snapshot/scope boundaries are service-owned, not provider-owned.
- Exact rendered prompts and observable responses remain AES-256-GCM encrypted
  locally with an operator-supplied key; exact plaintext hashes and provenance
  are retained separately from credentials.
- Solidity source text supplied to a provider is kept out of durable plaintext
  investigation context rows. Durable records retain source/range/hash
  provenance; provider-visible source text flows through the encrypted prompt or
  encrypted tool-turn transcript custody path.
- Dependency-aware model-read worklists persist model-reading progress separately
  from Milestone 4 human audit coverage. Worklist item state and reprioritization
  are derived from append-only events and cannot advance coverage or findings.
- Reconciliation compares one bounded model interpretation with deterministic
  graph/compiler/source evidence and records exactly one of `MATCHED`,
  `GRAPH_GAP`, `MODEL_UNSUPPORTED`, or `AMBIGUOUS`. Gap-driven outcomes require
  explicit, boundary-validated coverage-gap references; reconciliation never
  invents graph edges or changes authoritative graph/M4/finding state.
- Only explicit operator acceptance can persist an M6 `observation` or
  `hypothesis`. Acceptance atomically records protected accepted text and
  independently validated references. Dismissal and rejection create no claim;
  transcript re-encryption is append-only. Neither providers nor claims can
  mutate graph facts, coverage, assessments, review state, findings, or
  validation.

## Deliberately not implemented

- Autonomous confirmation, candidate/validated transitions, and AI authority
  over graph truth, coverage, assessment, review, or findings.
- Autonomous whole-repository auditing or any claim that model-read completion
  constitutes human audit coverage or vulnerability validation.
- Persisted path coverage and an audit-category taxonomy.
- Automatic vulnerability confirmation, raw-SQL access for consumers, and
  detector-led assertions of audit coverage.

## Documentation status

Historical engineering inventories and earlier Phase 4 qualification reports
are retained under `docs/engineering/history/` and
`docs/qualification/archive/`. They describe their recorded dates and are not
current architecture or qualification claims. The active direction is the
[refactored roadmap](REFACTORED_ROADMAP.md).
