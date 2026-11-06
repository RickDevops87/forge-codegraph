# Sidecar schema

Schema version 10 contains:

| Table | Purpose |
|---|---|
| `schema_versions` | Forge migration state |
| `engagements` | Stable target identity and engagement metadata |
| `source_snapshots` / `snapshot_files` | Source kind, origin, manifests, nullable commit, dirty digest, and file hashes |
| `scopes` | Authorized allowlist, selected files, target metadata, and manifest hash |
| `repositories` | Snapshot-owned source observation retained for compatibility |
| `compilation_units` | Per-build artifact hash, compiler version, settings, and remappings |
| `analysis_runs` | Snapshot/scope-owned ingest/analyze lifecycle, bounded errors, and explicit supersession lineage |
| `codegraph_files` / `codegraph_nodes` / `codegraph_edges` | Normalized read-only upstream structural evidence |
| `codegraph_unresolved` | Upstream unresolved references |
| `compiler_codegraph_crosswalk` | Explicit structural/compiler matches and ambiguity |
| `abi_compiler_crosswalk` | Canonical ABI-to-function mapping and ambiguity |
| `analysis_run_*` mappings | Many-to-many ownership of idempotent facts by every run that reproduced them |
| `security_nodes` | In-scope and dependency-context security entities |
| `security_edges` | Evidence-backed, scope-owned security relationships |
| `evidence` | Exact location, compilation unit, artifact hash, and detail per edge |
| `coverage_gaps` | Missing, unsupported, ambiguous, or unresolved analysis facts |
| `security_findings` | Detector-produced candidate findings with provenance and validation status; not confirmed vulnerabilities |
| `audit_coverage_events` | Append-only, operator-invoked audit work for canonical contract/function/state-variable subjects |
| `audit_coverage_event_references` | Typed, boundary-verified links from audit work to a gap, edge, evidence record, or candidate finding |
| `semantic_indexes` | Immutable snapshot/scope/model/chunk-configuration-bound local retrieval indexes |
| `semantic_chunks` | Deterministic source and evidence corpus chunks with exact provenance |
| `semantic_embeddings` | Locally stored normalized vectors bound to one semantic index and chunk |
| `investigations` | Explicit repository/snapshot/scope-bound investigation purpose and operator |
| `investigation_context_items` | Ordered, invocation-bound graph/retrieval/reference/tool context evidence |
| `investigation_invocations` | Provider-profile/model metadata, hashes, lifecycle, and safe failure metadata |
| `investigation_proposals` | Non-authoritative proposal provenance bound to one invocation/response hash |
| `investigation_encrypted_bodies` | Immutable AES-256-GCM prompt, response, accepted-text, and rationale bodies |
| `investigation_operator_actions` | Explicit operator accept/dismiss/reject decisions |
| `investigation_claims` / `investigation_claim_references` | Human-accepted observation/hypothesis and coherent local references |
| `investigation_reencryption_events` | Append-only old-to-new encrypted-body key-rotation history |

There is intentionally no confirmed-vulnerability table. `security_findings`
stores candidates, including severity and validation-status metadata, but does
not assert that any candidate is a confirmed vulnerability.

Audit coverage is a separate ledger, not a graph limitation or finding
lifecycle. It stores only `inspected` or `investigated` events; `unseen` is
derived for canonical subjects with no events. Assessment outcome and review
state are independent dimensions. A `no_issue_identified` assessment requires
an investigation and a non-blank work summary, and never asserts the subject
is safe. A review-required event has a separate non-blank review reason.

Each audit event records its subject, derived repository identity, explicitly
selected snapshot/scope boundary, per-subject sequence, work summary, actor
attribution, and timestamp. The database enforces unique per-subject sequence
allocation under an immediate single-writer transaction. Typed references have
one target each, cannot repeat a target within an event, and must prove the
same repository/snapshot/scope boundary; evidence inherits that boundary from
its security edge.

Schema version 8 corrects the SQLite review-required constraint so a
`requires_review` event cannot use a `NULL` review reason. The transactional
v7-to-v8 migration rebuilds the two ledger tables, preserves valid ledger rows
and references, and rejects pre-existing invalid review-required rows rather
than silently inventing or weakening their evidence.

Schema version 9 adds local semantic retrieval. An index identity binds the
snapshot/scope boundary, selected corpora, corpus fingerprint, chunking
configuration, and complete embedding-model identity (provider, requested
model, resolved digest/version, dimension, and normalization semantics).
Source chunks preserve the exact recorded source hash, path, offsets, and
lines. Evidence chunks preserve their evidence and edge IDs plus inherited
snapshot/scope provenance and a deterministic content/detail hash. Stored
vectors are normalized and can only join chunks in the same index. A retrieval
index is not a graph fact: it cannot create or change graph records, audit
coverage, assessments, or findings.

Schema version 10 adds M6 AI-assisted investigation evidence without changing
graph, coverage, assessment, review, finding, or validation semantics. Provider
output first produces only a minimal durable proposal-provenance tuple. An
operator acceptance transaction then writes an action, encrypted accepted text,
an `observation` or `hypothesis` claim, and all independently boundary-checked
references together or not at all. Dismissal and rejection create no claim.
Encrypted bodies persist only non-secret key identity, AEAD metadata,
ciphertext, and hashes; keys and provider credentials are never stored.
Re-encryption retains the old body, creates a distinct new body, and links them
with an immutable event. M6 cannot create `candidate` or `validated` state or
mutate M0–M5 authority.

Security edges retain stable ID, source and optional target, relationship,
repository/snapshot/scope/compilation-unit identity, nullable commit, exact
operation location, evidence source, confidence, validation status, analyzer
version, analysis run, metadata, and timestamp. They also retain a
`derivation_kind` (`compiler_direct`, `structural`, or `semantic_derived`) and
sorted `evidence_node_ids_json` for the supporting compiler AST nodes. Null or
ambiguous targets are paired with gaps.

Migration from v1 is ordered and transactional. Existing rows receive
non-destructive legacy snapshot and scope ownership, IDs are preserved, foreign
keys are checked, and SQLite integrity is verified. The sidecar uses a
five-second busy timeout. Migrations take an immediate single-writer lock;
normal reads may run concurrently, while writers retry within that bounded
window.

The full controlled category and relationship registries live in
`forge_codegraph.domain` and are duplicated as SQLite `CHECK` constraints so
invalid arbitrary strings fail at both boundaries.
