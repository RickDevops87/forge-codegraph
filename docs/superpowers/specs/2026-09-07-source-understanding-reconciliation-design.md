# Milestone 6.1: Source Understanding and Reconciliation Design

**Date:** 2026-09-07
**Status:** Approved direction; formal implementation contract
**Scope:** Compiler-authoritative source reading, dependency-aware model worklists, model-read provenance, and graph/model reconciliation

## 1. Purpose and authority boundary

M6.1 adds a source-understanding lane beside the deterministic Forge CodeGraph. The model reads the original Solidity snapshot through bounded services, builds a dependency-aware understanding of relevant code, and proposes source-backed interpretations. It never becomes an authority over graph facts.

The enduring authority chain is:

```text
immutable Solidity snapshot
  -> exact-version solc facts and deterministic graph
  -> bounded source manifest / source reads
  -> model reading worklist and non-authoritative interpretations
  -> deterministic graph/model reconciliation
  -> operator investigation and manual verification
  -> separate candidate / validated finding lifecycle
```

Compiler-derived facts remain authoritative for Solidity structure. Model output remains observation or hypothesis material only. A reconciliation mismatch is a review target, not permission to invent or overwrite a graph edge.

M6.1 must not mutate M4 human audit coverage, assessment outcome, review state, existing graph facts/evidence, or finding validation state.
## 2. Goals

M6.1 must:

- reduce handwritten Solidity syntax interpretation in fresh ingestion wherever compiler authority can replace it;
- expose a snapshot/scope-bound `SourceManifestService` over compiler-authoritative source structure;
- expose a hash-verifying `SourceReadService` that returns exact Solidity text only from the fixed snapshot;
- persist a dependency-aware model-reading worklist across bounded invocations;
- maintain model-read coverage separately from human audit coverage;
- reconcile model interpretations against deterministic graph/compiler evidence using explicit outcomes;
- tighten ABI-to-compiler overload resolution using compiler-owned signatures/selectors rather than model judgment; and
- preserve M6 provider, credential, transcript, context, and operator-acceptance boundaries.

## 3. Explicit non-goals

M6.1 does not:

- rewrite Forge CodeGraph in Solidity or replace Python orchestration/persistence;
- give a model arbitrary filesystem, SQL, shell, Foundry, RPC, wallet, or network authority;
- allow a model to insert, modify, or delete authoritative graph nodes or edges;
- allow model reading to advance `UNSEEN` / `INSPECTED` / `INVESTIGATED` human audit coverage;
- auto-create `CANDIDATE` or `VALIDATED` findings;
- add a broad new detector catalogue;
- add autonomous exploit execution or report generation; or
- remove deterministic gaps merely because a model proposes a plausible interpretation.
## 4. Architecture

```text
SourceSnapshot + Scope
        |
        +--> exact-version solc / CompilerArtifactAdapter
        |         |
        |         +--> authoritative graph facts
        |         +--> SourceManifestService
        |
        +--> SourceReadService --hash/range verification--> exact Solidity text
                  |
                  v
          model-reading worklist
                  |
            bounded M6 calls
                  |
          source-backed proposals
                  |
                  v
        ReconciliationService
          |       |       |
       MATCHED  GRAPH_GAP MODEL_UNSUPPORTED / AMBIGUOUS
                  |
                  v
             operator review
```

The source-reading lane and graph lane consume the same immutable snapshot and explicit scope. They are independent enough to challenge each other, but every model-visible source read is locally verified before transport.
## 5. Compiler authority and fresh ingestion

`fresh.py` may discover repository layout, configured roots, remappings, candidate source files, and local dependency paths. It should not claim Solidity declaration semantics when the exact compiler can establish them.

The current pre-compile declaration regex is therefore transitional. M6.1 removes `FreshRepository.declarations` as a security-semantic authority and moves declaration identity to compiler output. Tests that currently prove regex declaration extraction must be rewritten to prove compiler-backed declaration discovery or explicit pre-compile inventory behavior.

Import resolution is a bootstrap problem because dependency closure is needed before compilation. M6.1 may retain a narrow pre-compile import locator only where required to assemble compiler input, but it must be classified as discovery rather than semantic evidence. Compiler `ImportDirective` output is the authoritative import relationship after compilation.

No pre-compile regex result may create an authoritative graph node, edge, coverage assertion, or security conclusion. If bootstrap discovery and compiler output disagree, the compiler result wins and the disagreement is recorded as a gap or ingestion failure as appropriate.

## 6. Source manifest interface

Add `SourceManifestService(graph, snapshot_id, scope_id)` with fixed read-only operations. It returns compiler-authoritative structure for the explicit snapshot/scope only.

The manifest must include, where available:

- source files and content hashes;
- contracts, interfaces, and libraries;
- inheritance and linearization identities;
- functions with AST identity, visibility, mutability, parameters, returns, and canonical ABI signature when applicable;
- modifiers and modifier use;
- state variables and storage metadata;
- imports and using-for relationships; and
- explicit unresolved/compiler coverage gaps.
Manifest output must be deterministic, stably ordered, provenance-bearing, and bounded. It must not expose arbitrary SQL or select a latest snapshot implicitly.

## 7. Source read interface

Add `SourceReadService(graph, snapshot_id, scope_id)` with explicit reads by verified source reference. A read may target a whole in-scope Solidity file within a configured bound, an exact compiler AST source range, or a bounded line/range request derived from a manifest entry.

Before returning source text, the service must:

1. resolve the requested file against `snapshot_files` for the exact snapshot/scope;
2. reject absolute paths, traversal, out-of-scope files, and unknown references;
3. read bytes only beneath the recorded snapshot source root;
4. recompute SHA-256 and require equality with the recorded snapshot hash; and
5. validate requested offsets/ranges against the exact file length and compiler source reference where supplied.

A returned source record contains exact text plus snapshot id, scope id, file path, file hash, start/end offsets, start/end lines, and compiler AST id/source range when known.

`SourceReadService` is the only M6.1 path that turns a local Solidity source file into provider-visible source text. Provider adapters receive the returned bounded text, never a repository path or filesystem capability.

## 8. Dependency-aware model reading worklist

M6.1 adds a persisted worklist bound to one investigation, snapshot, and scope. It is not an autonomous agent queue and it grants no new execution authority.

Work items are compiler-derived subjects such as contract, function, modifier, state variable, inheritance dependency, library dependency, or unresolved relationship. Each item records why it entered the worklist and the exact local references required to read it.
The default traversal order is dependency-aware rather than alphabetical:

```text
contract
  -> base contracts
  -> modifiers / authorization context
  -> public and external entrypoints
  -> internal callees and libraries
  -> relevant state reads/writes
  -> external calls / unresolved targets
  -> revisit items introduced by newly understood dependencies
```

One provider invocation remains bounded by the existing M6 profile limits. Progress across invocations is represented by durable worklist state, not by raising a single invocation into an unbounded loop.

Allowed work-item states are `PENDING`, `READ`, `NEEDS_CONTEXT`, `COMPLETE`, and `BLOCKED`. These states describe model-reading progress only. They do not assert audit inspection, security assessment, or correctness.

Worklist scheduling must be deterministic for a fixed snapshot and manifest unless an explicit operator action changes priority.

## 9. Separate model-read coverage

M6.1 introduces a model-read ledger separate from `audit_coverage_events`.

It may record that a source subject was presented to a named model invocation, what exact source/evidence references were supplied, and the resulting work-item state. This ledger is provenance for AI-assisted comprehension, not evidence that a human auditor inspected or investigated the subject.

No model-read event may create or advance M4 coverage, assessment outcome, review state, candidate state, or validation state. Human audit coverage remains explicitly human-authorized and independently recorded.
## 10. Reconciliation

Add a deterministic `ReconciliationService` that compares an operator-accepted M6 observation/hypothesis or a structured model interpretation against locally resolved compiler/graph references.

Initial reconciliation outcomes are:

- `MATCHED`: cited deterministic evidence supports the stated structural relationship;
- `GRAPH_GAP`: the interpretation identifies a relationship the current graph cannot establish or refute with supported semantics;
- `MODEL_UNSUPPORTED`: the interpretation conflicts with or lacks the deterministic evidence it cites; and
- `AMBIGUOUS`: available deterministic evidence permits multiple unresolved interpretations.

Reconciliation records must contain the exact snapshot/scope, claim or proposal provenance, local references, graph query/result hashes, source-read hashes, outcome, and deterministic reason code.

`GRAPH_GAP` does not insert the model-proposed relationship into `security_edges`. It creates a bounded review target that can drive a future fixture/analyzer improvement or manual investigation.

`MODEL_UNSUPPORTED` does not delete the originating proposal or accepted hypothesis; provenance is retained so Forge can understand why it was rejected by deterministic evidence.

## 11. ABI/compiler overload crosswalk

The existing graph correctly preserves distinct compiler function identities using compilation-unit and AST identity. M6.1 must preserve this.

The ABI-to-compiler crosswalk must stop relying on function name as the strongest available match. For externally callable functions, use compiler-owned canonical ABI signatures and `evm.methodIdentifiers` selectors to resolve a unique compiler function whenever sufficient compiler evidence exists.

Name-only matching may remain only as an explicit compatibility fallback with `needs-review` / ambiguity status. A model is never used to choose between overloads.
## 12. Schema v11

M6.1 advances the sidecar from schema v10 to v11. The migration is forward-only and must preserve every existing authoritative and M6 row unchanged.

Add append-only or lifecycle-safe records for:

| Record | Purpose |
| --- | --- |
| `model_read_worklists` | Investigation/snapshot/scope-bound reading plan and creation provenance. |
| `model_read_items` | Stable subject identity, dependency reason, priority, state, and local reference metadata. |
| `model_read_events` | Append-only presentation/completion/blocking events tied to exact invocation and source hashes. |
| `reconciliations` | Immutable reconciliation request/result identity, outcome, reason code, and evidence hashes. |
| `reconciliation_references` | Exact graph/source/evidence/claim references used in one reconciliation. |

`model_read_items` stores immutable subject/dependency metadata and its initial priority; it has no mutable current-state column. Current work-item state and effective priority are derived from the ordered append-only `model_read_events` stream. Reprioritization is an explicit event. Completed historical events are never rewritten.

No v11 foreign key or trigger may cause a model-read/reconciliation write to mutate `audit_coverage_events`, graph facts/evidence, `security_findings`, assessment/review state, or validation state.

## 13. M6 integration

M6.1 extends the existing bounded context contract with fixed tool names equivalent to:

```text
source_manifest
source_read
model_worklist_next
```

These operations execute in Forge services, not provider adapters. Tool arguments are typed and bounded; raw paths, arbitrary line reads, SQL, shell commands, or provider-selected snapshot/scope values are rejected.
Provider-visible source text must be transcript-custody material under the existing M6 encryption policy. Source reads and worklist state do not bypass named provider profiles, model allowlists, credential isolation, context-size limits, completion-round limits, or transcript encryption.

A model may request additional source context only through these fixed services and only while the invocation budget permits it. Further reading occurs in a later bounded invocation through the persisted worklist.

## 14. Error handling

M6.1 fails closed on:

- snapshot/source hash mismatch;
- cross-snapshot or cross-scope source reference;
- unsafe or out-of-root path;
- invalid compiler source range;
- worklist item pointing to missing compiler/source evidence;
- reconciliation reference outside the investigation boundary;
- unsupported reconciliation relationship; or
- schema/provenance inconsistency.

An unsupported compiler semantic remains an explicit gap. A model explanation is never substituted to make ingestion or reconciliation succeed.

## 15. Acceptance and test contract

The M6.1 qualification suite must prove at least:

1. v10-to-v11 migration preserves all pre-existing graph, M4, M5, and M6 rows.
2. `SourceManifestService` is deterministic and rejects wrong snapshot/scope.
3. `SourceReadService` returns exact Solidity bytes/text with correct hash/range provenance and rejects changed source, traversal, unknown, and out-of-scope reads.
4. Pre-compile declaration parsing no longer acts as authoritative Solidity semantics.
5. Compiler `ImportDirective` evidence remains authoritative after compilation; bootstrap import discovery cannot create graph facts by itself.
6. Worklist ordering follows dependencies and remains stable for a fixed snapshot.
7. Worklist/model-read events cannot mutate human audit coverage or finding state.
8. Bounded M6 invocations can consume source manifest/read context without adapter filesystem capability.
9. Reconciliation produces only `MATCHED`, `GRAPH_GAP`, `MODEL_UNSUPPORTED`, or `AMBIGUOUS` and cannot write authoritative edges.
10. A `GRAPH_GAP` preserves the model/source references needed for later manual review without advancing finding lifecycle.
11. ABI/compiler overload matching uses canonical compiler evidence when available and retains explicit ambiguity otherwise.
12. Ruff, formatting, mypy, the complete pytest suite, and `git diff --check` pass.

Tests must use deterministic local fixtures and fake provider adapters. M6.1 qualification must not require live OpenAI/OpenRouter/Ollama calls or network credentials.

## 16. Implementation sequence

Implement test-first in these bounded increments:

1. **Compiler-authority cleanup:** remove authoritative pre-compile declaration semantics and preserve bootstrap import discovery as non-authoritative inventory only.
2. **Source manifest/read services:** add typed snapshot/scope-bound manifest and exact hash-verifying source reads.
3. **Schema v11 + worklist ledger:** migrate safely and add dependency-aware persisted reading progress with no M4/finding side effects.
4. **M6 source tools:** expose manifest/read/worklist operations through the existing bounded provider-neutral context layer.
5. **Reconciliation service:** compare source-backed accepted interpretations to deterministic graph/compiler evidence without graph mutation.
6. **Overload crosswalk hardening:** prefer compiler canonical signature/selector evidence, retaining explicit fallback ambiguity.
7. **Qualification and documentation:** run focused tests after each increment, then full repository gates and update current-state/roadmap docs.

Each increment stops at its first independent failure. Do not broaden M6.1 into detector expansion, autonomous auditing, exploit execution, report generation, non-Solidity support, or a replacement graph implementation.

## 17. Success criterion

For a fixed Solidity snapshot, Forge can prove exactly what the compiler says, let a model read the exact original source through bounded dependency-aware steps, and surface disagreements between those two interpretations without allowing the model to rewrite deterministic truth.

That disagreement surface is the product: it gives Forge an attributable place to investigate missing graph semantics, unsupported model claims, and genuinely ambiguous code paths while preserving evidence discipline.