# Audit Coverage Ledger Implementation Plan

> **For Codex:** Execute this plan test-first in the linked
> `milestone4-coverage-ledger` worktree. Do not alter existing graph limitation,
> detector-finding, or validation-status semantics.

**Goal:** Add schema v7's append-only, provenance-bound audit coverage ledger
and its bounded report/CLI interfaces.

**Architecture:** The ledger is two new tables: immutable audit events and
typed evidence references. The service is the only public writer; it resolves
and verifies the subject boundary before delegating persistence. Coverage report
output presents graph limitations and audit coverage as separate top-level
sections. Existing `coverage_gaps`, `security_findings`, and `ValidationStatus`
are read-only inputs to the new ledger and remain semantically unchanged.

**Tech stack:** Python 3.12, SQLite, argparse, pytest, ruff, mypy.

**Specification:**
`docs/superpowers/specs/2026-09-03-audit-coverage-ledger-design.md`

## Global constraints

- Initial audit subjects are only `contract`, `function`, and
  `state_variable` security nodes.
- `UNSEEN` is derived, never stored. Stored coverage states are only
  `INSPECTED` and `INVESTIGATED`.
- `NO_ISSUE_IDENTIFIED` requires `INVESTIGATED`; it records no issue within
  the event's non-blank `work_summary`, never a safety claim.
- `REQUIRES_REVIEW` is orthogonal and requires a non-blank `review_reason`.
- Writes require explicit `snapshot_id`, `scope_id`, non-blank actor
  attribution, and non-blank work summary. `repository_id` derives from the
  resolved subject; no current-snapshot default is permitted for writes.
- No analyzer, ingest, detector, finding, or graph-gap operation may create
  audit events or advance audit position.
- Allocate event sequence inside a serialized immediate transaction and enforce
  `UNIQUE(subject_node_id, sequence)`. References are inserted in the same
  transaction; a failure rolls back the complete event.
- Evidence reference boundaries are proven through `security_edges`; legacy or
  null-boundary records are ineligible.
- Do not add a raw SQL public API, an audit-category taxonomy, path coverage,
  a finding lifecycle, identity/authentication claims, or a schema redesign.

## Task 1: Add audit-ledger domain vocabulary and validation tests

**Files:**

- Modify: `src/forge_codegraph/domain.py`
- Create: `tests/test_audit_coverage_ledger.py`

**Steps:**

1. Write failing parameterized tests for accepted and rejected audit-event
   combinations: stored states, assessment rule, review-reason rule, non-blank
   actor/work-summary, and exact typed-reference input shape.
2. Add narrow domain enums/value objects for coverage state, assessment outcome,
   review state, typed references, and a record request. Keep
   `ValidationStatus` unchanged.
3. Add validation methods with clear `ValueError` messages; normalize no data
   silently beyond enum coercion and blank-string rejection.
4. Run the new test module, then ruff/mypy for changed files.

## Task 2: Add schema v7 and safe ledger persistence

**Files:**

- Modify: `src/forge_codegraph/db.py`
- Modify: `tests/test_migrations.py`
- Modify: `tests/test_mvp.py`
- Modify: `tests/test_audit_coverage_ledger.py`

**Steps:**

1. Write failing migration tests from a realistic v6 sidecar. Assert new table
   and index presence, schema version 7, unchanged existing rows, and a clean
   foreign-key/integrity result.
2. Increment `SCHEMA_VERSION`; add the two tables and indexes to the fresh
   schema. Event constraints include FK provenance, unique
   `(subject_node_id, sequence)`, stored state check constraints, and review
   reason consistency. Reference constraints enforce exactly one nullable
   target. Add partial unique indexes for each target column per event.
3. Extend each older-version migration path through `_migrate_v6_to_v7()`.
   Use the existing transactional migration convention and a schema-version
   description specific to audit coverage.
4. Implement a dedicated immediate transaction context or ledger insertion
   operation without changing generic `SecurityGraph.transaction()` semantics.
   Resolve the next sequence and insert event/references atomically.
5. Add persistence methods that resolve/verify the subject's repository,
   snapshot, scope, and category; verify gaps/edges/findings directly and
   evidence through its edge. Reject unprovable/null boundaries and duplicate
   references before commit.
6. Run migration and ledger persistence tests. Add a competing-write or
   duplicate-allocation regression test appropriate for SQLite connections.

## Task 3: Add the bounded service write/read model

**Files:**

- Modify: `src/forge_codegraph/service.py`
- Modify: `tests/test_run_lifecycle.py`
- Modify: `tests/test_audit_coverage_ledger.py`

**Steps:**

1. Write failing service tests for explicit boundary selection, source/stable
   key resolution, derived repository provenance, all invalid cross-boundary
   cases, append-only ordered history, and absence of implicit writes after
   ingest/analyze/finding/gap activity.
2. Implement `ForgeCodeGraph.record_coverage_event(...)` as the only public
   write method. It accepts the typed request and delegates to the ledger
   persistence operation; it never selects the active snapshot/scope.
3. Extend `coverage()` as a read-only report. Preserve its snapshot/scope
   default for graph limitations, return `graph_limitations` and
   `audit_coverage` separately, and retain existing report data in the former
   section. Derive `UNSEEN` from in-scope security nodes without events.
4. Add a bounded subject-specific coverage/history reader only if the CLI
   requires it; it must use fixed queries and return typed references with no
   raw SQL exposure.
5. Run targeted lifecycle and ledger tests.

## Task 4: Add explicit CLI recording while preserving report compatibility

**Files:**

- Modify: `src/forge_codegraph/cli.py`
- Modify: `tests/test_cli.py` (or the existing CLI test module found in the
  repository)

**Steps:**

1. Locate the existing CLI test convention. Write failing tests proving bare
   `coverage` still emits a read-only report and `coverage record` requires
   `--subject`, `--snapshot-id`, `--scope-id`, `--state`, `--assessment`,
   `--review`, `--work-summary`, and `--actor`; require review reason only for
   review-required events.
2. Convert the coverage parser to nested subcommands while preserving bare
   coverage as the default report path. Add repeatable typed `--reference`
   parsing with strict accepted prefixes.
3. Route `coverage record` only to `record_coverage_event`; emit
   JSON-serializable persisted/derived data. Keep `coverage` report read-only.
4. Run CLI and ledger tests.

## Task 5: Qualify, document, and commit one focused milestone

**Files:**

- Modify only where test/documentation failures require accurate current-state
  wording; do not alter historical reports.

**Steps:**

1. Run the narrow suite after every task; stop at the first independent
   failure and fix only its root cause.
2. Run the full quality gate from the linked worktree using the root virtual
   environment:
   ```bash
   /home/makitu/forge-codegraph/.venv/bin/ruff check src tests
   /home/makitu/forge-codegraph/.venv/bin/ruff format --check src tests
   /home/makitu/forge-codegraph/.venv/bin/mypy src
   /home/makitu/forge-codegraph/.venv/bin/pytest -q -x
   git diff --check
   ```
3. Inspect `git diff` and stage explicit intended paths only. Create one
   focused Milestone 4 commit on `milestone4-coverage-ledger`; do not amend or
   alter the clean main checkout.
4. Report the commit, complete gate output, deliberate boundaries deferred,
   and any independently failing pre-existing checks.
