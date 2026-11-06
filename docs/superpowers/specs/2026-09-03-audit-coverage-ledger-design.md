# Audit Coverage Ledger Design

**Status:** Approved Milestone 4 implementation contract
**Date:** 2026-09-03

## Purpose

Milestone 4 records what explicit audit work occurred for the canonical graph
subjects in one source snapshot and scope. It is not a detector result store,
a graph-fact store, or a vulnerability lifecycle.

The ledger answers: “what audit work has occurred for this subject?” Existing
graph records continue to answer: “what factual evidence exists?” Existing
security findings continue to answer: “what detector candidate was emitted?”

## Scope

The first ledger target universe is the existing `security_nodes` in one
snapshot/scope whose categories are `contract`, `function`, or
`state_variable`. Paths are deferred until Forge has a canonical persisted
path identity. Audit categories are deferred until Forge defines a dedicated
audit-category taxonomy; neither `SecurityNodeCategory` nor detector `Bucket`
is that taxonomy.

There is no automatic writer. Ingest, analysis, detector execution, graph
materialization, and security-finding insertion do not create or advance audit
coverage events. The only writer is an explicit operator-invoked ledger API
and CLI operation. Until identity and authorization infrastructure exists, the
operation requires a non-empty actor string and records the claimed human actor
attribution; it does not technically prove that person authorized the action.

## Ubiquitous language and invariants

### Coverage position

Coverage is derived from the latest append-only event for a subject:

| Dimension | Values |
|---|---|
| Coverage state | `UNSEEN`, `INSPECTED`, `INVESTIGATED` |
| Assessment outcome | `UNASSESSED`, `NO_ISSUE_IDENTIFIED` |
| Review state | `NONE`, `REQUIRES_REVIEW` |

`UNSEEN` is not persisted: it is the derived position for a canonical subject
with no events. Persisted events may set only `INSPECTED` or `INVESTIGATED`.

`NO_ISSUE_IDENTIFIED` means no issue was identified within the explicitly
recorded assessment scope and work summary. It never means that the subject is
safe. It may be recorded only with `INVESTIGATED` coverage state.

`REQUIRES_REVIEW` is orthogonal to coverage progress. It requires a non-empty
reason. It may cite a coverage gap, unresolved relationship, evidence record,
or detector-produced candidate, but those references do not themselves change
the coverage position.

### Historical events

Audit work is historical evidence. Events are append-only and ordered by a
per-subject sequence allocated inside the same database transaction as the
insert. The allocation mechanism must serialize competing writers (for
example, a narrowly-scoped `BEGIN IMMEDIATE` persistence operation) and the
database must enforce uniqueness of `(subject_node_id, sequence)`. Two
successful events for one subject can never receive the same sequence. The
current position is derived from the event with the highest sequence for that
subject. Reopening assessment therefore appends another event; it never
overwrites prior work.

## Persistence model

Schema version 7 adds two tables and their indexes. Schema version 8 corrects
the SQLite `REQUIRES_REVIEW`/`NULL`-reason constraint by transactionally
rebuilding those tables while preserving valid events and references. It does
not alter
`coverage_gaps`, `security_findings`, `ValidationStatus`, analysis runs, or
authoritative graph facts.

### `audit_coverage_events`

Each row is one explicit audit action.

- `id`: generated event identifier.
- `repository_id`, `snapshot_id`, `scope_id`: required provenance boundary.
- `subject_node_id`: required foreign key to `security_nodes`.
- `sequence`: required monotonically increasing integer per subject.
- `coverage_state`: `inspected` or `investigated`.
- `assessment_outcome`: `unassessed` or `no_issue_identified`.
- `review_state`: `none` or `requires_review`.
- `work_summary`: required non-blank human-readable description of the audit
  work represented by the event.
- `review_reason`: required and non-blank when review is required.
- `actor`: required non-blank human actor attribution.
- `created_at`: database timestamp.

`repository_id` is derived from the resolved subject and is never accepted as
caller input. The caller must explicitly select existing `snapshot_id` and
`scope_id`; the service verifies subject, repository, snapshot, and scope as
one coherent boundary. The persistence API also validates the subject has one
of the three in-scope categories and validates state combinations before
writing.

### `audit_coverage_event_references`

An event may have zero or more typed references. Each reference points to
exactly one existing record: `coverage_gap`, `security_edge`, `evidence`, or
`security_finding`. Separate nullable foreign-key columns plus a one-target
check preserve referential integrity without a polymorphic unbounded string
reference. Four partial unique indexes prevent an event from citing the same
target twice. The persistence API verifies every referenced record shares the
event snapshot/scope boundary. Evidence must be verified through its
`evidence -> security_edge -> snapshot/scope` relationship because evidence
does not itself carry that boundary. Records whose boundary cannot be proven,
including legacy null-boundary records, are ineligible for new references.

Referencing a detector candidate does not promote, validate, or otherwise
mutate that candidate. Future investigation/finding lifecycle tables can add
their own reference kind without changing the ledger dimensions.

## Service and CLI interfaces

`ForgeCodeGraph.record_coverage_event(...)` is the only public write path. It
accepts a typed request containing subject stable key, explicit snapshot and
scope identifiers, coverage state, assessment outcome, review state/reason,
work summary, actor, and typed references. It returns the persisted event and
derived current subject position.

`ForgeCodeGraph.coverage(...)` remains read-only. Its response has two
separate top-level sections:

- `graph_limitations`: the current `coverage_gaps` summary and unresolved
  security-edge count.
- `audit_coverage`: per-subject-type totals by derived coverage state,
  assessment outcome, and review state; a subject-specific read includes the
  complete ordered event history and typed references.

The CLI preserves `coverage` as the report command and adds an explicit write
operation:

```text
forge-codegraph ... coverage record \
  --subject <stable-key> \
  --snapshot-id <id> \
  --scope-id <id> \
  --state investigated \
  --assessment unassessed \
  --review requires_review \
  --review-reason "dynamic target is unresolved" \
  --work-summary "Reviewed authorization and external-call ordering" \
  --actor <human-identifier> \
  --reference gap:<coverage-gap-id>
```

`coverage record` requires explicit `--snapshot-id`, `--scope-id`,
`--work-summary`, and `--actor`; it never invokes analyzers or a detector. The
read command exposes no raw SQL and the existing bounded graph-query API
remains unchanged. Bare `coverage` remains the backwards-compatible read-only
report command.

## Migration and compatibility

`SecurityGraph.migrate()` advances v6 databases through transactional
`_migrate_v6_to_v7()` and `_migrate_v7_to_v8()` steps. Fresh databases create
the corrected tables directly from the current schema. Migration verifies
foreign keys and SQLite integrity using the existing post-migration checks.

Existing v6 graph data remains unchanged. Existing `coverage_gaps` keep their
current meaning as graph limitations and are shown separately in reports.

## Acceptance tests

The implementation must prove all of the following:

1. A v6 sidecar migrates to v7 and retains all existing data.
2. Contract, function, and state-variable subjects with no events derive to
   `UNSEEN`/`UNASSESSED`/`NONE`.
3. A recorded `INSPECTED` event and a later `INVESTIGATED` review-required
   event retain ordered history and derive the latest position.
4. Invalid state combinations, empty actor, missing review reason,
   cross-snapshot subjects, out-of-universe node categories, and
   cross-snapshot references fail without partial writes.
5. A `NO_ISSUE_IDENTIFIED` event does not report a subject as safe.
6. Ingest, analysis, detector findings, and coverage-gap insertion do not add
   audit coverage events.
7. CLI record/read output is JSON-serializable and uses only the explicit
   operator-invoked write path; bare `coverage` remains read-only.
8. The coverage report keeps graph limitations and audit coverage in distinct
   sections.
9. Competing writes to one subject cannot create duplicate sequences or leave
   a partial event/reference state.
10. An event requires a non-blank work summary, and a
    `NO_ISSUE_IDENTIFIED` event retains the recorded scope of audit work.
