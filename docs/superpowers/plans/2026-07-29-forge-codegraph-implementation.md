# Forge CodeGraph MVP implementation plan

## Boundary

Build a standalone Python 3.12 repository. Read the upstream CodeGraph SQLite
database through one read-only adapter and write only to
`<target>/.sol-codegraph/graph/security.db`. Do not modify `/home/makitu/codegraph`,
integrate the auditor plugin, or add MCP/LLM/network behavior.

## Implementation sequence

1. Define controlled domain registries and typed normalized records.
2. Add a versioned sidecar schema with stable IDs and uniqueness constraints.
3. Add a schema-validating, URI read-only CodeGraph adapter.
4. Add Foundry build-info, compact AST, ABI, storage-layout, settings, compiler
   version, and remapping ingestion.
5. Implement entrypoint, state-access, authorization, and external-call
   analyzers over normalized compiler facts.
6. Add `init`, `ingest`, `analyze`, `status`, and `coverage` commands.
7. Prove schema migration, malformed-input handling, dirty Git reporting,
   provenance preservation, unresolved-gap recording, idempotence, and upstream
   database immutability with deterministic fixtures.
8. Run pytest, Ruff, mypy, an end-to-end fixture CLI smoke test, repeat analysis,
   and compare upstream database boundary hashes.

## Acceptance gates

- All test, lint, and type-check commands pass.
- The four analyzers create only evidence-backed relationships.
- Unresolved targets become explicit coverage gaps.
- Repeating ingest/analyze does not duplicate graph facts or evidence.
- No upstream CodeGraph file changes during the run.
- Documentation describes authority, provenance, limitations, and non-goals.

