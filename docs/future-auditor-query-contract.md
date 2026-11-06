# Future Auditor Plugin query contract

This document records the integration boundary only. The MVP does not implement
the Auditor Plugin connection or an MCP server.

## Separate responsibilities

- Original CodeGraph maps files, symbols, calls, imports, inheritance, and
  dependencies. It remains independent upstream software.
- Foundry and solc provide compiler-authoritative AST, ABI, storage-layout, and
  build facts.
- `forge-codegraph` enriches those inputs into its separate Forge Security
  Graph.
- The Forge Security Graph stores audit relationships such as `reads_state`,
  `writes_state`, `guarded_by`, `external_call`, and `delegatecalls_to`.
- The future Auditor Plugin exposes controlled tools that query both graphs and
  correlate bounded evidence.
- Agents investigate candidate paths and prepare local Foundry tests.
- Rick and the primary Forge reviewer verify source, execution reasoning,
  reproducible PoCs, severity, scope, and reporting approval.

## Bounded future operations

The plugin should return focused, paginated evidence rather than raw graph
dumps:

- `forge_graph_overview`
- `forge_graph_entrypoints`
- `forge_graph_state_flow`
- `forge_graph_value_flow`
- `forge_graph_attack_path`
- `forge_graph_candidate_context`
- `forge_graph_coverage`

These names describe a future read-only consumer contract. They are not
implemented by the current CLI, schema service, or analyzers.

## Current bounded library contract

`forge_codegraph.queries.GraphQueryService` is the read-only library boundary
for one selected source snapshot and scope. It accepts stable graph keys and
provides only these fixed operations:

- `callers` and `callees`
- `state_readers` and `state_writers`
- `external_calls`, `privileged_functions`, `dependencies`, and `upgrade_paths`
- `paths`

Each response is a typed `QueryResult`. Node and edge references include their
stable identity, relationship and evidence provenance; a path result is an
ordered sequence of those references. Results are deterministically ordered,
scope-bound, and carry `truncated=True` when the requested result cap is
reached.

`QueryLimits` defaults to depth 4 and 100 results. Depth must be from 1 through
8, and results must be from 1 through 1,000. Traversal never revisits a node
already in its current path, so a cyclic graph cannot cause an unbounded walk.

The library exposes neither `SecurityGraph.query()` nor any SQL, file-query,
or write operation. The CLI interface is the next delivery task.

## Confirmation boundary

Graph results are structural relationships, security relationships, unresolved
relationships, coverage gaps, or candidate investigation paths. A graph query
must never label a vulnerability confirmed. Confirmation requires source
verification, execution reasoning, a reproducible Foundry PoC, counterevidence
review, and human approval.
