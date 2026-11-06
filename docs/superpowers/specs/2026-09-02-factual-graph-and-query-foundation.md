# Factual Graph and Query Foundation

## Goal

Make Forge CodeGraph a deterministic, evidence-explainable Solidity graph that
a human auditor can query through a bounded read-only interface.  This work
precedes AI integration and does not broaden vulnerability-detector coverage.

## Decisions

1. A source snapshot identifies immutable inputs.  Each ingest or analysis
   attempt is a distinct immutable run, even when it uses the same snapshot and
   produces no new materialized rows.  Supersession is a lineage relation, not
   a replacement of historical evidence.
2. Compiler AST, ABI, storage-layout, and controlled structural extraction are
   evidence sources.  Derived relationships remain deterministic and retain
   their source location, derivation rule, source snapshot, scope, and
   compilation-unit identity.
3. A missing or ambiguous reference produces an unresolved relationship or a
   coverage gap.  It never becomes a guessed graph fact.
4. `SecurityGraph.query()` remains internal infrastructure.  Auditor-facing
   consumers use a typed, read-only query service with fixed operations,
   relationship allowlists, depth limits, result limits, and returned
   provenance.
5. Graph queries return facts and limitations only.  They never call a path a
   vulnerability, assign exploitability, or update graph facts.

## Non-goals

- No AI model, agent loop, MCP server, Red/Blue-team streams, or report agent.
- No unrestricted SQL interface.
- No general symbolic execution, speculative detector expansion, or source-text
  inference where compiler identity is absent.
- No deletion, reset, or cleanup of existing uncommitted work.

## Completion definition

The foundation is ready for the next phase when identity and lifecycle tests
pass; the required structural and Phase 4 relationships are provenance-backed;
bounded query operations are deterministic, limited, and explainable; and the
complete repository suite passes without skipped integration gates.
