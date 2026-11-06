# Architecture

## Data flow

```text
fresh source repository ──deterministic discovery──────┐
local solc --standard-json ──compiler build-info───────┤
source origin ──content-addressed SourceSnapshot───────┤
optional original .codegraph index ──read-only adapter─┤
                                                        v
                                    normalized evidence + crosswalks
                                                        |
                                             bounded analyzers
                                                        |
                                                        v
                               <workspace>/.forge-codegraph/graph/security.db
```

Fresh Solidity ingestion does not require the original `/home/makitu/codegraph`
project or historical `.codegraph` caches. The original CodeGraph SQLite import
path remains an explicit compatibility input when supplied by the caller; it is
not part of the mandatory fresh-ingestion path.

## Boundaries

`CodeGraphAdapter` is the only module allowed to issue upstream SQL. It copies
the main/WAL/SHM boundary into a temporary local read snapshot, opens that copy
with `mode=ro` and `query_only`, validates expected tables and columns, and
converts rows into Forge-owned frozen dataclasses. This avoids even SQLite
reader-lock changes to the upstream SHM file. Boundary hashes are checked again
before ingest completes. A compiler fact is never inferred from CodeGraph
resolution.

`SourceSnapshot` identifies Git and non-Git sources from normalized file hashes.
Git failures fail closed. Dirty Git is rejected unless explicitly allowed, then
staged, unstaged, and untracked content contributes to the identity. Scope,
compiler artifacts, and the complete CodeGraph SQLite boundary also contribute
to the snapshot. The source is never used as an implicit writable boundary.

`CompilerArtifactAdapter` parses already-generated build-info. It normalizes
source paths, caches source bytes, and preserves AST IDs/ranges, ABI, storage
layout, compiler version/settings, remappings, artifact hash, and compilation
unit. Missing authority and conflicting duplicate compilations are gaps.

`fresh.discover_repository` recognizes local Solidity repositories from
deterministic filesystem evidence: `src/`, `contracts/`, `lib/`, `test/`,
`script/`, `foundry.toml`, `remappings.txt`, Solidity source files, import
directives, remappings, and top-level contract/interface/library declarations.
It fails closed for unsupported layouts, missing local dependencies, unresolved
imports, duplicate/conflicting symbols, and unsafe paths. It treats
configuration as input, not authority.

`fresh.compile_repository` invokes only a bounded local
`solc --standard-json` command with embedded source contents and discovered
remappings. It does not execute Foundry tests, deployment scripts, project
shell hooks, network activity, RPC calls, or blockchain actions. Successful
output is written as Forge-owned build-info under `.forge-codegraph`; compiler
errors and nonzero exits write deterministic failure evidence before raising.

`SecurityGraph` exclusively owns the sidecar schema. Stable content-derived
node, edge, evidence, and gap IDs plus database uniqueness constraints make
repeated unchanged analysis idempotent. Runs explicitly transition through
`running`, `completed`, `failed`, or `superseded`. Status and coverage select
the active completed snapshot and scope. Analysis recomputes every freshness
component and stops before producing facts if any component changed.

CodeGraph evidence and compiler evidence remain separate. Fresh ingestion can
materialize compiler-backed security nodes without any CodeGraph rows. When the
compatibility adapter is explicitly used, crosswalk rows record match method,
evidence, confidence, validation state, and all ambiguous candidates. No
upstream row is altered and no ambiguous candidate is silently selected.

## Analyzer pipeline

1. Entrypoint analyzer classifies compiler function definitions. It materializes
   no vulnerability claims.
2. State-access analyzer follows compiler `referencedDeclaration` IDs for
   assignments, compound assignments, increment/decrement, delete, and modifier
   bodies. Exact operation ranges are retained.
3. Authorization analyzer connects resolved modifier invocations and recognizes
   a narrow set of explicit owner/admin/role `require` expressions.
4. External-call analyzer distinguishes interface/low-level calls,
   delegatecalls, upgrade targets, `.send`, `.transfer`, and value-bearing
   calls. It creates gaps for unresolved targets, inline assembly, and
   unpropagated internal/library effects.

The relationship enum is a registry shared by the schema and analyzers. Adding
an analyzer does not require rewriting existing analyzers.

## Future cross-surface path

The schema can represent:

```text
frontend_action → wallet_method → ABI_function → function
  → modifier/role → state_variable → external_contract → asset
```

Frontend, wallet, runtime, full transitive internal-call propagation, oracle,
bridge, and storage-layout comparison analyzers remain outside this foundation.

The future Auditor Plugin boundary and bounded query names are recorded in
[`docs/future-auditor-query-contract.md`](docs/future-auditor-query-contract.md).
They are an interface plan only; this repository does not implement or connect
the plugin during MVP qualification.

## Security analysis boundary

Forge CodeGraph now separates structural evidence from security hypotheses.
Compiler/CodeGraph facts are materialized first; the security engine then emits
relationships, coverage gaps, and candidate findings through one typed
`AnalysisResult` contract. Candidates are grouped into the Forge 3 Buckets of
Death: WHO (access), HOW MUCH (value), and WHEN (ordering/state).

A candidate finding carries provenance, confidence, validation status, exact
source location where available, and analyzer version. High/critical severity
does not imply confirmation. The database persists candidates separately from
security edges so downstream Audit Copilot/AI reasoning can distinguish
observation, hypothesis, and validation.
