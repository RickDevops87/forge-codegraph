# Security model

## Protected assets and trust boundaries

The protected assets are target source, compiler artifacts, the upstream
CodeGraph index, local repository metadata, and the integrity of recorded
evidence. Compiler artifacts and CodeGraph rows are untrusted inputs even when
local.

The critical write boundary is the target-local
`.forge-codegraph/graph/security.db`. The tool must not write target source, CodeGraph
files, wallet material, environment secrets, or any external service.

## Enforced controls

- Targets must be specific existing Git repositories.
- Compiler paths are normalized and rejected if they escape the target root.
- CodeGraph opens through SQLite read-only URI mode and `query_only`.
- Upstream table/column assumptions live in one adapter and fail closed.
- Domain categories, relationships, evidence sources, confidence, and
  validation states are controlled enums and database constraints.
- No relationship is emitted from a source-text name alone.
- Unresolved edge targets remain null and create explicit coverage gaps.
- The only automatic validation states are `unreviewed`, `needs-review`, and
  `unresolved`; the tool never creates manual/runtime confirmation.
- Subprocesses are fixed-argument, local version/Git queries with timeouts.
- There is no HTTP client, telemetry, hosted database, LLM, wallet, transaction,
  or exploit execution path.

## Evidence is not a finding

Graph output can support investigation paths. It cannot confirm a
vulnerability, severity, exploitability, or bounty eligibility. Candidates
require source review, counterevidence, exact scope and commit checks,
independent validation, and a reproducible safe Foundry PoC before reporting.

## Residual risks

Malformed but schema-shaped compiler data can be semantically false. Git dirty
state can make the commit insufficient to reproduce results. SQLite and local
filesystem permissions remain part of the host trust base. Analyzer coverage is
deliberately incomplete and is reported rather than hidden.

