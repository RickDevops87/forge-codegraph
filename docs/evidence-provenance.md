# Evidence and provenance

Supported evidence sources are `codegraph-tree-sitter`, `solc-ast`,
`foundry-build-info`, `storage-layout`, `abi`, `slither-hint`,
`manual-confirmation`, and `runtime-evidence`.

The foundation emits relationship evidence from `solc-ast`. CodeGraph import,
build-info, ABI, method identifiers, and storage layout establish independent
supporting evidence. Every compiler-derived fact retains its exact compilation
unit and artifact hash; the first build is never reused as provenance for later
units. Slither, manual, and runtime identifiers are reserved controlled
interfaces and are not generated here.

Fresh Solidity ingestion creates Forge-owned build-info from deterministic
local inputs: discovered source files, source contents, remappings, compiler
settings, the local `solc --standard-json` command, compiler output, and
failure evidence when compilation cannot complete. It does not trust
project-generated graph databases. CodeGraph evidence is present only when the
explicit compatibility import path is supplied.

Confidence measures extraction reliability:

- `confirmed`: reserved for authoritative direct evidence, not vulnerability
  confirmation.
- `high`: compiler IDs directly connect both sides.
- `medium`: compiler structure supports the relationship but target or semantic
  interpretation needs review.
- `low`: weak but reviewable structural lead.
- `unknown`: authority is absent.

Validation follows `unreviewed`, `needs-review`, `manually-confirmed`,
`runtime-confirmed`, `rejected`, and `unresolved`. Automated analyzers never
assign either confirmation state.

## Factual graph acceptance matrix

Supported relationships are accepted only when their compiler evidence,
location, provenance, and negative boundary are covered by the named test
families below. These tests qualify graph facts; they do not claim a security
finding or exploitability conclusion.

| Fact family | Positive and negative coverage | Location and provenance coverage | Determinism / known gap |
| --- | --- | --- | --- |
| Structural containment, imports, inheritance, and declarations | `tests/test_fresh_ingestion.py` | compiler AST source locations | repeated fresh ingestion; unresolved imports fail explicitly |
| State reads and writes | `tests/test_phase4.py`, `tests/test_analyzer_hardening.py` | AST evidence and derivation class | aliases and unsupported dispatch remain gaps |
| Entrypoints and internal calls | `tests/test_phase4_2.py` | source line and compiler provenance | dynamic dispatch is not inferred |
| Callback capability | `tests/test_phase4.py`, `tests/test_phase4_3.py` | compiler-classified external call evidence | no resumption, view, and pure calls produce no callback fact |
| Value and accounting operations | `tests/test_phase4_1.py`, `tests/test_phase4_2.py` | source location and analyzer provenance | unsupported value-flow patterns remain gaps |
| Authorization relations | `tests/test_phase4.py`, `tests/test_phase4_3.py` | modifier/state AST evidence | only supported compiler-resolved patterns are emitted |
| Proxy and implementation relations | `tests/test_phase4_1.py` | delegatecall AST evidence | multi-hop aliases and unresolved receivers are not guessed |

An unresolved target, ambiguous compiler reference, unsupported alias, or
dynamic dispatch must be represented as a coverage gap or unresolved relation;
it must not be converted into a guessed target edge.

Compiler output and graph-derived evidence have different authority. Provenance
must remain visible through analysis, manual validation, and any later auditor
integration.

Source locations identify the operation—not merely its enclosing declaration—
with file, line, column, byte offset, and byte length. Enclosing function
context remains available in node metadata and source keys.
