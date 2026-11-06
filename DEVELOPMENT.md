# Development

## Setup and checks

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/pytest
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/mypy src
```

The test suite uses a committed Solidity source and representative compact AST,
ABI, storage-layout, settings, and CodeGraph schema fixture. It creates temporary
Git repositories and databases; no network or live chain is used.

Automated release-gate tests are `tests/test_*.py`. Historical troubleshooting
scripts live in `tests/diagnostics/` and are run directly with
`.venv/bin/python tests/diagnostics/<script>.py`; they are not pytest gates.

## Design rules

- Keep upstream-specific SQL in `adapters/codegraph.py`.
- Add values to controlled registries before persisting new domain values.
- Require an evidence record for every new relationship.
- Record unsupported or unresolved cases in `coverage_gaps`.
- Use stable fact identity independent of a particular execution timestamp.
- Do not interpret confidence as severity.
- Do not add vulnerability detection to the enrichment layer.
- Do not integrate the auditor plugin or MCP in this repository at the MVP
  stopping point.
- Keep the public query boundary fixed, read-only, snapshot/scope-bound, and
  provenance-bearing. Never expose arbitrary SQL through it.
- Wrap bulk import and analyzer persistence in `SecurityGraph.transaction()`;
  per-row commits are not acceptable for real CodeGraph indexes.
- Treat migrations as single-writer operations. Keep the busy timeout bounded,
  run foreign-key and integrity checks, and preserve all existing IDs and rows.
- Do not calculate selectors with NIST SHA-3. Use compiler
  `evm.methodIdentifiers`; missing selectors are coverage gaps.

## Adding an analyzer

Normalize required facts in an adapter, return typed `RelationshipFact`
instances, add explicit confidence and validation policy, cover resolved and
unresolved fixtures, and document authority and limitations. An analyzer must
never silently discard a target it was expected to resolve.


## Compiler-semantic analysis gate

Forge CodeGraph must establish compiler context before making version-sensitive
security conclusions. A pragma is a constraint, not proof of the compiler that
built the artifact. Build-info provenance is preferred; unknown or ambiguous
context is recorded as a semantic-context coverage gap rather than silently
assuming modern Solidity 0.8.x semantics.
