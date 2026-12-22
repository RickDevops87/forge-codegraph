# Forge CodeGraph

Forge CodeGraph is a local, evidence-backed workspace for Solidity security
review. It turns a fixed source snapshot and compiler evidence into an
explainable graph, exposes bounded read-only questions, records what a human
auditor reviewed, and can optionally give selected evidence to an AI
investigation assistant.

It is not a vulnerability oracle. The graph maps code and preserves
provenance; a human still decides what was reviewed, what an AI proposal means,
and whether a claim is verified.

## Operating model

```text
fixed Solidity source + compiler evidence
        -> deterministic graph facts and explicit gaps
        -> bounded graph queries and local semantic retrieval
        -> optional AI proposals over selected evidence
        -> human review, verification, and final judgement
```

- Graph facts come from source/compiler/structural evidence, or remain explicit
  gaps when Forge cannot establish them.
- Similarity search is navigation help, never evidence of a graph fact.
- AI output is a non-authoritative proposal. It cannot change graph facts,
  audit coverage, assessment/review state, security findings, or validation.
- Only an explicitly named human operator can persist an M6 `observation` or
  `hypothesis`; neither is a `candidate` or `validated` finding.

## What Forge provides

- Compiler-backed local Solidity ingestion, plus an explicit CodeGraph-import
  compatibility path where needed.
- Snapshot, scope, compilation-unit, source-span, evidence, and analysis-run
  provenance for graph nodes and relationships.
- Bounded read-only queries for callers, callees, state access, external calls,
  privileged functions, dependencies, upgrade paths, and paths.
- An append-only audit coverage ledger, deliberately separate from detectors
  and finding lifecycle state.
- Snapshot/scope/model-bound local semantic retrieval through Ollama, supporting
  any customer-selected embedding model via `--model` (with `embeddinggemma` as
  the tested default).
- A profile-governed OpenAI-compatible AI-investigation path, suitable for
  OpenAI, OpenRouter, and other explicitly configured compatible services.
  It retains encrypted local transcripts and requires human acceptance.

Current scope and milestone detail are in
[docs/engineering/CURRENT_STATE.md](docs/engineering/CURRENT_STATE.md) and
[docs/engineering/REFACTORED_ROADMAP.md](docs/engineering/REFACTORED_ROADMAP.md).

## Quick start: build the factual graph

Python 3.12 and a local Solidity compiler are required.

Fresh ingestion accepts Solidity 0.6 and later. Select a compiler that satisfies
the repository's pragmas using `--compiler /path/to/solc`; ingestion does not
automatically select or install versions. The integration matrix exercises real
0.6.0, 0.6.12, 0.7.0, 0.7.6, 0.8.0, 0.8.13, 0.8.21, 0.8.24, 0.8.28, and 0.8.36
compilers through compilation, ingestion, and analysis. Pre-0.8 compiler contexts
retain unchecked arithmetic semantics. Solidity versions before 0.6 remain
unsupported; this matrix does not establish coverage of every language construct.

Run `.venv/bin/pytest tests/test_compiler_version_matrix.py -ra` to check installed
matrix compilers. These tests use binaries in `~/.solc-select/artifacts/` and
explicitly skip versions that are unavailable.

```bash
cd /path/to/forge-codegraph
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
```

Use a separate writable workspace. Forge writes only to
`<workspace>/.forge-codegraph/`; it never writes to `.codegraph`.

```bash
.venv/bin/forge-codegraph \
  --source /path/to/protocol \
  --workspace /path/to/audit-workspace \
  --json fresh-ingest --compiler solc

.venv/bin/forge-codegraph \
  --source /path/to/protocol \
  --workspace /path/to/audit-workspace \
  --json analyze
```

Save the `repository_id`, `snapshot_id`, and `scope_id` returned by ingestion.
They are the explicit provenance boundary for coverage, retrieval, and AI
investigation. Then confirm the workspace and ask a bounded graph question:

```bash
.venv/bin/forge-codegraph \
  --source /path/to/protocol --workspace /path/to/audit-workspace --json status

.venv/bin/forge-codegraph \
  --source /path/to/protocol --workspace /path/to/audit-workspace \
  --json query --operation external-calls \
  --subject '<stable-function-key>' --max-depth 2 --max-results 25
```

The [Operations Manual](docs/OPERATIONS_MANUAL.md) covers real-review setup,
semantic retrieval, M6 provider profiles, transcript keys, proposal acceptance,
and troubleshooting.

## Omarchy command menu

On the Forge workstation, focus a terminal whose working directory is inside
this repository and press `SUPER+CTRL+G`. The project-local `scripts/forge-menu`
launcher opens the native Omarchy keyboard menu with Graph & Audit, Semantic,
Runtime / Anvil, Development, and Target Settings commands.

Graph & Audit includes a nested Graph Explorer: select a contract, select one of
its compiler-identified functions, inspect incoming/outgoing security-graph
relationships, then drill into edge evidence or open the exact source line in a
numbered terminal view. Explorer database access uses SQLite `mode=ro` plus
`PRAGMA query_only=ON`; it cannot mutate graph state.

Runtime / Anvil starts a local node on `127.0.0.1:8545` with call-trace and step
tracing enabled. The menu can render `debug_traceTransaction` call trees, replay
transactions with decoded internal calls, inspect receipts, or run a configured
Foundry target with `forge test -vvvv`. These runtime views are execution aid and
evidence surfaces; they do not automatically become graph facts or findings.

Target Settings stores only the active source and workspace paths in the ignored
`.forge-menu-state` file. Semantic-index pickers are likewise read-only.

## Local and private by default

Normal graph work is local. Local semantic retrieval uses Ollama only. An M6
provider call is optional and happens only through a named profile that fixes
the endpoint, allowed models, resource limits, and a non-secret credential
reference. Forge never stores provider credentials or transcript-encryption
keys; retained prompts and observable responses are encrypted locally with an
operator-held AES-256-GCM key.

Treat source code, prompts, responses, exported transcripts, and provider
accounts as sensitive audit material. Read the Operations Manual before making
a live provider call.

## Quality gate

```bash
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/mypy src
.venv/bin/pytest -q -x
git diff --check
```

## Important limitations

Forge preserves uncertainty instead of guessing. Unsupported layouts,
unresolved imports, compiler failures, dynamic behaviour that cannot be
established, stale semantic indexes, and cross-snapshot/model requests fail
explicitly or remain visible as gaps. A clean graph or a
`NO_ISSUE_IDENTIFIED` assessment is not proof that code is safe.

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY-MODEL.md](SECURITY-MODEL.md), and
[docs/coverage-and-limitations.md](docs/coverage-and-limitations.md) for the
detailed evidence model.

## License

Proprietary — All Rights Reserved. Use requires a valid commercial annual
license from Forge Web & AI Security. See [LICENSE](LICENSE) for details.
