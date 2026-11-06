# Forge CodeGraph Operations Manual

This manual covers a real Solidity review: map the code deterministically,
retrieve exact local evidence, optionally ask an AI to propose investigation
leads, then perform human review and verification.

## 1. Roles and safety

| Layer | It does | It does not decide |
| --- | --- | --- |
| Graph | Maps source/compiler-backed facts and records gaps. | Whether behaviour is exploitable. |
| Coverage | Records your audit activity and review position. | It cannot advance from ingest, a detector, or a finding. |
| Retrieval | Finds attributable source/evidence chunks. | Similarity is not evidence or a security claim. |
| AI investigation | Produces bounded proposals over selected context. | It cannot create graph facts, coverage, findings, or validation. |

You are the final authority. Use Forge to make review traceable; do not treat a
single output as a completed audit.

## 2. Prerequisites

- Python 3.12 and a local `solc` compatible with the target project's pragmas.
- The source tree and a separate writable workspace.
- Optional retrieval: a local Ollama service with `embeddinggemma`.
- Optional M6: a provider account, named provider-profile JSON, a provider
  credential in the process environment, and a separate 32-byte transcript key.

Install Forge and define its command:

```bash
cd /path/to/forge-codegraph
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
FORGE=/path/to/forge-codegraph/.venv/bin/forge-codegraph
```

A clear review layout is:

```text
/reviews/protocol-source/       # source under review
/reviews/protocol-workspace/    # Forge sidecar and compiler artifacts
```

## 3. Build the fixed graph snapshot

Start with a clean committed source tree where possible. Forge rejects a dirty
Git checkout by default. Use `--allow-dirty` only when you intentionally want
a content-addressed dirty snapshot.

Inspect discovery first:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json fresh-ingest --compiler solc --dry-run
```

If the discovered source roots and imports are correct, ingest and analyse:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json fresh-ingest --compiler solc | tee /reviews/protocol-workspace/ingest.json

$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json analyze | tee /reviews/protocol-workspace/analyze.json

$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json status
```

Record `repository_id`, `snapshot_id`, and `scope_id` from the ingestion JSON.
All later coverage, retrieval, and investigation commands bind to these exact
identifiers; Forge has no “latest snapshot” fallback.

If an external CodeGraph database plus compiler build-info is required, use the
explicit compatibility path instead:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json ingest --source-kind auto --codegraph-db /path/to/codegraph.db \
  --build-info /path/to/build-info.json
```

## 4. Start with graph evidence

The public query surface is fixed and read-only; it accepts no raw SQL.

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json query --operation callers --subject '<stable-function-key>'

$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json query --operation state-writers --subject '<stable-state-key>'

$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json query --operation external-calls --subject '<stable-function-key>' \
  --max-depth 2 --max-results 25
```

Available operations are `callers`, `callees`, `state-readers`,
`state-writers`, `external-calls`, `privileged-functions`, `dependencies`,
`upgrade-paths`, and `paths`. `paths` also needs `--target`. Preserve returned
node, edge, and evidence identifiers with your notes.

View limitations and human coverage separately:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json coverage
```

After reviewing a supported subject, append an attributed coverage event. This
records work; it does not certify safety:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json coverage record --subject '<stable-function-key>' \
  --snapshot-id '<snapshot-id>' --scope-id '<scope-id>' \
  --state investigated --assessment unassessed \
  --review requires_review --review-reason 'Dynamic target is unresolved.' \
  --work-summary 'Traced caller controls and external-call evidence.' \
  --actor 'your-name' --reference 'gap:<coverage-gap-id>'
```

`no_issue_identified` means work produced no identified issue; it does not mean
the subject is universally safe.

## 5. Optional local semantic retrieval

Start Ollama and ensure the operational model is local:

```bash
ollama pull embeddinggemma
ollama list
```

Build source-and-evidence retrieval for the exact snapshot and scope:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json semantic build --snapshot-id '<snapshot-id>' --scope-id '<scope-id>' \
  --model embeddinggemma | tee /reviews/protocol-workspace/semantic-build.json
```

Keep the returned `index_id`, verify it, and query it:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json semantic status --index-id '<index-id>' --snapshot-id '<snapshot-id>' \
  --scope-id '<scope-id>' --model embeddinggemma

$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json semantic query --index-id '<index-id>' --snapshot-id '<snapshot-id>' \
  --scope-id '<scope-id>' --model embeddinggemma \
  --text 'Where can a caller influence withdrawals?' --max-results 10
```

If an index is stale or rejected, do not bypass it. Build a new index for the
current fixed source snapshot. Never mix index, snapshot, scope, or model.

## 6. Optional M6 AI-assisted investigation

M6 is an investigation assistant, not an autonomous audit. A live provider call
sends selected bounded context to the named profile endpoint. Make that call
only when the engagement permits the source to be shared with that provider.

### Provider profile and secrets

Profiles are strict JSON and contain non-secret policy only. Never put a token,
API key, bearer header, or transcript key in the file. The current adapter is
OpenAI-compatible chat completions; the endpoint must be HTTPS unless it is a
named loopback endpoint.

Save a protected file such as `/reviews/provider-profiles.json`:

```json
{
  "profiles": [
    {
      "name": "review-provider",
      "adapter_kind": "openai_compatible_chat_v1",
      "endpoint": "https://provider.example/v1",
      "allowed_models": ["approved-model-name"],
      "credential_reference": "env:FORGE_PROVIDER_TOKEN",
      "max_completion_rounds": 2,
      "max_tool_calls": 4,
      "max_context_characters": 12000,
      "request_timeout_seconds": 30
    }
  ]
}
```

OpenAI, OpenRouter, and another compatible provider work through this same
profile shape when you deliberately configure their exact endpoint and allowed
model. Commands cannot override endpoint, arbitrary headers, or model policy.

Supply credentials only through the environment reference named in the profile:

```bash
export FORGE_PROVIDER_TOKEN='obtain-this-from-your-provider'
export FORGE_CODEGRAPH_TRANSCRIPT_KEY='<base64-encoded-32-byte-key>'
```

The transcript key is a distinct base64-encoded 32-byte secret. Keep it in a
secret manager or operator environment, never in source control, profile JSON,
the sidecar, or command arguments. A lost or wrong key fails closed.

### Bounded context manifest

The manifest names the investigation's fixed snapshot and scope. Start with a
small graph-focused request, for example `/reviews/withdraw-context.json`:

```json
{
  "snapshot_id": "<snapshot-id>",
  "scope_id": "<scope-id>",
  "requests": [
    {
      "kind": "graph_query",
      "operation": "external-calls",
      "subject": "<stable-function-key>",
      "max_depth": 2,
      "max_results": 25
    },
    {
      "kind": "exact_reference",
      "reference_kind": "evidence",
      "id": "<evidence-id>"
    }
  ]
}
```

An optional request in the same list can use a ready M5 index:

```json
{
  "kind": "semantic_query",
  "index_id": "<index-id>",
  "model": "embeddinggemma",
  "text": "Trace withdrawal authority and any external call.",
  "max_results": 8
}
```

Valid exact-reference kinds are `coverage_gap`, `security_edge`, `evidence`,
`security_finding`, and `semantic_chunk`.

### Invoke and review

Create the investigation with its explicit provenance:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json investigation create --repository-id '<repository-id>' \
  --snapshot-id '<snapshot-id>' --scope-id '<scope-id>' --operator 'your-name' \
  --purpose 'Review withdrawal authority and external-call evidence.'
```

Then invoke the named profile. The output contains an `invocation_id` and
proposal hashes/text. Treat every proposal as an investigation lead, not a
finding:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json investigation invoke --investigation-id '<investigation-id>' \
  --profile review-provider --profile-config /reviews/provider-profiles.json \
  --model approved-model-name --context-manifest /reviews/withdraw-context.json \
  --transcript-key-ref env:FORGE_CODEGRAPH_TRANSCRIPT_KEY

$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json investigation status --invocation-id '<invocation-id>'
```

Status reveals metadata and hashes, never transcript plaintext.

### Accept, dismiss, reject, or export

Put reviewed accepted text in a file. Use `--edited` if and only if it differs
from the proposed text. Optional references must be a JSON list of local Forge
identifiers:

```json
[
  {"kind": "evidence", "id": "<evidence-id>"},
  {"kind": "security_edge", "id": "<edge-id>"}
]
```

Accepting commits the operator action, encrypted accepted text, claim, and
validated references atomically:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json investigation accept --invocation-id '<invocation-id>' \
  --proposal-hash '<proposal-hash>' --kind hypothesis --operator 'your-name' \
  --accepted-text-file /reviews/accepted-claim.txt \
  --references-file /reviews/claim-references.json --edited \
  --transcript-key-ref env:FORGE_CODEGRAPH_TRANSCRIPT_KEY
```

An accepted claim is only an `observation` or `hypothesis`; it cannot become a
`candidate` or `validated` finding through M6. To decline a proposal:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json investigation dismiss --invocation-id '<invocation-id>' \
  --proposal-hash '<proposal-hash>' --operator 'your-name'
```

Decrypting/exporting a transcript is deliberate and attributed. Use a protected
output path and never commit it:

```bash
$FORGE --source /reviews/protocol-source --workspace /reviews/protocol-workspace \
  --json investigation transcript export --invocation-id '<invocation-id>' \
  --type raw_response --operator 'your-name' \
  --transcript-key-ref env:FORGE_CODEGRAPH_TRANSCRIPT_KEY \
  --output /reviews/restricted/invocation-response.txt
```

Available export types are `rendered_prompt`, `tool_turn_prompt`, and
`raw_response`.

## 7. First real engagement

1. Ingest and analyse a clean, small target.
2. Manually inspect one sensitive function using graph evidence.
3. Build the `embeddinggemma` index and retrieve material for one question.
4. Create one small M6 context manifest and make one named-profile call.
5. Verify every proposed claim against source, graph evidence, and reproducible
   testing where appropriate.
6. Record coverage and dismiss/reject the proposal, or accept a precise
   observation/hypothesis with validated references.

Do not start with a whole-repository prompt or allow the provider to choose its
own scope. Forge is intentionally designed for small attributable questions.

## 8. Troubleshooting

| Symptom | Response |
| --- | --- |
| Dirty-source rejection | Commit/stash changes, or deliberately use `--allow-dirty` so the content enters snapshot identity. |
| Compiler/import failure | Correct compiler, pragma, remapping, or dependency evidence. Do not fabricate graph facts. |
| Semantic index stale | Build a new index for the current fixed snapshot. |
| Provider profile rejected | Check its exact field set, endpoint, allowed model, and `env:NAME` reference. |
| Credential unavailable | Export the variable named by the profile; do not place it in JSON or CLI arguments. |
| Transcript key unavailable/wrong | Supply the exact base64 32-byte key through its named environment reference. Forge cannot recover ciphertext without it. |
| Proposal is weak | Dismiss/reject it, or accept only a narrower evidence-referenced claim. Never auto-promote it. |

## 9. Qualification

Before relying on a development or release candidate, run from the Forge
checkout:

```bash
.venv/bin/ruff check src tests
.venv/bin/ruff format --check src tests
.venv/bin/mypy src
.venv/bin/pytest -q -x
git diff --check
```

For an audit conclusion, the final gate remains human: trace source, reproduce
behaviour where appropriate, preserve exact evidence, and make the judgement
yourself.
