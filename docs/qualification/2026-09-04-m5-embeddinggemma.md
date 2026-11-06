# Milestone 5 EmbeddingGemma local acceptance — 2026-09-04

## Scope

This is an operational acceptance run of the user-selected local Ollama model
`embeddinggemma`, not a comparison or a security assessment. It used a clean,
disposable Git fixture containing `src/Fixture.sol`, freshly ingested and
analyzed by the Milestone 5 checkout. The generated sidecar lived outside the
fixture repository.

## Model and index identity

- Provider: local loopback Ollama 0.32.5.
- Requested model: `embeddinggemma`.
- Resolved digest:
  `85462619ee721b466c5927d109d4cb765861907d5417b9109caebc4e614679f1`.
- Embedding dimension: 768.
- Normalization: `l2-unit-v1`.
- Corpus: 52 immutable source-and-evidence chunks.
- Index: `semantic-index_b4fa9e121635ae4412b494dc`.
- Corpus fingerprint:
  `7cac456ef8d142b5a940da7132ccbf9d16ab85b5376a43e9b83389c935ea37d2`.

The provider resolved the untagged operational request through the installed
`embeddinggemma:latest` record and persisted the immutable digest, not the
mutable tag.

## Results

The maintained source-location question, “Which function changes the value
state variable?”, returned a matching source chunk and produced:

```text
recall@10:       1.0
aggregate latency: 1925.42 ms
question latency:  1519.06 ms
process CPU:          0.347 s
max RSS:           31,648 KiB
```

The returned candidates retained their original source file hashes/spans or
evidence IDs. No graph facts, audit coverage, assessments, review state, or
findings were changed by build, benchmark, or query.

## CPU timeout correction

On the CPU-only host, a 50-chunk local embedding batch measured 41.39 seconds.
The former 15-second provider timeout was therefore too short for a valid
selected-model build. The provider now has a bounded, configurable 120-second
default; regression tests prove both that an untagged request resolves to the
installed `:latest` tag's digest and that the configured bound reaches the
local HTTP request.

## Stale-index rejection

After changing the fixture source without rebuilding, index status became
`stale` with the reason `snapshot source content hash mismatch:
src/Fixture.sol`. The same semantic query then failed closed and returned no
retrieval candidates.

## Boundary

This run establishes only local retrieval behavior for the selected model and
fixture corpus. Similarity remains retrieval guidance, not graph evidence or
an audit/finding lifecycle action. It does not authorize Milestone 6.
