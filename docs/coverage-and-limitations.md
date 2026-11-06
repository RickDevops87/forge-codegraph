# Coverage and limitations

`forge-codegraph coverage` reports missing compiler facts, unresolved upstream
references, unresolved security edges, and known analyzer limitations.
Absence of a gap does not mean absence of a vulnerability.

Current limitations include:

- fresh ingestion currently requires a local directory and a local `solc`
  executable compatible with Solidity 0.8.x source;
- fresh ingestion uses controlled `solc --standard-json`; it does not execute
  Foundry tests, deployment scripts, project shell hooks, RPC calls, or live
  chain interactions;
- non-Foundry repositories are supported only when Solidity sources are under
  recognized roots and imports resolve from local files/remappings;
- malformed Solidity, unsupported pragmas, missing compilers, missing
  dependencies, unresolved imports, duplicate/conflicting top-level symbols,
  and compiler failures stop ingestion explicitly rather than producing a
  partial successful graph;
- fresh ingestion materializes declaration-level compiler structural input, not
  the complete authoritative graph relationship model planned for later phases;
- no automatic vulnerability or severity analysis;
- no complete transitive propagation of internal/library-call effects; every
  observed internal/library call is recorded as a review gap;
- narrow explicit owner/admin/role authorization recognition;
- no complete Solidity type-system reconstruction;
- inherited members are enriched only when their compiler AST is present in the
  same compilation unit;
- ERC-7201 members require the standard storage-location annotation;
- assembly/Yul is not interpreted and always produces an explicit review gap;
- native-value flow is represented, but token semantics and balances are not
  propagated;
- delegatecall and upgrade relationships are represented, but complete proxy,
  initializer, oracle, bridge, signature, and storage-layout comparison
  analysis is not implemented;
- no frontend-to-wallet-to-ABI correlation;
- no runtime capture or live-chain interaction;
- no PoC generation;
- no auditor plugin or MCP integration.

Dirty Git sources are rejected by default. `--allow-dirty` records a digest of
staged, unstaged, and untracked content and marks the result non-reproducible at
the commit alone. Status reports source, commit/dirty state, scope, compiler,
and CodeGraph freshness separately. Analysis fails closed on any mismatch.

Compiler selectors are never guessed. Missing `methodIdentifiers` creates a
gap. Compiler/CodeGraph correlation currently uses bounded file/name evidence
only when the explicit CodeGraph compatibility path is used; ambiguous or
absent matches remain explicit and require review.

Dynamic dispatch, unresolved call targets, unsupported alias chains, and
ambiguous compiler references are represented as gaps or unresolved relations.
They are not converted into inferred target identities.

The query interface is read-only and returns only stored graph facts for one
snapshot and scope. Bounded traversal can report `truncated=true`; neither an
empty result nor a complete-looking path is a claim that no vulnerability or
alternative path exists.

Local semantic retrieval is separate from the factual graph query interface.
It searches immutable, snapshot/model-scoped source and evidence corpora with
bounded cosine scoring and returns only stored exact provenance. An unavailable,
stale, malformed, or cross-boundary index fails closed. Similarity does not
constitute graph evidence and cannot advance audit coverage, assessment,
review, or finding lifecycle state.

All graph candidates require manual review and reproducible PoCs under the
target program’s scope and rules before they can become reportable findings.


## Compiler-semantic analysis gate

Forge CodeGraph must establish compiler context before making version-sensitive
security conclusions. A pragma is a constraint, not proof of the compiler that
built the artifact. Build-info provenance is preferred; unknown or ambiguous
context is recorded as a semantic-context coverage gap rather than silently
assuming modern Solidity 0.8.x semantics.
