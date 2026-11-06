# Milestone 6: AI-Assisted Investigation Design

**Date:** 2026-09-04
**Status:** Design approved in principle; implementation requires review of this document
**Scope:** Schema v10 and a bounded, provider-neutral investigation service

## 1. Purpose and authority boundary

Milestone 6 adds an optional chat-model assistant for investigation. It may read a bounded, explicitly selected view of a fixed CodeGraph snapshot and propose analysis. It is not an authority over CodeGraph.

The enduring authority chain is:

```text
deterministic graph and source evidence
  -> bounded read-only graph and semantic retrieval
  -> model invocation transcript and ephemeral proposals
  -> explicit operator review
  -> durable OBSERVATION or HYPOTHESIS
  -> separate evidence and human-gated candidate/validation work
```

The following are schema- and service-level invariants:

- An adapter, invocation, model response, citation, tool call, similarity result, or proposal cannot mutate graph facts, graph evidence, audit coverage, assessment outcome, review state, or an existing finding.
- Only an explicit operator acceptance may persist an M6 `OBSERVATION` or `HYPOTHESIS`. It does not create or advance `CANDIDATE` or `VALIDATED`.
- M6 accepted claims are separate from the existing detector-oriented `security_findings` table and do not change its validation status.
- Proposal provenance is durable enough to prove the source of a later operator action, but is non-authoritative invocation evidence: it is neither a claim nor audit state.
- A provider never queries CodeGraph directly. Context construction and all tool execution occur in the provider-neutral invocation service.
- Provider-normalized citations and tool calls are transcript evidence only. Forge must independently resolve every claimed reference to known, snapshot- and scope-coherent records before storing it as a claim reference.
- Every invocation has explicit repository, snapshot, and scope provenance. There is no active/latest snapshot fallback.

M6 is **AI-assisted investigation**, not autonomous auditing or validation.

## 2. Explicit non-goals

M6 does not:

- change graph extraction, compiler handling, detector behavior, M4 coverage, assessment, review, or finding-validation semantics;
- add an autonomous agent loop, arbitrary code execution, Foundry execution, red/blue-team workflows, or an external agent framework;
- build, repair, or select semantic indexes automatically;
- permit arbitrary SQL, filesystem reads, network tools, arbitrary URLs, or arbitrary provider headers through a model request;
- persist private chain-of-thought or require a provider to reveal it;
- store API keys, bearer tokens, authorization headers, transcript-encryption keys, or environment-secret values in SQLite, sidecars, prompts, or logs;
- export decrypted transcripts by default; or
- add an adapter-specific route around profile enforcement, context bounds, transcript capture, encryption, or proposal gating.

The model-visible material retained by Forge is limited to ordinary observable input/output: rendered prompt, ordinary response content, structured output, normal tool calls, citations, finish reason, and usage metadata when supplied.

## 3. Architecture

```text
Operator
  -> named provider profile
  -> bounded context assembler
       -> GraphQueryService on explicit snapshot/scope
       -> Semantic retrieval on explicit ready index/snapshot/scope/model
  -> provider-neutral invocation service
       -> provider adapter
       -> observable provider response
  -> encrypted, hashed local transcript evidence
  -> ephemeral proposals
  -> operator accept / dismiss / reject
  -> durable investigation claim (OBSERVATION or HYPOTHESIS only)
```

The invocation service is the policy boundary. It owns profile validation, late credential resolution, context construction, tool-call bounds, transcript hashing/encryption, failure recording, reference verification, and the rule that model output is proposal-only. Adapters translate an already bounded provider-neutral request to/from one provider protocol. They receive neither a database handle nor any CodeGraph query capability.

### 3.1 Named provider profiles

An operator supplies a profile configuration file explicitly. M6 v1 uses a strict JSON format so parsing needs no new configuration-language dependency. Profiles contain only non-secret operational policy:

- stable profile name and provider family;
- fixed base endpoint identity;
- allowed requested models;
- bounded/default generation parameters;
- non-secret credential reference; and
- optional declared provider/model metadata.

The initial adapter family is `openai_compatible_chat_v1`. It covers OpenAI's compatible chat endpoint shape and explicitly configured compatible services such as OpenRouter and FreeLLMAPI. A later native adapter may be added only through the same provider-neutral interface; it receives no extra authority.

An invocation names a profile and model. It cannot override endpoint, credential reference, transport headers, or model policy. Remote profiles use HTTPS. A loopback HTTP endpoint is permitted only when explicitly named in a profile. URLs with embedded credentials are rejected.

The invocation records a canonical non-secret profile snapshot/fingerprint, adapter id/version, provider family, endpoint identity, requested model, and resolved provider model/version/digest when exposed. Some providers cannot expose an immutable model identity; those calls retain the requested model and an explicit `identity_unresolved` state rather than pretending reproducibility.

Credentials are resolved immediately before transport from the profile's credential reference. The v1 resolver supports an explicit `env:NAME` reference; its interface is extensible to keyrings or managed stores. Secret values are passed only to the transport layer and are forbidden from all persisted, returned, or logged objects.

### 3.2 Bounded context and tool calls

The operator creates an investigation with a fixed repository, snapshot, and scope. An invocation supplies an explicit bounded context manifest. The context assembler validates each item before the adapter boundary and records its canonical references and hashes.

Allowed context sources are:

- fixed `GraphQueryService` operations using explicit snapshot and scope;
- exact source/evidence references already proven coherent with that boundary;
- M4 coverage records and gaps coherent with that boundary; and
- M5 semantic results from an explicit, ready index whose snapshot, scope, corpus, and model identity match the request.

Semantic retrieval remains retrieval, not evidence of a graph fact. A stale, cross-snapshot, cross-scope, or cross-model index fails closed. The context manifest includes retrieval/index identity and result/chunk provenance when semantic context is used.

M6 may support provider tool calls, but only as a bounded service-controlled loop. The adapter normalizes a requested tool call; the invocation service validates it against the fixed read-only graph/semantic tool schema, executes it, records the call/result as transcript evidence, and supplies the result in the next provider-neutral turn. The adapter never executes it.

Initial limits are deliberately conservative and configurable only in the profile/service policy: at most two model completion rounds, four tool calls, and a total context budget fixed before the first transport call. Each graph query also remains within `GraphQueryService` limits, with M6 policy allowed to tighten but never raise those limits. Unsupported, malformed, or exhausted tool requests fail the invocation rather than becoming an unbounded loop.

### 3.3 Provider-neutral interfaces

The implementation will expose small typed seams equivalent to:

```python
ProviderProfileLoader -> ProviderProfile
CredentialResolver.resolve(reference) -> secret material
TranscriptKeyProvider.resolve(reference) -> key_id, key_material
ChatProviderAdapter.invoke(request) -> ObservableProviderResponse
InvestigationContextAssembler.build(request) -> BoundedContext
InvestigationInvocationService.invoke(request) -> InvocationResult
```

`ChatProviderAdapter` accepts only provider-neutral messages, allowed tool definitions/results, and non-secret transport configuration. Its normalized response includes observable response content, ordinary structured output, normal tool calls/citations, finish reason, usage, and provider model identity when available. Raw transport request headers are never part of that response or its transcript.

No adapter method receives a repository path, database connection, graph service, semantic service, transcript key, or persistence service. This interface shape is an enforceable part of the boundary, not a convention.

## 4. Transcript custody and encryption

Forge retains the exact rendered prompt actually sent and the exact observable raw provider response before downstream proposal parsing. Both are local, restricted evidence and both have SHA-256 plaintext hashes.

M6 v1 uses AES-256-GCM via a reviewed cryptographic library. A `TranscriptKeyProvider` is required at runtime and returns `{key_id, key_material}`. The initial operator interface accepts a raw base64-encoded 32-byte key through an explicit environment reference such as `env:FORGE_CODEGRAPH_TRANSCRIPT_KEY`; the environment variable is an interface, not a storage model. Future providers may resolve key references from an OS keyring, hardware-backed store, or managed vault without changing evidence schema.

The key never enters SQLite, transcript sidecars, configuration snapshots, or logs. API credentials and transcript keys are separate trust domains.

For each encrypted body, Forge persists only:

- non-secret `key_id`;
- encryption algorithm/version;
- nonce/IV, ciphertext, and AEAD tag (or an equivalent representation);
- a hash of the canonical associated data; and
- the plaintext content hash.

The canonical associated data binds the ciphertext to the investigation id, snapshot id, scope id, invocation id, and transcript type. Transplanting a ciphertext to another invocation or transcript type must fail authentication. Missing, malformed, or wrong keys fail closed: metadata and hashes may be shown, but plaintext cannot be shown, replaced, or silently re-encrypted.

There is no convenience/default/machine-derived key. Re-encryption is append-only: Forge retains the old ciphertext, creates a new encrypted-body record, and records a re-encryption event linking the old and new bodies. Historical ciphertext is never updated or silently replaced. Decrypted transcript export requires an explicit operator action and a named output path; normal commands show only metadata, hashes, and provenance.

Provider errors are treated differently from normal observable responses: M6 stores only bounded failure metadata by default—failure class, safe message/code, timestamps, profile/model identity, and a prompt hash if the prompt was completed. It does not persist an unredacted provider error body, which can contain accidental secret-bearing material.

## 5. Schema v10

Schema v10 adds append-only M6 records; it does not alter M4/M5 semantics or rewrite existing tables. Exact column types/names may follow repository conventions, but these records and relationships are required.

| Record | Required purpose |
| --- | --- |
| `investigations` | Fixed repository/snapshot/scope, operator, stated purpose, timestamps. |
| `investigation_context_items` | Ordered, typed, provenance-checked graph/evidence/semantic context references and canonical content hashes. |
| `investigation_invocations` | Profile snapshot/fingerprint, adapter and model identity, bounded generation/context metadata, status, timestamps, prompt/response hashes, and safe failure metadata. |
| `investigation_proposals` | Durable non-authoritative provenance only: invocation id, proposal hash, response hash, parser id/version, ordinal, and suggested kind. It stores no durable claim or lifecycle state. |
| `investigation_encrypted_bodies` | General immutable AEAD body store for `rendered_prompt`, `raw_response`, `accepted_claim_text`, and protected operator rationale; owner identity, key id, AES-GCM metadata, AAD hash, plaintext hash, and ciphertext. |
| `investigation_operator_actions` | Explicit accept/dismiss/reject decision, operator, timestamp, source invocation/proposal hash, and optional protected-rationale body reference. |
| `investigation_claims` | Accepted `OBSERVATION` or `HYPOTHESIS` only; source invocation/action/proposal, exact accepted-text body/hash, operator, timestamp, and edited flag. |
| `investigation_claim_references` | Independently resolved, typed graph/evidence/semantic references used by an accepted claim. |
| `investigation_reencryption_events` | Explicit append-only key-rotation history linking an old encrypted-body record to a newly created encrypted-body record. |

`investigation_encrypted_bodies` is not restricted to invocation transcripts: it makes the storage and AEAD metadata for accepted claim text and protected dismissal/rejection rationales explicit. This preserves exact protected text without exposing it in SQLite plaintext. A dismissal or rejection records an operator action but creates no `investigation_claims` row.

Acceptance is one database transaction: the operator action, encrypted accepted-claim text, claim record, and all validated claim references either commit together or none commits. A claim is never visible with an unrecorded action, missing protected text, or a partial reference set.

All repository/snapshot/scope-bound references are checked during insertion. For example, an edge, evidence item, coverage gap, semantic chunk, or finding reference must be coherent with the investigation boundary and any referenced semantic index. Cross-boundary references fail before persistence. Typed reference checks must use canonical provenance (and only exact existing compatibility fallbacks), never inferred provenance.

An invocation is immutable after terminal success/failure. A failed invocation may have a prompt transcript when encryption completed before transport, but it has no fabricated response transcript or proposals. A coherent rebuild/new invocation creates a new identity rather than overwriting evidence.

## 6. Proposal and operator workflow

Successful model output is parsed into ephemeral proposals only. A proposal contains its text, kind suggestion (`OBSERVATION` or `HYPOTHESIS`), rationale, confidence as provider output, source invocation id, response/proposal hash, and untrusted cited ids. It is returned to the operator but is not durable audit state. Forge additionally persists the minimal `investigation_proposals` provenance tuple—invocation id, canonical proposal hash, response hash, parser/version, ordinal, and suggested kind—so a later acceptance can prove that its `--proposal-hash` originated from that exact invocation. The tuple contains no accepted text, claim, or authority.

The operator has three distinct actions:

1. **Accept:** supplies identity and exact accepted text, identifies its source proposal hash, and may mark that text as edited. Forge verifies the durable proposal-provenance tuple belongs to the named invocation, independently validates the submitted references, and atomically writes the acceptance action, encrypted accepted-text body, one protected `OBSERVATION` or `HYPOTHESIS` claim, and all claim references. They commit together or none commits.
2. **Dismiss:** records that a proposal was considered and declined; no claim is created.
3. **Reject:** records an explicit rejection, optionally with protected rationale; no claim is created.

Acceptance cannot select `CANDIDATE` or `VALIDATED`; M6 exposes no such transition. Later milestones may establish separate evidence and human gates that reference these claims. An accepted claim still has zero authority over graph truth, coverage, assessment, review state, detector state, candidate status, or validation status.

## 7. Initial command surface

The CLI will add an `investigation` command family rather than overload graph, coverage, finding, or semantic commands:

```text
investigation create   --snapshot-id --scope-id --operator --purpose
investigation invoke   --investigation-id --profile --profile-config
                       --model --context-manifest --transcript-key-ref
investigation status   --investigation-id | --invocation-id
investigation accept   --invocation-id --proposal-hash --kind --operator
                       --accepted-text-file [--edited] [--references-file]
investigation dismiss  --invocation-id --proposal-hash --operator
investigation reject   --invocation-id --proposal-hash --operator
investigation transcript export --invocation-id --type --operator
                       --transcript-key-ref --output
```

The detailed command spelling may be aligned with existing CLI conventions, but these policy properties are fixed:

- invocation has no `--endpoint`, `--api-key`, arbitrary header, raw SQL, or unbounded query option;
- models and endpoint policy originate only from a named profile;
- no command defaults a snapshot/scope/index/model from current state;
- acceptance text is supplied from a file, avoiding accidental shell-history retention of sensitive investigation material;
- transcript plaintext is never printed by default; and
- all modifying commands require a named operator identity.

## 8. Acceptance and test contract

Normal automated tests use deterministic fake chat adapters, a deterministic test key provider, and a local fake HTTP transport. They must not require Ollama, OpenAI, OpenRouter, FreeLLMAPI, network credentials, or live internet.

The acceptance suite must prove at least:

1. v9-to-v10 migration preserves M4 coverage, M5 indexes/chunks, graph facts, evidence, and existing findings.
2. A named profile permits only its endpoint/model/parameter policy; arbitrary endpoint, header, model, credential, and invalid transport requests fail.
3. The adapter receives only bounded provider-neutral context and has no graph or persistence capability.
4. Graph queries, semantic queries, tool calls, and exact references reject wrong repository, snapshot, scope, stale index, or mismatched model.
5. Prompt and observable response are stored exactly, encrypted, and hashed; wrong key, altered ciphertext/tag, and transplanted ciphertext/AAD fail closed.
6. No key, API credential, authorization header, or secret-bearing provider error is present in SQLite, encrypted-body metadata, structured output, or logs.
7. A bounded invocation failure records safe metadata and any completed prompt hash, but no response/proposal fabricated from the failure.
8. Provider citations/tool calls remain untrusted until Forge resolves them to coherent local references.
9. Successful invocation produces no durable claim without explicit operator acceptance, while retaining only the minimal non-authoritative proposal-provenance tuple needed to verify a later proposal hash. Accept atomically records operator/source/edit status, encrypted exact protected text, validated references, and the claim; dismiss and reject record no claim.
10. Re-encryption retains the old encrypted body, creates a distinct new body, and records an old-to-new re-encryption link; in-place ciphertext replacement is impossible.
11. Create, invoke, status, export, accept, dismiss, and reject do not mutate graph facts, graph evidence, coverage events/current position, assessment, review state, `security_findings`, or validation state. Only M6 tables may change.
12. No M6 path can create `CANDIDATE` or `VALIDATED`.
13. Transcript export needs the operator-supplied key and an explicit file output; it cannot print plaintext as an incidental status result.

The standard repository qualification gate remains:

```text
ruff check src tests
ruff format --check src tests
mypy src
pytest -q -x
git diff --check
```

## 9. Implementation sequence

After this design is reviewed and accepted, implementation will be planned and executed test-first in these bounded increments:

1. Schema v10 models/migration and provenance validation, with migration tests.
2. Profile, credential-reference, transcript-key, AEAD, and deterministic fake adapter seams, with no network dependency.
3. Bounded context assembly and provider-neutral invocation persistence, including failure handling and no-mutation tests.
4. OpenAI-compatible adapter and strictly bounded tool-call loop against local fake transport.
5. Proposal parsing plus explicit accept/dismiss/reject workflow and protected claim evidence.
6. CLI, documentation, full qualification, and a focused M6 integration commit.

Each increment must stop at its first independent test/gate failure rather than widening scope. Real provider smoke testing, if performed, uses an explicitly named profile and operator-supplied credentials/key outside ordinary tests.
