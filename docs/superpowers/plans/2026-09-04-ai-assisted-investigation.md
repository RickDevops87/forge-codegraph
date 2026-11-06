# Milestone 6: AI-Assisted Investigation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a provider-neutral, provenance-bound M6 investigation service that retains encrypted model transcripts and permits only explicit operator acceptance of durable observations or hypotheses.

**Architecture:** Schema v10 adds append-only M6 evidence tables without altering M0–M5 authoritative tables. A provider-neutral invocation service assembles bounded snapshot/scope context, enforces named profiles and transcript custody, and calls adapters that only translate provider protocols. Invocation results create non-authoritative proposal provenance; one atomic operator action is required to create a protected M6 claim.

**Tech Stack:** Python 3.12, SQLite, stdlib `urllib` and `json`, `cryptography` AES-256-GCM, pytest, Ruff, mypy.

**Spec:** `docs/superpowers/specs/2026-09-04-ai-assisted-investigation-design.md`

## Global Constraints

- Schema version advances from exactly `9` to exactly `10`; migration preserves all M4 coverage and M5 retrieval rows.
- M6 must never mutate graph facts/evidence, coverage events or derived current position, assessment outcome, review state, `security_findings`, or validation state.
- Every create/invoke/read/accept action has explicit repository, snapshot, and scope provenance; never select a latest/active default.
- Adapters receive no database, graph, semantic, filesystem, persistence, or transcript-key capability.
- Profiles are named, loaded from explicit JSON, and own endpoint/model/parameter/credential policy. No invocation flag accepts endpoint, API key, arbitrary header, or raw SQL.
- Remote profile endpoints are HTTPS; HTTP is allowed only for an explicitly named loopback profile; reject embedded URL credentials.
- Credential resolution happens immediately before transport. API credentials, encryption keys, authorization headers, and secret-bearing error bodies never enter SQLite, ciphertext metadata, rendered output, or logs.
- Use AES-256-GCM only in M6 v1. Keys are operator supplied as base64-decoded 32-byte material through `TranscriptKeyProvider`; no fallback, derived, stored, or default key exists.
- The encrypted-body AAD is canonical JSON binding investigation id, snapshot id, scope id, invocation id, and body type. Missing/wrong key and altered/transplanted ciphertext fail closed.
- Re-encryption is append-only: retain the old encrypted body, create a new body, then insert an old-to-new event. Never update ciphertext in place.
- Model output, normalized citations, and tool calls are untrusted transcript evidence. Forge independently resolves referenced local IDs before storing a claim reference.
- Proposals may have durable non-authoritative provenance only. They cannot create a claim, coverage event, finding, candidate, or validation transition.
- Acceptance atomically inserts the operator action, protected accepted text, M6 claim, and all validated claim references, or rolls all of them back.
- M6 claim kinds are only `observation` and `hypothesis`. It provides no `candidate` or `validated` transition.
- Ordinary tests use fake chat/embedding/key providers and a local fake HTTP transport; no live OpenAI-compatible provider, credentials, network, or Ollama is required.
- Stop at the first independent failure in each task. Do not broaden M6 into detector, Foundry, autonomous-agent, red/blue-team, or report-generation work.
- Stage named files only; make one focused, non-amended commit per completed task.

---

## File Structure

| Path | Responsibility |
| --- | --- |
| `src/forge_codegraph/db.py` | Schema v10 DDL, v9→v10 migration, and narrow transactional M6 persistence queries. |
| `src/forge_codegraph/investigation.py` | M6 request/value types, investigation repository, claim/proposal lifecycle, AEAD custody, and atomic acceptance service. |
| `src/forge_codegraph/investigation_context.py` | Explicit context-manifest parsing, fixed graph/semantic read-only execution, canonical context hashing, and tool-call bounds. |
| `src/forge_codegraph/chat_providers.py` | Named profile loading, non-secret policy validation, credential/key-provider interfaces, normalized chat protocol, and OpenAI-compatible adapter. |
| `src/forge_codegraph/service.py` | Thin `ForgeCodeGraph` M6 facade that opens the graph and delegates to M6 services with explicit boundaries. |
| `src/forge_codegraph/cli.py` | `investigation` command family; it accepts only profile/config/key/context references, operator identity, and file paths. |
| `pyproject.toml` | Runtime dependency declaration for `cryptography`. |
| `tests/test_migrations.py` | v9→v10 preservation and M6 table/constraint migration tests. |
| `tests/test_investigation_schema.py` | Provenance/reference validation, proposal provenance, append-only re-encryption, and atomic acceptance rollback tests. |
| `tests/test_investigation_security.py` | Profile restriction, key/AEAD, secret-redaction, and safe failure-record tests. |
| `tests/test_investigation_context.py` | Explicit bounded graph/semantic context and tool-loop boundary tests. |
| `tests/test_investigation_service.py` | Fake-adapter invocation/proposal/acceptance and M0–M5 non-mutation tests. |
| `tests/test_investigation_adapter.py` | Local fake HTTP OpenAI-compatible request/response normalization tests. |
| `tests/test_investigation_cli.py` | CLI argument rejection, explicit-boundary, acceptance-file, and transcript-export tests. |
| `docs/engineering/CURRENT_STATE.md` | M6 current-state update only after all M6 gates pass. |
| `docs/engineering/REFACTORED_ROADMAP.md` | Mark M6 delivered only after qualification passes. |

## Task 1: Schema v10 and M6 value contract

**Files:**

- Modify: `src/forge_codegraph/db.py: SCHEMA_VERSION, SCHEMA, SecurityGraph.migrate(), _migrate_v9_to_v10()`
- Create: `src/forge_codegraph/investigation.py`
- Modify: `tests/test_migrations.py`
- Create: `tests/test_investigation_schema.py`

**Interfaces:**

- Produces `ProposalKind`, `OperatorActionKind`, `EncryptedBodyType`, `InvestigationError`, and immutable request/reference dataclasses from `forge_codegraph.investigation`.
- Produces `SecurityGraph.migrate()` support for a v9 sidecar reaching v10 without changing pre-existing authoritative rows.
- Later tasks consume `investigations`, `investigation_context_items`, `investigation_invocations`, `investigation_proposals`, `investigation_encrypted_bodies`, `investigation_operator_actions`, `investigation_claims`, `investigation_claim_references`, and `investigation_reencryption_events`.

- [ ] **Step 1: Write the failing v9-to-v10 migration and table-shape tests**

  Add a v9 fixture with one row in each M4/M5 authoritative table and assert after `migrate()`:

  ```python
  graph.migrate()

  assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 10
  assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 1
  assert graph.scalar("SELECT COUNT(*) FROM semantic_indexes") == 1
  assert {
      "investigations",
      "investigation_proposals",
      "investigation_encrypted_bodies",
      "investigation_reencryption_events",
  } <= {row[0] for row in graph.query(
      "SELECT name FROM sqlite_master WHERE type='table'"
  )}
  assert graph.query("PRAGMA foreign_key_check") == []
  ```

  Add an empty-new-sidecar assertion that all M6 tables exist after `SecurityGraph(path).migrate()`.

- [ ] **Step 2: Run the migration tests to verify they fail**

  Run:

  ```bash
  .venv/bin/pytest tests/test_migrations.py -q
  ```

  Expected: FAIL because schema version is 9 and M6 tables do not exist.

- [ ] **Step 3: Define the M6 types and add v10 DDL/migration**

  In `investigation.py`, define the fixed enums and input shapes used by all following tasks:

  ```python
  class ProposalKind(StrEnum):
      OBSERVATION = "observation"
      HYPOTHESIS = "hypothesis"

  class OperatorActionKind(StrEnum):
      ACCEPT = "accept"
      DISMISS = "dismiss"
      REJECT = "reject"

  class EncryptedBodyType(StrEnum):
      RENDERED_PROMPT = "rendered_prompt"
      RAW_RESPONSE = "raw_response"
      ACCEPTED_CLAIM_TEXT = "accepted_claim_text"
      OPERATOR_RATIONALE = "operator_rationale"
  ```

  Set `SCHEMA_VERSION = 10`. Add the v10 DDL to `SCHEMA` and a `_migrate_v9_to_v10()` method following the existing `BEGIN IMMEDIATE` / rollback / version-row pattern. Add the `elif int(current) == 9` migration route.

  Define the M6 table keys and checks as follows:

  - `investigations`: immutable id, repository/snapshot/scope FKs, creator/operator, purpose, timestamp.
  - `investigation_context_items`: investigation FK, ordinal, kind, canonical JSON/hash, and typed local reference columns; unique `(investigation_id, ordinal)`.
  - `investigation_invocations`: investigation FK, non-secret profile snapshot/fingerprint, adapter/version, endpoint identity, requested/resolved model, identity state, generation/context JSON/hashes, terminal status, timestamps, prompt/response hashes, and safe failure fields.
  - `investigation_proposals`: invocation FK, proposal hash, response hash, parser id/version, ordinal, suggested kind; unique `(invocation_id, ordinal)` and `(invocation_id, proposal_hash)`.
  - `investigation_encrypted_bodies`: immutable body id, investigation/invocation/action/claim owner references, body type, key id, algorithm/version, nonce, ciphertext, tag, AAD hash, plaintext hash, created time; unique owner/body-type identity.
  - `investigation_operator_actions`: immutable action id, investigation/invocation/proposal FKs, action kind, operator, timestamp, optional rationale-body FK.
  - `investigation_claims`: immutable id, investigation/invocation/proposal/action FKs, kind restricted to `observation`/`hypothesis`, accepted-text-body FK/hash, operator, edited boolean, timestamp.
  - `investigation_claim_references`: claim FK plus exactly one typed coherent local reference; unique per claim/reference.
  - `investigation_reencryption_events`: immutable event id, old encrypted-body FK, new encrypted-body FK, actor/timestamp/reason; old and new body ids must differ and each pair is unique.

  Use foreign keys and `CHECK` constraints for fixed enum columns and exactly-one typed reference columns. Do not add any trigger or foreign key touching `security_findings` status, coverage events, graph tables, or semantic rows.

- [ ] **Step 4: Run the focused migration tests to verify they pass**

  Run:

  ```bash
  .venv/bin/pytest tests/test_migrations.py -q
  ```

  Expected: PASS; the v9 fixture reaches exactly v10 and pre-M6 row counts remain unchanged.

- [ ] **Step 5: Commit the schema foundation**

  Run:

  ```bash
  git add src/forge_codegraph/db.py src/forge_codegraph/investigation.py tests/test_migrations.py tests/test_investigation_schema.py
  git commit -m "feat: add M6 investigation evidence schema"
  ```

## Task 2: Profiles, credential/key seams, and AEAD body custody

**Files:**

- Create: `src/forge_codegraph/chat_providers.py`
- Modify: `src/forge_codegraph/investigation.py`
- Modify: `pyproject.toml`
- Create: `tests/test_investigation_security.py`

**Interfaces:**

- Consumes: `EncryptedBodyType`, `InvestigationError`, and v10 encrypted-body storage from Task 1.
- Produces `ProviderProfile`, `ProviderProfileLoader`, `CredentialResolver`, `EnvCredentialResolver`, `TranscriptKeyProvider`, `EnvTranscriptKeyProvider`, `encrypt_body()`, and `decrypt_body()`.
- Later tasks consume `ProviderProfile` and an encrypted `EncryptedBody` value without ever receiving secret material from an adapter.

- [ ] **Step 1: Write failing profile and AEAD tests**

  Add tests that exercise only fakes and temporary environment variables:

  ```python
  key_provider = EnvTranscriptKeyProvider({"FORGE_CODEGRAPH_TRANSCRIPT_KEY": key_b64})
  key = key_provider.resolve("env:FORGE_CODEGRAPH_TRANSCRIPT_KEY")

  body = encrypt_body(
      plaintext=b"exact rendered prompt",
      key=key,
      aad=canonical_aad(
          investigation_id="inv-1", snapshot_id="snap-1", scope_id="scope-1",
          invocation_id="call-1", body_type=EncryptedBodyType.RENDERED_PROMPT,
      ),
  )
  assert decrypt_body(body, key=key, aad=body.aad) == b"exact rendered prompt"

  with pytest.raises(InvestigationError, match="authentication"):
      decrypt_body(replace(body, ciphertext=b"\x00" + body.ciphertext[1:]), key=key, aad=body.aad)
  ```

  Cover all of these cases:

  - absent, non-base64, and non-32-byte transcript keys fail;
  - wrong key and AAD for another invocation/body type fail;
  - no constructor creates a default key;
  - remote HTTP and embedded URL credentials fail profile validation;
  - profile model/parameter policy rejects an unlisted model or value outside its declared bound;
  - profile snapshots exclude credential values;
  - a provider error body containing `Authorization: Bearer secret` is reduced to safe failure metadata and is not persisted.

- [ ] **Step 2: Run the security tests to verify they fail**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_security.py -q
  ```

  Expected: FAIL because profiles, key providers, and AEAD functions are absent.

- [ ] **Step 3: Implement strict JSON profiles and AEAD custody**

  Add `cryptography>=43.0` to `[project].dependencies`. Implement these typed contracts:

  ```python
  @dataclass(frozen=True)
  class ProviderProfile:
      name: str
      adapter_kind: str
      endpoint: str
      allowed_models: tuple[str, ...]
      credential_reference: str
      max_completion_rounds: int
      max_tool_calls: int
      max_context_characters: int

  class CredentialResolver(Protocol):
      def resolve(self, reference: str) -> str: ...

  class TranscriptKeyProvider(Protocol):
      def resolve(self, reference: str) -> TranscriptKey: ...
  ```

  `ProviderProfileLoader.load(path, name)` must parse strict JSON, validate every required field, canonicalize only non-secret policy into a snapshot/fingerprint, and accept only `openai_compatible_chat_v1` in v1.

  Implement `EnvCredentialResolver` and `EnvTranscriptKeyProvider` to accept only `env:NAME`; do not return or stringify secret values in exceptions. Use `cryptography.hazmat.primitives.ciphers.aead.AESGCM` with a fresh 12-byte nonce. Store the 16-byte tag separately from ciphertext. Define canonical UTF-8 JSON AAD with sorted keys and no whitespace.

  Implement an `EncryptedBodyStore` in `investigation.py` that inserts immutable bodies and decrypts only after key/AAD/hash verification. Its re-encryption method must insert a new body and an `investigation_reencryption_events` row in one transaction; it must not issue `UPDATE investigation_encrypted_bodies`.

- [ ] **Step 4: Run security tests to verify they pass**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_security.py -q
  ```

  Expected: PASS; ciphertext tampering and cross-invocation transplant tests fail closed, while valid decrypt/re-encryption succeeds.

- [ ] **Step 5: Commit profile and custody seams**

  Run:

  ```bash
  git add pyproject.toml src/forge_codegraph/chat_providers.py src/forge_codegraph/investigation.py tests/test_investigation_security.py
  git commit -m "feat: add encrypted M6 transcript custody"
  ```

## Task 3: Explicit bounded context assembly

**Files:**

- Create: `src/forge_codegraph/investigation_context.py`
- Modify: `src/forge_codegraph/investigation.py`
- Modify: `src/forge_codegraph/service.py`
- Create: `tests/test_investigation_context.py`

**Interfaces:**

- Consumes: `GraphQueryService`, `QueryLimits`, `SemanticRetrievalService`, `EmbeddingProvider`, M6 context rows, and an explicit `ProviderProfile`.
- Produces `ContextManifest`, `BoundedContext`, `ToolCallRequest`, and `InvestigationContextAssembler.build()` / `.execute_tool_call()`.
- Task 4 consumes the canonical `BoundedContext.rendered_items` and its hash; no adapter calls `GraphQueryService` or `SemanticRetrievalService`.

- [ ] **Step 1: Write failing bounded-context tests**

  Build a normal fixture snapshot/scope and a deterministic semantic index. Test the assembler with an explicit manifest:

  ```python
  context = assembler.build(
      ContextManifest(
          snapshot_id=snapshot_id,
          scope_id=scope_id,
          graph_requests=(GraphContextRequest(operation="callees", subject=function_key),),
          semantic_requests=(
              SemanticContextRequest(
                  index_id=index_id, model="offline-test-v1",
                  text="state write", max_results=2,
              ),
          ),
      )
  )

  assert context.snapshot_id == snapshot_id
  assert context.scope_id == scope_id
  assert context.context_hash
  assert context.items[0].kind == "graph_query"
  ```

  Also assert wrong snapshot/scope, a stale index, a mismatched embedding model, unsupported operation, depth/result limit above `QueryLimits`, tool call number five, and model-requested raw SQL all raise `InvestigationError`.

- [ ] **Step 2: Run context tests to verify they fail**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_context.py -q
  ```

  Expected: FAIL because no M6 context assembler exists.

- [ ] **Step 3: Implement manifest validation and the fixed read-only tool schema**

  Implement JSON manifest parsing with these only permitted request kinds:

  ```python
  GraphContextRequest(operation: str, subject: str, target: str | None, max_depth: int, max_results: int)
  SemanticContextRequest(index_id: str, model: str, text: str, max_results: int)
  ExactReferenceRequest(kind: str, identifier: str)
  ```

  Construct `GraphQueryService(graph, snapshot_id, scope_id)` directly; do not call `ForgeCodeGraph.query()`, because that legacy facade selects a latest completed run. Use `SemanticRetrievalService.query()` with the explicitly injected `EmbeddingProvider`; it must receive the manifest's exact index/snapshot/scope/model.

  Canonicalize each resolved result with stable ordering, record an `investigation_context_items` row containing only locally verified provenance and its content hash, and render context only after all rows validate.

  Implement a fixed `ToolCallRequest` schema for the same graph/semantic operations. `execute_tool_call()` increments an in-memory invocation budget and rejects a third completion round, fifth tool call, malformed arguments, or any request outside the manifest/profile limits. It returns an immutable tool-result item to the invocation service; it does not call a provider.

- [ ] **Step 4: Run context tests to verify they pass**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_context.py -q
  ```

  Expected: PASS; every accepted item has exact snapshot/scope/index provenance and all boundary escapes fail.

- [ ] **Step 5: Commit bounded context assembly**

  Run:

  ```bash
  git add src/forge_codegraph/investigation_context.py src/forge_codegraph/investigation.py src/forge_codegraph/service.py tests/test_investigation_context.py
  git commit -m "feat: add bounded M6 investigation context"
  ```

## Task 4: Provider-neutral invocation and OpenAI-compatible translation

**Files:**

- Modify: `src/forge_codegraph/chat_providers.py`
- Modify: `src/forge_codegraph/investigation.py`
- Modify: `src/forge_codegraph/investigation_context.py`
- Create: `tests/test_investigation_adapter.py`
- Create: `tests/test_investigation_service.py`

**Interfaces:**

- Consumes: `ProviderProfile`, `CredentialResolver`, `TranscriptKeyProvider`, `BoundedContext`, `ToolCallRequest`, and `EncryptedBodyStore`.
- Produces `ChatProviderAdapter`, `ObservableProviderResponse`, `OpenAICompatibleChatAdapter`, and `InvestigationInvocationService.invoke()`.
- Task 5 consumes terminal invocation/proposal provenance rows and exact encrypted prompt/response body ids.

- [ ] **Step 1: Write failing adapter and invocation tests**

  Use a local fake transport that captures its request but never accesses the internet:

  ```python
  result = invocation_service.invoke(
      InvocationRequest(
          investigation_id=investigation_id,
          profile_name="fixture-openai-compatible",
          model="fixture-model",
          context_manifest=manifest,
          transcript_key_reference="env:TEST_TRANSCRIPT_KEY",
      )
  )

  assert result.status == "succeeded"
  assert result.proposals[0].kind is ProposalKind.HYPOTHESIS
  assert graph.scalar("SELECT COUNT(*) FROM investigation_proposals") == 1
  assert graph.scalar("SELECT COUNT(*) FROM investigation_claims") == 0
  ```

  Verify the captured OpenAI-compatible request has only profile-approved URL and headers, has the exact bounded rendered prompt, and contains no transcript-key material. Verify its normalized response records visible content/tool calls/citations/usage/model identity. Add a two-round tool call fixture and assert a fifth request or third completion round fails closed.

  Add before/after count assertions for `security_nodes`, `security_edges`, `evidence`, `coverage_gaps`, `audit_coverage_events`, and `security_findings`.

- [ ] **Step 2: Run adapter/service tests to verify they fail**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_adapter.py tests/test_investigation_service.py -q
  ```

  Expected: FAIL because no chat adapter or invocation service exists.

- [ ] **Step 3: Implement the adapter boundary and invocation lifecycle**

  Define these interfaces in `chat_providers.py`:

  ```python
  @dataclass(frozen=True)
  class ProviderNeutralRequest:
      messages: tuple[ChatMessage, ...]
      tools: tuple[ToolDefinition, ...]
      model: str
      generation_parameters: JsonObject

  @dataclass(frozen=True)
  class ObservableProviderResponse:
      content: str
      tool_calls: tuple[ToolCallRequest, ...]
      citations: tuple[JsonObject, ...]
      usage: JsonObject
      finish_reason: str | None
      resolved_model: str | None

  class ChatProviderAdapter(Protocol):
      def invoke(self, request: ProviderNeutralRequest, profile: ProviderProfile, credential: str) -> ObservableProviderResponse: ...
  ```

  `OpenAICompatibleChatAdapter` must use `urllib.request`, serialize only the normalized request, use the credential solely for the transport authorization header, set a finite profile-owned timeout, and normalize only observable response fields. It must not receive a graph, database, key provider, or persistence object.

  Implement `InvestigationInvocationService.invoke()` to:

  1. load/validate named profile and model;
  2. construct bounded context before adapter invocation;
  3. render and SHA-256 hash the exact outbound prompt;
  4. encrypt/persist the prompt before transport;
  5. resolve credentials immediately before the adapter call;
  6. invoke/loop through only permitted tool calls;
  7. encrypt/persist the exact observable final response before proposal parsing;
  8. persist terminal invocation metadata and one minimal proposal-provenance row per parsed proposal; and
  9. return ephemeral proposal text plus metadata.

  On transport/provider failure, persist one terminal failed invocation with safe class/code/message and the prompt hash/body only if step 4 completed. Do not persist raw error response text, fabricate a response, or create proposals.

- [ ] **Step 4: Run adapter/service tests to verify they pass**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_adapter.py tests/test_investigation_service.py -q
  ```

  Expected: PASS; fake-provider success and bounded failure records are exact, and all M0–M5 authority tables are unchanged.

- [ ] **Step 5: Commit invocation service and adapter**

  Run:

  ```bash
  git add src/forge_codegraph/chat_providers.py src/forge_codegraph/investigation.py src/forge_codegraph/investigation_context.py tests/test_investigation_adapter.py tests/test_investigation_service.py
  git commit -m "feat: add provider-neutral M6 invocation service"
  ```

## Task 5: Human acceptance, dismissal, rejection, and append-only custody

**Files:**

- Modify: `src/forge_codegraph/investigation.py`
- Modify: `tests/test_investigation_schema.py`
- Modify: `tests/test_investigation_service.py`

**Interfaces:**

- Consumes: terminal invocation rows, `investigation_proposals`, encrypted-body storage, and independently validated local reference resolvers.
- Produces `InvestigationAcceptanceService.accept()`, `.dismiss()`, `.reject()`, and `.reencrypt_body()`.
- Task 6 consumes operator action/claim metadata and transcript export methods.

- [ ] **Step 1: Write failing acceptance and atomicity tests**

  Add an accepted proposal fixture, then assert:

  ```python
  claim = acceptance_service.accept(
      AcceptProposalRequest(
          invocation_id=invocation_id,
          proposal_hash=proposal_hash,
          kind=ProposalKind.OBSERVATION,
          operator="auditor-1",
          accepted_text="The explicit source review observation.",
          edited=True,
          references=(ClaimReference(kind="evidence", identifier=evidence_id),),
      )
  )

  assert claim.kind is ProposalKind.OBSERVATION
  assert graph.scalar("SELECT COUNT(*) FROM investigation_operator_actions") == 1
  assert graph.scalar("SELECT COUNT(*) FROM investigation_claims") == 1
  assert graph.scalar("SELECT COUNT(*) FROM investigation_claim_references") == 1
  ```

  Then inject an invalid second reference and assert the transaction rolls back action, body, claim, and every reference. Add tests that a proposal hash from another invocation fails, a dismissal/rejection inserts no claim, an edited acceptance retains the original proposal hash, and no request can use `candidate` or `validated`.

  Test re-encryption by asserting old and new encrypted-body ids both remain and one event links them. Repeat the M0–M5 before/after count assertion around accept/dismiss/reject/reencrypt.

- [ ] **Step 2: Run acceptance tests to verify they fail**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_schema.py tests/test_investigation_service.py -q
  ```

  Expected: FAIL because operator actions and atomic claim persistence are absent.

- [ ] **Step 3: Implement operator-only persistence in one immediate transaction**

  Implement these request contracts:

  ```python
  @dataclass(frozen=True)
  class AcceptProposalRequest:
      invocation_id: str
      proposal_hash: str
      kind: ProposalKind
      operator: str
      accepted_text: str
      edited: bool
      references: tuple[ClaimReference, ...]

  def accept(self, request: AcceptProposalRequest) -> InvestigationClaim: ...
  def dismiss(self, invocation_id: str, proposal_hash: str, operator: str) -> OperatorAction: ...
  def reject(self, invocation_id: str, proposal_hash: str, operator: str, rationale: str | None) -> OperatorAction: ...
  ```

  `accept()` must use `SecurityGraph.immediate_transaction()`. It must check that the `proposal_hash` is recorded for the named terminal invocation and that the claim kind matches the recorded suggested kind or is an explicitly operator-selected `observation`/`hypothesis`. It must validate every typed reference against the investigation's repository/snapshot/scope before any insert. In the one transaction insert the action, encrypted accepted-text body, claim, and all references. If any reference/body/constraint insert fails, re-raise after rollback.

  `dismiss()` and `reject()` verify the same proposal provenance; they persist only an action and an optional protected rationale body. Neither may create a claim. `reencrypt_body()` must decrypt with the old operator key, encrypt with a newly resolved key, insert the new body and linkage event atomically, and leave the old body unchanged.

- [ ] **Step 4: Run acceptance tests to verify they pass**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_schema.py tests/test_investigation_service.py -q
  ```

  Expected: PASS; all-or-none acceptance, proposal provenance, dismissal/rejection, and immutable re-encryption are demonstrated.

- [ ] **Step 5: Commit the human-gated claim workflow**

  Run:

  ```bash
  git add src/forge_codegraph/investigation.py tests/test_investigation_schema.py tests/test_investigation_service.py
  git commit -m "feat: add human-gated M6 claim acceptance"
  ```

## Task 6: CLI, documentation, qualification, and operational boundary checks

**Files:**

- Modify: `src/forge_codegraph/service.py`
- Modify: `src/forge_codegraph/cli.py`
- Create: `tests/test_investigation_cli.py`
- Modify: `docs/engineering/CURRENT_STATE.md`
- Modify: `docs/engineering/REFACTORED_ROADMAP.md`
- Modify: `docs/schema.md` if it documents the current database schema

**Interfaces:**

- Consumes: Task 1–5 M6 services.
- Produces the `forge-codegraph investigation` command family with no raw endpoint/key/header surface and no implicit graph/retrieval boundary.
- Produces final operator documentation that distinguishes M6 transcript evidence/proposals/claims from graph, coverage, and finding authority.

- [ ] **Step 1: Write failing CLI policy tests**

  Test parser rejection and a fake-backed happy path:

  ```python
  with pytest.raises(SystemExit):
      main(["investigation", "invoke", "--endpoint", "https://example.invalid"])

  with pytest.raises(SystemExit):
      main(["investigation", "invoke", "--investigation-id", "inv-1"])

  assert main([
      "--source", str(target), "--workspace", str(target), "--json",
      "investigation", "accept",
      "--invocation-id", invocation_id,
      "--proposal-hash", proposal_hash,
      "--kind", "observation",
      "--operator", "auditor-1",
      "--accepted-text-file", str(text_file),
  ]) == 0
  ```

  Assert no command accepts `--api-key`, `--header`, `--sql`, `--endpoint`, or an inline accepted-text option. Assert transcript export requires `--transcript-key-ref` and `--output`, and its normal status output contains only metadata/hashes, not plaintext.

- [ ] **Step 2: Run CLI tests to verify they fail**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_cli.py -q
  ```

  Expected: FAIL because `investigation` commands do not exist.

- [ ] **Step 3: Implement the narrow command family and facade methods**

  Add only these subcommands to `cli.py`:

  ```text
  investigation create
  investigation invoke
  investigation status
  investigation accept
  investigation dismiss
  investigation reject
  investigation transcript export
  ```

  Require explicit `--repository-id`, `--snapshot-id`, `--scope-id`, `--operator`, and `--purpose` for create; `--profile`, `--profile-config`, `--model`, `--context-manifest`, and `--transcript-key-ref` for invoke; and `--accepted-text-file` for accept. Validate that the supplied repository/snapshot/scope form one canonical boundary before inserting the investigation; do not infer repository identity from a latest run or nullable repository snapshot pointer. Resolve the profile by name and create only a profile-owned adapter. Do not add production flags for fake adapters, endpoints, credentials, headers, raw SQL, query depth above policy, index defaulting, or transcript plaintext to stdout.

  Add thin `ForgeCodeGraph` facade methods that require explicit ids and delegate to M6 services. Update current-state/schema/roadmap wording only after the full gate passes; record M6 as qualified only when qualification evidence exists.

- [ ] **Step 4: Run focused CLI and M6 tests to verify they pass**

  Run:

  ```bash
  .venv/bin/pytest tests/test_investigation_cli.py tests/test_investigation_schema.py tests/test_investigation_security.py tests/test_investigation_context.py tests/test_investigation_adapter.py tests/test_investigation_service.py -q
  ```

  Expected: PASS; CLI policy, cryptographic custody, context bounds, adapter isolation, human gates, and no-mutation assertions all pass.

- [ ] **Step 5: Run the full qualification gate**

  Run:

  ```bash
  ruff check src tests
  ruff format --check src tests
  mypy src
  .venv/bin/pytest -q -x
  git diff --check
  ```

  Expected: every command exits 0. If any command fails, stop at that independent failure, repair only the failing M6-compatible boundary, rerun the focused test first, then rerun the complete gate.

- [ ] **Step 6: Commit the interface and qualification documentation**

  Run:

  ```bash
  git add src/forge_codegraph/service.py src/forge_codegraph/cli.py tests/test_investigation_cli.py docs/engineering/CURRENT_STATE.md docs/engineering/REFACTORED_ROADMAP.md docs/schema.md
  git commit -m "feat: expose bounded M6 investigation workflow"
  ```

  If `docs/schema.md` does not require an M6 update, omit it from this explicit command rather than staging it broadly.

## Final Review Checklist

- [ ] Schema v10 contains only append-only M6 records and v9 migration preserves M4/M5 rows.
- [ ] The profile/adapter seam supports OpenAI, OpenAI-compatible, OpenRouter, and FreeLLMAPI through explicit named profiles without granting extra authority.
- [ ] Exact rendered prompt and observable raw response are AEAD-encrypted locally and plaintext-hashed; no credential/key/header is persisted.
- [ ] Re-encryption inserts old/new linked evidence rather than modifying ciphertext.
- [ ] Context, tools, semantic results, citations, and stored references are explicit, bounded, and provenance-coherent.
- [ ] An invocation creates only non-authoritative proposal provenance; it creates no claim automatically.
- [ ] Acceptance is atomic and the only M6 path that persists an observation/hypothesis.
- [ ] No M6 call mutates graph/M4/assessment/review/finding/validation authority or creates candidate/validated state.
- [ ] The focused M6 suite and full qualification gate have fresh passing evidence.
