from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from forge_codegraph.db import SecurityGraph, stable_id

if TYPE_CHECKING:
    from forge_codegraph.chat_providers import (
        ChatProviderAdapter,
        CredentialResolver,
        ProviderProfile,
        ToolCallRequest,
        TranscriptKeyProvider,
    )
    from forge_codegraph.investigation_context import BoundedContext


class InvestigationError(ValueError):
    """A request violates the bounded M6 investigation contract."""


class ProposalKind(StrEnum):
    OBSERVATION = "observation"
    HYPOTHESIS = "hypothesis"


class OperatorActionKind(StrEnum):
    ACCEPT = "accept"
    DISMISS = "dismiss"
    REJECT = "reject"


class EncryptedBodyType(StrEnum):
    RENDERED_PROMPT = "rendered_prompt"
    TOOL_TURN_PROMPT = "tool_turn_prompt"
    RAW_RESPONSE = "raw_response"
    ACCEPTED_CLAIM_TEXT = "accepted_claim_text"
    OPERATOR_RATIONALE = "operator_rationale"


class ClaimReferenceKind(StrEnum):
    COVERAGE_GAP = "coverage_gap"
    SECURITY_EDGE = "security_edge"
    EVIDENCE = "evidence"
    SECURITY_FINDING = "security_finding"
    SEMANTIC_CHUNK = "semantic_chunk"


@dataclass(frozen=True)
class InvestigationCreateRequest:
    repository_id: str
    snapshot_id: str
    scope_id: str
    operator: str
    purpose: str

    def validate(self) -> None:
        for name, value in (
            ("repository_id", self.repository_id),
            ("snapshot_id", self.snapshot_id),
            ("scope_id", self.scope_id),
            ("operator", self.operator),
            ("purpose", self.purpose),
        ):
            if not value.strip():
                raise InvestigationError(f"{name} must be non-blank")


@dataclass(frozen=True)
class ClaimReference:
    kind: ClaimReferenceKind
    identifier: str

    def validate(self) -> None:
        if not self.identifier.strip():
            raise InvestigationError("claim reference identifier must be non-blank")


@dataclass(frozen=True)
class TranscriptKey:
    key_id: str
    material: bytes

    def validate(self) -> None:
        if not self.key_id.strip():
            raise InvestigationError("transcript key id must be non-blank")
        if len(self.material) != 32:
            raise InvestigationError("transcript key must contain exactly 32 bytes")


@dataclass(frozen=True)
class EncryptedBody:
    algorithm: str
    algorithm_version: str
    nonce: bytes
    ciphertext: bytes
    authentication_tag: bytes
    aad_hash: str
    plaintext_hash: str
    aad: bytes


def canonical_aad(
    *,
    investigation_id: str,
    snapshot_id: str,
    scope_id: str,
    invocation_id: str,
    body_type: EncryptedBodyType,
) -> bytes:
    values = {
        "body_type": body_type.value,
        "investigation_id": investigation_id,
        "invocation_id": invocation_id,
        "scope_id": scope_id,
        "snapshot_id": snapshot_id,
    }
    if any(not value.strip() for value in values.values() if isinstance(value, str)):
        raise InvestigationError("transcript associated data fields must be non-blank")
    return json.dumps(values, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_body(plaintext: bytes, key: TranscriptKey, aad: bytes) -> EncryptedBody:
    key.validate()
    if not plaintext:
        raise InvestigationError("transcript plaintext must be non-empty")
    if not aad:
        raise InvestigationError("transcript associated data must be non-empty")
    nonce = os.urandom(12)
    encrypted = AESGCM(key.material).encrypt(nonce, plaintext, aad)
    return EncryptedBody(
        algorithm="aes-256-gcm",
        algorithm_version="v1",
        nonce=nonce,
        ciphertext=encrypted[:-16],
        authentication_tag=encrypted[-16:],
        aad_hash=hashlib.sha256(aad).hexdigest(),
        plaintext_hash=hashlib.sha256(plaintext).hexdigest(),
        aad=aad,
    )


def decrypt_body(body: EncryptedBody, key: TranscriptKey, aad: bytes) -> bytes:
    key.validate()
    if body.algorithm != "aes-256-gcm" or body.algorithm_version != "v1":
        raise InvestigationError("unsupported transcript encryption algorithm")
    if len(body.nonce) != 12 or len(body.authentication_tag) != 16:
        raise InvestigationError("invalid transcript encryption metadata")
    if hashlib.sha256(aad).hexdigest() != body.aad_hash:
        raise InvestigationError("transcript authentication failed")
    try:
        plaintext = AESGCM(key.material).decrypt(
            body.nonce,
            body.ciphertext + body.authentication_tag,
            aad,
        )
    except InvalidTag as error:
        raise InvestigationError("transcript authentication failed") from error
    if hashlib.sha256(plaintext).hexdigest() != body.plaintext_hash:
        raise InvestigationError("transcript plaintext hash mismatch")
    return plaintext


@dataclass(frozen=True)
class InvestigationProposal:
    hash: str
    kind: ProposalKind
    text: str


@dataclass(frozen=True)
class ToolExecutionResult:
    durable_json: str
    provider_json: str


@dataclass(frozen=True)
class InvocationResult:
    invocation_id: str
    proposals: tuple[InvestigationProposal, ...]


@dataclass(frozen=True)
class AcceptProposalRequest:
    invocation_id: str
    proposal_hash: str
    kind: ProposalKind
    operator: str
    accepted_text: str
    edited: bool
    references: tuple[ClaimReference, ...]
    transcript_key: TranscriptKey

    def validate(self) -> None:
        for name, value in (
            ("invocation_id", self.invocation_id),
            ("proposal_hash", self.proposal_hash),
            ("operator", self.operator),
            ("accepted_text", self.accepted_text),
        ):
            if not value.strip():
                raise InvestigationError(f"{name} must be non-blank")
        self.transcript_key.validate()
        for reference in self.references:
            reference.validate()


@dataclass(frozen=True)
class InvestigationClaim:
    id: str
    kind: ProposalKind


@dataclass(frozen=True)
class OperatorAction:
    id: str
    kind: OperatorActionKind


@dataclass(frozen=True)
class ReencryptionRequest:
    body_id: str
    old_key: TranscriptKey
    new_key: TranscriptKey
    operator: str
    reason: str

    def validate(self) -> None:
        for name, value in (
            ("body_id", self.body_id),
            ("operator", self.operator),
            ("reason", self.reason),
        ):
            if not value.strip():
                raise InvestigationError(f"{name} must be non-blank")
        self.old_key.validate()
        self.new_key.validate()
        if self.old_key.key_id == self.new_key.key_id:
            raise InvestigationError("re-encryption requires a distinct new key id")


class InvestigationRepository:
    def __init__(self, graph: SecurityGraph) -> None:
        self._graph = graph

    def create(self, request: InvestigationCreateRequest) -> str:
        request.validate()
        snapshot_match = self._graph.scalar(
            """
            SELECT 1 FROM repositories AS repository
            JOIN source_snapshots AS snapshot ON snapshot.engagement_id=repository.engagement_id
            JOIN scopes AS scope ON scope.snapshot_id=snapshot.id
            WHERE repository.id=? AND snapshot.id=? AND scope.id=?
              AND (repository.snapshot_id IS NULL OR repository.snapshot_id=snapshot.id)
            """,
            (request.repository_id, request.snapshot_id, request.scope_id),
        )
        if snapshot_match is None:
            raise InvestigationError("repository, snapshot, and scope are not coherent")
        investigation_id = stable_id(
            "investigation",
            request.repository_id,
            request.snapshot_id,
            request.scope_id,
            request.operator,
            request.purpose,
        )
        self._graph.execute(
            """
            INSERT OR IGNORE INTO investigations(
              id, repository_id, snapshot_id, scope_id, operator, purpose
            ) VALUES(?,?,?,?,?,?)
            """,
            (
                investigation_id,
                request.repository_id,
                request.snapshot_id,
                request.scope_id,
                request.operator,
                request.purpose,
            ),
        )
        return investigation_id


class InvestigationInvocationService:
    """The provider-neutral policy boundary for one bounded investigation call."""

    def __init__(self, graph: SecurityGraph) -> None:
        self._graph = graph

    def invoke(
        self,
        *,
        investigation_id: str,
        profile: ProviderProfile,
        model: str,
        context: BoundedContext,
        adapter: ChatProviderAdapter,
        credential_resolver: CredentialResolver,
        transcript_key_provider: TranscriptKeyProvider,
        transcript_key_reference: str,
        tool_executor: Callable[[ToolCallRequest], str | ToolExecutionResult] | None = None,
    ) -> InvocationResult:
        profile.validate()
        if model not in profile.allowed_models:
            raise InvestigationError("requested model is not allowed by provider profile")
        investigation = self._graph.query(
            "SELECT snapshot_id, scope_id FROM investigations WHERE id=?", (investigation_id,)
        )
        if len(investigation) != 1:
            raise InvestigationError("investigation does not exist")
        snapshot_id, scope_id = (str(value) for value in investigation[0])
        if (context.snapshot_id, context.scope_id) != (snapshot_id, scope_id):
            raise InvestigationError("context does not match investigation boundary")
        initial_rendered_prompt = self._render_prompt(context, profile.max_context_characters)
        initial_messages = [
            ("system", "Use only bounded evidence; return a proposal."),
            ("user", initial_rendered_prompt),
        ]
        initial_prompt_payload = self._serialized_messages(
            initial_messages,
            profile.max_context_characters,
        )
        profile_snapshot = profile.snapshot()
        profile_json = json.dumps(profile_snapshot, sort_keys=True, separators=(",", ":"))
        profile_fingerprint = hashlib.sha256(profile_json.encode("utf-8")).hexdigest()
        sequence = int(
            self._graph.scalar(
                "SELECT COUNT(*) FROM investigation_invocations WHERE investigation_id=?",
                (investigation_id,),
            )
        )
        invocation_id = stable_id(
            "invocation",
            investigation_id,
            profile_fingerprint,
            model,
            context.context_hash,
            sequence,
        )
        self._graph.execute(
            """
            INSERT INTO investigation_invocations(
              id, investigation_id, profile_name, profile_snapshot_json, profile_fingerprint,
              adapter_id, adapter_version, provider_family, endpoint_identity, requested_model,
              resolved_model, model_identity_state, generation_parameters_json, context_hash, status
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                invocation_id,
                investigation_id,
                profile.name,
                profile_json,
                profile_fingerprint,
                profile.adapter_kind,
                "v1",
                profile.adapter_kind,
                profile.endpoint,
                model,
                None,
                "identity_unresolved",
                "{}",
                context.context_hash,
                "running",
            ),
        )

        for ordinal, item in enumerate(context.items):
            self._graph.execute(
                """
                INSERT INTO investigation_context_items(
                  id, investigation_id, invocation_id, ordinal, kind, canonical_json, content_hash
                ) VALUES(?,?,?,?,?,?,?)
                """,
                (
                    stable_id("context", invocation_id, ordinal, item.content_hash),
                    investigation_id,
                    invocation_id,
                    ordinal,
                    item.kind,
                    item.canonical_json,
                    item.content_hash,
                ),
            )

        messages: list[tuple[str, str]] = initial_messages
        transcript_key = transcript_key_provider.resolve(transcript_key_reference)
        transcript_key.validate()
        prompt_body = encrypt_body(
            initial_prompt_payload.encode("utf-8"),
            transcript_key,
            canonical_aad(
                investigation_id=investigation_id,
                snapshot_id=snapshot_id,
                scope_id=scope_id,
                invocation_id=invocation_id,
                body_type=EncryptedBodyType.RENDERED_PROMPT,
            ),
        )
        self._insert_body(
            stable_id("body", invocation_id, EncryptedBodyType.RENDERED_PROMPT.value),
            investigation_id,
            invocation_id,
            EncryptedBodyType.RENDERED_PROMPT,
            transcript_key.key_id,
            prompt_body,
        )
        from forge_codegraph.chat_providers import ProviderNeutralRequest
        from forge_codegraph.investigation_context import ToolCallBudget

        budget = ToolCallBudget(
            max_completion_rounds=profile.max_completion_rounds,
            max_tool_calls=profile.max_tool_calls,
        )
        tool_ordinal = len(context.items)
        try:
            while True:
                budget.record_completion()
                outbound = self._serialized_messages(messages, profile.max_context_characters)
                if len(messages) > 2:
                    turn_body = encrypt_body(
                        outbound.encode("utf-8"),
                        transcript_key,
                        canonical_aad(
                            investigation_id=investigation_id,
                            snapshot_id=snapshot_id,
                            scope_id=scope_id,
                            invocation_id=invocation_id,
                            body_type=EncryptedBodyType.TOOL_TURN_PROMPT,
                        ),
                    )
                    self._insert_body(
                        stable_id("body", invocation_id, EncryptedBodyType.TOOL_TURN_PROMPT.value),
                        investigation_id,
                        invocation_id,
                        EncryptedBodyType.TOOL_TURN_PROMPT,
                        transcript_key.key_id,
                        turn_body,
                    )
                credential = credential_resolver.resolve(profile.credential_reference)
                response = adapter.invoke(
                    ProviderNeutralRequest(
                        model=model,
                        messages=tuple(messages),
                        generation_parameters={},
                        tools=(
                            "graph_query",
                            "semantic_query",
                            "exact_reference",
                            "source_manifest",
                            "source_read",
                            "model_worklist_next",
                        )
                        if tool_executor is not None
                        else (),
                    ),
                    profile,
                    credential,
                )
                if not response.tool_calls:
                    break
                if tool_executor is None:
                    raise InvestigationError(
                        "provider tool calls are not enabled for this invocation"
                    )
                for call in response.tool_calls:
                    budget.record_tool_call()
                    tool_result = tool_executor(call)
                    if isinstance(tool_result, ToolExecutionResult):
                        durable_result = json.loads(tool_result.durable_json)
                        provider_result = json.loads(tool_result.provider_json)
                    else:
                        durable_result = provider_result = json.loads(tool_result)
                    canonical = json.dumps(
                        {
                            "call_id_hash": hashlib.sha256(
                                call.call_id.encode("utf-8")
                            ).hexdigest(),
                            "name": call.name,
                            "result": durable_result,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    provider_canonical = json.dumps(
                        {
                            "call_id": call.call_id,
                            "name": call.name,
                            "result": provider_result,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    self._graph.execute(
                        """
                        INSERT INTO investigation_context_items(
                          id, investigation_id, invocation_id, ordinal, kind, canonical_json,
                          content_hash
                        ) VALUES(?,?,?,?,?,?,?)
                        """,
                        (
                            stable_id("tool-context", invocation_id, tool_ordinal, canonical),
                            investigation_id,
                            invocation_id,
                            tool_ordinal,
                            "tool_result",
                            canonical,
                            hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                        ),
                    )
                    tool_ordinal += 1
                    messages.append(("tool", provider_canonical))
            if not response.content.strip():
                raise InvestigationError("provider response has no final observable content")
        except Exception as error:
            self._graph.execute(
                """
                UPDATE investigation_invocations
                SET status='failed', completed_at=CURRENT_TIMESTAMP, prompt_hash=?,
                    failure_class=?, failure_code=?, failure_message=?
                WHERE id=?
                """,
                (
                    prompt_body.plaintext_hash,
                    type(error).__name__,
                    "provider_error",
                    "provider invocation failed",
                    invocation_id,
                ),
            )
            raise InvestigationError("provider invocation failed") from error
        response_content = self._redact_secret(response.content, credential)
        raw_response = self._redact_secret(response.raw_response or response.content, credential)
        response_body = encrypt_body(
            raw_response.encode("utf-8"),
            transcript_key,
            canonical_aad(
                investigation_id=investigation_id,
                snapshot_id=snapshot_id,
                scope_id=scope_id,
                invocation_id=invocation_id,
                body_type=EncryptedBodyType.RAW_RESPONSE,
            ),
        )
        self._insert_body(
            stable_id("body", invocation_id, EncryptedBodyType.RAW_RESPONSE.value),
            investigation_id,
            invocation_id,
            EncryptedBodyType.RAW_RESPONSE,
            transcript_key.key_id,
            response_body,
        )
        proposal_hash = hashlib.sha256(response_content.encode("utf-8")).hexdigest()
        proposal_id = stable_id("proposal", invocation_id, proposal_hash)
        self._graph.execute(
            """
            INSERT INTO investigation_proposals(
              id, invocation_id, proposal_hash, response_hash, parser_id, parser_version,
              ordinal, suggested_kind
            ) VALUES(?,?,?,?,?,?,?,?)
            """,
            (
                proposal_id,
                invocation_id,
                proposal_hash,
                response_body.plaintext_hash,
                "plain-text-proposal",
                "v1",
                0,
                ProposalKind.HYPOTHESIS.value,
            ),
        )
        self._graph.execute(
            """
            UPDATE investigation_invocations
            SET status='succeeded', completed_at=CURRENT_TIMESTAMP, prompt_hash=?, response_hash=?,
                resolved_model=?, model_identity_state=?
            WHERE id=?
            """,
            (
                prompt_body.plaintext_hash,
                response_body.plaintext_hash,
                model if response.resolved_model == model else None,
                "resolved" if response.resolved_model == model else "identity_unresolved",
                invocation_id,
            ),
        )
        return InvocationResult(
            invocation_id=invocation_id,
            proposals=(
                InvestigationProposal(
                    hash=proposal_hash,
                    kind=ProposalKind.HYPOTHESIS,
                    text=response_content,
                ),
            ),
        )

    @staticmethod
    def _render_prompt(context: BoundedContext, max_characters: int) -> str:
        rendered = "\n".join(item.provider_json or item.canonical_json for item in context.items)
        if len(rendered) > max_characters:
            raise InvestigationError("bounded context exceeds provider profile character limit")
        return rendered or "No additional context was selected."

    @staticmethod
    def _serialized_messages(messages: list[tuple[str, str]], max_characters: int) -> str:
        rendered = json.dumps(messages, separators=(",", ":"))
        if len(rendered) > max_characters:
            raise InvestigationError("provider context exceeds profile character limit")
        return rendered

    @staticmethod
    def _redact_secret(value: str, credential: str) -> str:
        return value.replace(credential, "[REDACTED]")

    def _insert_body(
        self,
        body_id: str,
        investigation_id: str,
        invocation_id: str,
        body_type: EncryptedBodyType,
        key_id: str,
        body: EncryptedBody,
    ) -> None:
        self._graph.execute(
            """
            INSERT INTO investigation_encrypted_bodies(
              id, investigation_id, invocation_id, body_type, key_id, algorithm,
              algorithm_version, nonce, ciphertext, authentication_tag, aad_hash, plaintext_hash
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                body_id,
                investigation_id,
                invocation_id,
                body_type.value,
                key_id,
                body.algorithm,
                body.algorithm_version,
                body.nonce,
                body.ciphertext,
                body.authentication_tag,
                body.aad_hash,
                body.plaintext_hash,
            ),
        )


class InvestigationAcceptanceService:
    """Persist M6 claims only through explicit, atomic operator acceptance."""

    def __init__(self, graph: SecurityGraph) -> None:
        self._graph = graph

    def accept(self, request: AcceptProposalRequest) -> InvestigationClaim:
        request.validate()
        row = self._graph.query(
            """
            SELECT proposal.id, invocation.investigation_id, investigation.snapshot_id,
                   investigation.scope_id
            FROM investigation_proposals AS proposal
            JOIN investigation_invocations AS invocation ON invocation.id=proposal.invocation_id
            JOIN investigations AS investigation ON investigation.id=invocation.investigation_id
            WHERE proposal.invocation_id=? AND proposal.proposal_hash=?
              AND invocation.status='succeeded'
            """,
            (request.invocation_id, request.proposal_hash),
        )
        if len(row) != 1:
            raise InvestigationError("proposal does not belong to a successful invocation")
        accepted_hash = hashlib.sha256(request.accepted_text.encode("utf-8")).hexdigest()
        if request.edited != (accepted_hash != request.proposal_hash):
            raise InvestigationError("edited must accurately declare whether accepted text changed")
        proposal_id, investigation_id, snapshot_id, scope_id = (str(value) for value in row[0])
        action_id = stable_id(
            "investigation-action",
            request.invocation_id,
            request.proposal_hash,
            OperatorActionKind.ACCEPT.value,
        )
        body_id = stable_id("body", action_id, EncryptedBodyType.ACCEPTED_CLAIM_TEXT.value)
        claim_id = stable_id("investigation-claim", action_id, request.kind.value)
        encrypted = encrypt_body(
            request.accepted_text.encode("utf-8"),
            request.transcript_key,
            canonical_aad(
                investigation_id=investigation_id,
                snapshot_id=snapshot_id,
                scope_id=scope_id,
                invocation_id=request.invocation_id,
                body_type=EncryptedBodyType.ACCEPTED_CLAIM_TEXT,
            ),
        )
        with self._graph.immediate_transaction():
            self._validate_references(request.references, snapshot_id, scope_id)
            self._graph.execute(
                """
                INSERT INTO investigation_operator_actions(
                  id, investigation_id, invocation_id, proposal_id, action_kind, operator
                ) VALUES(?,?,?,?,?,?)
                """,
                (
                    action_id,
                    investigation_id,
                    request.invocation_id,
                    proposal_id,
                    OperatorActionKind.ACCEPT.value,
                    request.operator,
                ),
            )
            self._insert_protected_body(
                body_id=body_id,
                investigation_id=investigation_id,
                invocation_id=request.invocation_id,
                action_id=action_id,
                body_type=EncryptedBodyType.ACCEPTED_CLAIM_TEXT,
                key_id=request.transcript_key.key_id,
                body=encrypted,
            )
            self._graph.execute(
                """
                INSERT INTO investigation_claims(
                  id, investigation_id, invocation_id, proposal_id, action_id, kind,
                  accepted_text_body_id, accepted_text_hash, operator, edited
                ) VALUES(?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    claim_id,
                    investigation_id,
                    request.invocation_id,
                    proposal_id,
                    action_id,
                    request.kind.value,
                    body_id,
                    encrypted.plaintext_hash,
                    request.operator,
                    int(request.edited),
                ),
            )
            for reference in request.references:
                self._insert_reference(claim_id, reference)
        return InvestigationClaim(id=claim_id, kind=request.kind)

    def dismiss(
        self,
        invocation_id: str,
        proposal_hash: str,
        operator: str,
    ) -> OperatorAction:
        return self._record_non_claim_action(
            invocation_id=invocation_id,
            proposal_hash=proposal_hash,
            operator=operator,
            action_kind=OperatorActionKind.DISMISS,
            rationale=None,
            transcript_key=None,
        )

    def reject(
        self,
        invocation_id: str,
        proposal_hash: str,
        operator: str,
        rationale: str | None,
        transcript_key: TranscriptKey | None = None,
    ) -> OperatorAction:
        return self._record_non_claim_action(
            invocation_id=invocation_id,
            proposal_hash=proposal_hash,
            operator=operator,
            action_kind=OperatorActionKind.REJECT,
            rationale=rationale,
            transcript_key=transcript_key,
        )

    def reencrypt_body(self, request: ReencryptionRequest) -> str:
        """Append a newly encrypted body and an immutable old-to-new linkage."""
        request.validate()
        row = self._graph.query(
            """
            SELECT body.investigation_id, body.invocation_id, body.action_id, body.body_type,
                   body.key_id, body.algorithm, body.algorithm_version, body.nonce,
                   body.ciphertext, body.authentication_tag, body.aad_hash, body.plaintext_hash,
                   investigation.snapshot_id, investigation.scope_id
            FROM investigation_encrypted_bodies AS body
            JOIN investigations AS investigation ON investigation.id=body.investigation_id
            WHERE body.id=?
            """,
            (request.body_id,),
        )
        if len(row) != 1:
            raise InvestigationError("encrypted body does not exist")
        (
            investigation_id,
            invocation_id,
            action_id,
            raw_type,
            key_id,
            algorithm,
            algorithm_version,
            nonce,
            ciphertext,
            authentication_tag,
            aad_hash,
            plaintext_hash,
            snapshot_id,
            scope_id,
        ) = row[0]
        if str(key_id) != request.old_key.key_id:
            raise InvestigationError("old transcript key does not match encrypted body key id")
        body_type = EncryptedBodyType(str(raw_type))
        aad = canonical_aad(
            investigation_id=str(investigation_id),
            snapshot_id=str(snapshot_id),
            scope_id=str(scope_id),
            invocation_id=str(invocation_id),
            body_type=body_type,
        )
        old_body = EncryptedBody(
            algorithm=str(algorithm),
            algorithm_version=str(algorithm_version),
            nonce=bytes(nonce),
            ciphertext=bytes(ciphertext),
            authentication_tag=bytes(authentication_tag),
            aad_hash=str(aad_hash),
            plaintext_hash=str(plaintext_hash),
            aad=aad,
        )
        new_body = encrypt_body(decrypt_body(old_body, request.old_key, aad), request.new_key, aad)
        new_body_id = stable_id("reencrypted-body", request.body_id, request.new_key.key_id)
        event_id = stable_id("reencryption-event", request.body_id, new_body_id)
        with self._graph.immediate_transaction():
            self._insert_body_row(
                body_id=new_body_id,
                investigation_id=str(investigation_id),
                invocation_id=str(invocation_id),
                action_id=None if action_id is None else str(action_id),
                body_type=body_type,
                key_id=request.new_key.key_id,
                body=new_body,
            )
            self._graph.execute(
                """
                INSERT INTO investigation_reencryption_events(
                  id, old_body_id, new_body_id, operator, reason
                ) VALUES(?,?,?,?,?)
                """,
                (event_id, request.body_id, new_body_id, request.operator, request.reason),
            )
        return new_body_id

    def _record_non_claim_action(
        self,
        *,
        invocation_id: str,
        proposal_hash: str,
        operator: str,
        action_kind: OperatorActionKind,
        rationale: str | None,
        transcript_key: TranscriptKey | None,
    ) -> OperatorAction:
        for name, value in (
            ("invocation_id", invocation_id),
            ("proposal_hash", proposal_hash),
            ("operator", operator),
        ):
            if not value.strip():
                raise InvestigationError(f"{name} must be non-blank")
        if rationale is not None and not rationale.strip():
            raise InvestigationError("rationale must be non-blank when supplied")
        if rationale is not None and transcript_key is None:
            raise InvestigationError("protected rationale requires a transcript key")
        if transcript_key is not None:
            transcript_key.validate()
        proposal_id, investigation_id, snapshot_id, scope_id = self._proposal_boundary(
            invocation_id,
            proposal_hash,
        )
        action_id = stable_id(
            "investigation-action", invocation_id, proposal_hash, action_kind.value
        )
        rationale_body_id: str | None = None
        encrypted: EncryptedBody | None = None
        if rationale is not None and transcript_key is not None:
            rationale_body_id = stable_id(
                "body",
                action_id,
                EncryptedBodyType.OPERATOR_RATIONALE.value,
            )
            encrypted = encrypt_body(
                rationale.encode("utf-8"),
                transcript_key,
                canonical_aad(
                    investigation_id=investigation_id,
                    snapshot_id=snapshot_id,
                    scope_id=scope_id,
                    invocation_id=invocation_id,
                    body_type=EncryptedBodyType.OPERATOR_RATIONALE,
                ),
            )
        with self._graph.immediate_transaction():
            if (
                encrypted is not None
                and rationale_body_id is not None
                and transcript_key is not None
            ):
                self._insert_body_row(
                    body_id=rationale_body_id,
                    investigation_id=investigation_id,
                    invocation_id=invocation_id,
                    action_id=action_id,
                    body_type=EncryptedBodyType.OPERATOR_RATIONALE,
                    key_id=transcript_key.key_id,
                    body=encrypted,
                )
            self._graph.execute(
                """
                INSERT INTO investigation_operator_actions(
                  id, investigation_id, invocation_id, proposal_id, action_kind, operator,
                  rationale_body_id
                ) VALUES(?,?,?,?,?,?,?)
                """,
                (
                    action_id,
                    investigation_id,
                    invocation_id,
                    proposal_id,
                    action_kind.value,
                    operator,
                    rationale_body_id,
                ),
            )
        return OperatorAction(id=action_id, kind=action_kind)

    def _proposal_boundary(
        self,
        invocation_id: str,
        proposal_hash: str,
    ) -> tuple[str, str, str, str]:
        row = self._graph.query(
            """
            SELECT proposal.id, invocation.investigation_id, investigation.snapshot_id,
                   investigation.scope_id
            FROM investigation_proposals AS proposal
            JOIN investigation_invocations AS invocation ON invocation.id=proposal.invocation_id
            JOIN investigations AS investigation ON investigation.id=invocation.investigation_id
            WHERE proposal.invocation_id=? AND proposal.proposal_hash=?
              AND invocation.status='succeeded'
            """,
            (invocation_id, proposal_hash),
        )
        if len(row) != 1:
            raise InvestigationError("proposal does not belong to a successful invocation")
        return tuple(str(value) for value in row[0])  # type: ignore[return-value]

    def _validate_references(
        self,
        references: tuple[ClaimReference, ...],
        snapshot_id: str,
        scope_id: str,
    ) -> None:
        statements = {
            ClaimReferenceKind.COVERAGE_GAP: (
                "SELECT id FROM coverage_gaps WHERE id=? AND snapshot_id=? AND scope_id=?"
            ),
            ClaimReferenceKind.SECURITY_EDGE: (
                "SELECT id FROM security_edges WHERE id=? AND snapshot_id=? AND scope_id=?"
            ),
            ClaimReferenceKind.SECURITY_FINDING: (
                "SELECT id FROM security_findings WHERE id=? AND snapshot_id=? AND scope_id=?"
            ),
            ClaimReferenceKind.SEMANTIC_CHUNK: (
                "SELECT id FROM semantic_chunks WHERE id=? AND snapshot_id=? AND scope_id=?"
            ),
            ClaimReferenceKind.EVIDENCE: (
                "SELECT evidence.id FROM evidence JOIN security_edges "
                "ON security_edges.id=evidence.edge_id "
                "WHERE evidence.id=? AND security_edges.snapshot_id=? "
                "AND security_edges.scope_id=?"
            ),
        }
        for reference in references:
            if (
                self._graph.scalar(
                    statements[reference.kind],
                    (reference.identifier, snapshot_id, scope_id),
                )
                is None
            ):
                raise InvestigationError("claim reference is outside investigation boundary")

    def _insert_reference(self, claim_id: str, reference: ClaimReference) -> None:
        columns = {
            ClaimReferenceKind.COVERAGE_GAP: "coverage_gap_id",
            ClaimReferenceKind.SECURITY_EDGE: "security_edge_id",
            ClaimReferenceKind.EVIDENCE: "evidence_id",
            ClaimReferenceKind.SECURITY_FINDING: "security_finding_id",
            ClaimReferenceKind.SEMANTIC_CHUNK: "semantic_chunk_id",
        }
        column = columns[reference.kind]
        self._graph.execute(
            f"INSERT INTO investigation_claim_references(id, claim_id, {column}) VALUES(?,?,?)",
            (
                stable_id(
                    "claim-reference",
                    claim_id,
                    reference.kind.value,
                    reference.identifier,
                ),
                claim_id,
                reference.identifier,
            ),
        )

    def _insert_protected_body(
        self,
        *,
        body_id: str,
        investigation_id: str,
        invocation_id: str,
        action_id: str,
        body_type: EncryptedBodyType,
        key_id: str,
        body: EncryptedBody,
    ) -> None:
        self._insert_body_row(
            body_id=body_id,
            investigation_id=investigation_id,
            invocation_id=invocation_id,
            action_id=action_id,
            body_type=body_type,
            key_id=key_id,
            body=body,
        )

    def _insert_body_row(
        self,
        *,
        body_id: str,
        investigation_id: str,
        invocation_id: str,
        action_id: str | None,
        body_type: EncryptedBodyType,
        key_id: str,
        body: EncryptedBody,
    ) -> None:
        self._graph.execute(
            """
            INSERT INTO investigation_encrypted_bodies(
              id, investigation_id, invocation_id, action_id, body_type, key_id, algorithm,
              algorithm_version, nonce, ciphertext, authentication_tag, aad_hash, plaintext_hash
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                body_id,
                investigation_id,
                invocation_id,
                action_id,
                body_type.value,
                key_id,
                body.algorithm,
                body.algorithm_version,
                body.nonce,
                body.ciphertext,
                body.authentication_tag,
                body.aad_hash,
                body.plaintext_hash,
            ),
        )


class InvestigationTranscriptService:
    """Decrypt a selected invocation transcript only into an explicit output file."""

    def __init__(self, graph: SecurityGraph) -> None:
        self._graph = graph

    def export(
        self,
        *,
        invocation_id: str,
        body_type: EncryptedBodyType,
        transcript_key: TranscriptKey,
        operator: str,
        output: Path,
    ) -> dict[str, object]:
        if body_type not in {
            EncryptedBodyType.RENDERED_PROMPT,
            EncryptedBodyType.TOOL_TURN_PROMPT,
            EncryptedBodyType.RAW_RESPONSE,
        }:
            raise InvestigationError(
                "only invocation prompt and response transcripts are exportable"
            )
        if not invocation_id.strip():
            raise InvestigationError("invocation_id must be non-blank")
        if not operator.strip():
            raise InvestigationError("operator must be non-blank")
        transcript_key.validate()
        if not output.parent.is_dir():
            raise InvestigationError("transcript output parent directory must exist")
        row = self._graph.query(
            """
            SELECT body.id, body.investigation_id, body.algorithm, body.algorithm_version,
                   body.nonce, body.ciphertext, body.authentication_tag, body.aad_hash,
                   body.plaintext_hash, investigation.snapshot_id, investigation.scope_id
            FROM investigation_encrypted_bodies AS body
            JOIN investigations AS investigation ON investigation.id=body.investigation_id
            WHERE body.invocation_id=? AND body.body_type=? AND body.key_id=?
            """,
            (invocation_id, body_type.value, transcript_key.key_id),
        )
        if len(row) != 1:
            raise InvestigationError("encrypted transcript is unavailable for the supplied key")
        (
            body_id,
            investigation_id,
            algorithm,
            algorithm_version,
            nonce,
            ciphertext,
            authentication_tag,
            aad_hash,
            plaintext_hash,
            snapshot_id,
            scope_id,
        ) = row[0]
        aad = canonical_aad(
            investigation_id=str(investigation_id),
            snapshot_id=str(snapshot_id),
            scope_id=str(scope_id),
            invocation_id=invocation_id,
            body_type=body_type,
        )
        plaintext = decrypt_body(
            EncryptedBody(
                algorithm=str(algorithm),
                algorithm_version=str(algorithm_version),
                nonce=bytes(nonce),
                ciphertext=bytes(ciphertext),
                authentication_tag=bytes(authentication_tag),
                aad_hash=str(aad_hash),
                plaintext_hash=str(plaintext_hash),
                aad=aad,
            ),
            transcript_key,
            aad,
        )
        try:
            with output.open("xb") as handle:
                handle.write(plaintext)
        except OSError as error:
            raise InvestigationError("transcript output could not be created") from error
        self._graph.execute(
            """
            INSERT INTO investigation_transcript_exports(
              id, encrypted_body_id, invocation_id, operator, output_path
            ) VALUES(?,?,?,?,?)
            """,
            (
                stable_id("transcript-export", str(body_id), operator, str(output)),
                str(body_id),
                invocation_id,
                operator,
                str(output),
            ),
        )
        return {
            "body_id": str(body_id),
            "body_type": body_type.value,
            "output": str(output),
            "plaintext_hash": str(plaintext_hash),
        }
