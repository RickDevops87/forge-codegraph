from __future__ import annotations

import base64
import sqlite3

import pytest

from forge_codegraph.chat_providers import (
    EnvCredentialResolver,
    EnvTranscriptKeyProvider,
    ObservableProviderResponse,
    ProviderProfile,
)
from forge_codegraph.db import SecurityGraph
from forge_codegraph.investigation import (
    ClaimReference,
    ClaimReferenceKind,
    InvestigationCreateRequest,
    InvestigationError,
    ProposalKind,
)
from forge_codegraph.service import ForgeCodeGraph


def test_operator_acceptance_atomically_creates_only_a_protected_m6_claim(
    target, codegraph_db, build_info
) -> None:
    from forge_codegraph.investigation import (
        AcceptProposalRequest,
        InvestigationAcceptanceService,
        InvestigationInvocationService,
        InvestigationRepository,
    )
    from forge_codegraph.investigation_context import BoundedContext

    class FakeAdapter:
        def invoke(self, request, profile, credential):
            return ObservableProviderResponse(
                content="Potential unchecked external call.",
                usage={},
                finish_reason="stop",
                resolved_model="fixture-model-v2",
            )

    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    graph = SecurityGraph(app.db_path)
    repository_id = str(graph.scalar("SELECT id FROM repositories ORDER BY id LIMIT 1"))
    investigation_id = InvestigationRepository(graph).create(
        InvestigationCreateRequest(
            repository_id=repository_id,
            snapshot_id=str(ingest["snapshot_id"]),
            scope_id=str(ingest["scope_id"]),
            operator="auditor-1",
            purpose="Review external calls.",
        )
    )
    profile = ProviderProfile(
        name="fixture",
        adapter_kind="openai_compatible_chat_v1",
        endpoint="https://provider.example/v1",
        allowed_models=("fixture-model",),
        credential_reference="env:PROVIDER_TOKEN",
        max_completion_rounds=2,
        max_tool_calls=4,
        max_context_characters=4000,
        request_timeout_seconds=17.5,
    )
    key_provider = EnvTranscriptKeyProvider(
        {"TEST_KEY": base64.b64encode(b"a" * 32).decode("ascii")}
    )
    key = key_provider.resolve("env:TEST_KEY")
    invocation = InvestigationInvocationService(graph).invoke(
        investigation_id=investigation_id,
        profile=profile,
        model="fixture-model",
        context=BoundedContext(
            snapshot_id=str(ingest["snapshot_id"]),
            scope_id=str(ingest["scope_id"]),
            items=(),
            context_hash="context-hash",
        ),
        adapter=FakeAdapter(),
        credential_resolver=EnvCredentialResolver({"PROVIDER_TOKEN": "provider-token"}),
        transcript_key_provider=key_provider,
        transcript_key_reference="env:TEST_KEY",
    )
    evidence_id = str(graph.scalar("SELECT id FROM evidence ORDER BY id LIMIT 1"))
    tables = (
        "security_nodes",
        "security_edges",
        "evidence",
        "coverage_gaps",
        "audit_coverage_events",
        "security_findings",
    )
    before = {table: graph.scalar(f"SELECT COUNT(*) FROM {table}") for table in tables}

    claim = InvestigationAcceptanceService(graph).accept(
        AcceptProposalRequest(
            invocation_id=invocation.invocation_id,
            proposal_hash=invocation.proposals[0].hash,
            kind=ProposalKind.OBSERVATION,
            operator="auditor-1",
            accepted_text="Source review confirms an external-call observation.",
            edited=True,
            references=(ClaimReference(ClaimReferenceKind.EVIDENCE, evidence_id),),
            transcript_key=key,
        )
    )

    assert claim.kind is ProposalKind.OBSERVATION
    assert graph.scalar("SELECT COUNT(*) FROM investigation_operator_actions") == 1
    assert graph.scalar("SELECT COUNT(*) FROM investigation_claims") == 1
    assert graph.scalar("SELECT COUNT(*) FROM investigation_claim_references") == 1
    assert graph.scalar("SELECT COUNT(*) FROM investigation_encrypted_bodies") == 3
    assert {table: graph.scalar(f"SELECT COUNT(*) FROM {table}") for table in tables} == before

    second_invocation = InvestigationInvocationService(graph).invoke(
        investigation_id=investigation_id,
        profile=profile,
        model="fixture-model",
        context=BoundedContext(
            snapshot_id=str(ingest["snapshot_id"]),
            scope_id=str(ingest["scope_id"]),
            items=(),
            context_hash="context-hash",
        ),
        adapter=FakeAdapter(),
        credential_resolver=EnvCredentialResolver({"PROVIDER_TOKEN": "provider-token"}),
        transcript_key_provider=key_provider,
        transcript_key_reference="env:TEST_KEY",
    )
    counts_before_rollback = {
        table: graph.scalar(f"SELECT COUNT(*) FROM {table}")
        for table in (
            "investigation_operator_actions",
            "investigation_encrypted_bodies",
            "investigation_claims",
            "investigation_claim_references",
        )
    }
    with pytest.raises(sqlite3.IntegrityError):
        InvestigationAcceptanceService(graph).accept(
            AcceptProposalRequest(
                invocation_id=second_invocation.invocation_id,
                proposal_hash=second_invocation.proposals[0].hash,
                kind=ProposalKind.HYPOTHESIS,
                operator="auditor-1",
                accepted_text="This must roll back as one action.",
                edited=True,
                references=(
                    ClaimReference(ClaimReferenceKind.EVIDENCE, evidence_id),
                    ClaimReference(ClaimReferenceKind.EVIDENCE, evidence_id),
                ),
                transcript_key=key,
            )
        )
    assert {
        table: graph.scalar(f"SELECT COUNT(*) FROM {table}") for table in counts_before_rollback
    } == counts_before_rollback

    class DifferentAdapter:
        def invoke(self, request, profile, credential):
            return ObservableProviderResponse(
                content="A different, unaccepted proposal.",
                usage={},
                finish_reason="stop",
                resolved_model="fixture-model-v2",
            )

    different_invocation = InvestigationInvocationService(graph).invoke(
        investigation_id=investigation_id,
        profile=profile,
        model="fixture-model",
        context=BoundedContext(
            snapshot_id=str(ingest["snapshot_id"]),
            scope_id=str(ingest["scope_id"]),
            items=(),
            context_hash="context-hash",
        ),
        adapter=DifferentAdapter(),
        credential_resolver=EnvCredentialResolver({"PROVIDER_TOKEN": "provider-token"}),
        transcript_key_provider=key_provider,
        transcript_key_reference="env:TEST_KEY",
    )
    with pytest.raises(InvestigationError, match="proposal does not belong"):
        InvestigationAcceptanceService(graph).accept(
            AcceptProposalRequest(
                invocation_id=different_invocation.invocation_id,
                proposal_hash=invocation.proposals[0].hash,
                kind=ProposalKind.HYPOTHESIS,
                operator="auditor-1",
                accepted_text="Must not cross invocation provenance.",
                edited=False,
                references=(),
                transcript_key=key,
            )
        )

    acceptance = InvestigationAcceptanceService(graph)
    dismissal = acceptance.dismiss(
        second_invocation.invocation_id,
        second_invocation.proposals[0].hash,
        "auditor-1",
    )
    rejection = acceptance.reject(
        second_invocation.invocation_id,
        second_invocation.proposals[0].hash,
        "auditor-1",
        "The available evidence is not sufficient.",
        key,
    )
    assert dismissal.kind.value == "dismiss"
    assert rejection.kind.value == "reject"
    assert graph.scalar("SELECT COUNT(*) FROM investigation_claims") == 1

    from forge_codegraph.investigation import ReencryptionRequest

    next_key = EnvTranscriptKeyProvider(
        {"NEXT_KEY": base64.b64encode(b"b" * 32).decode("ascii")}
    ).resolve("env:NEXT_KEY")
    prompt_body_id = str(
        graph.scalar(
            "SELECT id FROM investigation_encrypted_bodies "
            "WHERE invocation_id=? AND body_type='rendered_prompt'",
            (invocation.invocation_id,),
        )
    )
    old_ciphertext = graph.scalar(
        "SELECT ciphertext FROM investigation_encrypted_bodies WHERE id=?",
        (prompt_body_id,),
    )
    new_body_id = acceptance.reencrypt_body(
        ReencryptionRequest(
            body_id=prompt_body_id,
            old_key=key,
            new_key=next_key,
            operator="auditor-1",
            reason="rotate fixture custody key",
        )
    )
    assert new_body_id != prompt_body_id
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM investigation_encrypted_bodies WHERE id IN (?,?)",
            (prompt_body_id, new_body_id),
        )
        == 2
    )
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM investigation_reencryption_events "
            "WHERE old_body_id=? AND new_body_id=?",
            (prompt_body_id, new_body_id),
        )
        == 1
    )
    assert (
        graph.scalar(
            "SELECT ciphertext FROM investigation_encrypted_bodies WHERE id=?",
            (prompt_body_id,),
        )
        == old_ciphertext
    )
    with pytest.raises(ValueError):
        ProposalKind("candidate")
