from __future__ import annotations

import base64
import hashlib
import json

import pytest

from forge_codegraph.chat_providers import ProviderProfile
from forge_codegraph.db import SecurityGraph
from forge_codegraph.investigation import InvestigationCreateRequest, InvestigationError
from forge_codegraph.service import ForgeCodeGraph


def test_successful_invocation_persists_only_encrypted_evidence_and_proposal(
    target, codegraph_db, build_info
) -> None:
    from forge_codegraph.chat_providers import (
        EnvTranscriptKeyProvider,
        ObservableProviderResponse,
    )
    from forge_codegraph.investigation import (
        InvestigationInvocationService,
        InvestigationRepository,
    )
    from forge_codegraph.investigation_context import BoundedContext, BoundedContextItem

    events: list[str] = []

    class RecordingCredentialResolver:
        def resolve(self, reference: str) -> str:
            assert reference == "env:PROVIDER_TOKEN"
            events.append("credential")
            return "provider-token"

    class RecordingTranscriptKeyProvider:
        def resolve(self, reference: str):
            assert reference == "env:TEST_KEY"
            events.append("transcript-key")
            return EnvTranscriptKeyProvider(
                {"TEST_KEY": base64.b64encode(b"a" * 32).decode("ascii")}
            ).resolve(reference)

    class FakeAdapter:
        def invoke(self, request, profile, credential):
            events.append("adapter")
            assert credential == "provider-token"
            return ObservableProviderResponse(
                content="Potential unchecked external call.",
                usage={"total_tokens": 7},
                finish_reason="stop",
                resolved_model="fixture-model-v2",
            )

    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    graph = SecurityGraph(app.db_path)
    repository_id = str(graph.scalar("SELECT id FROM repositories ORDER BY id LIMIT 1"))
    snapshot_id = str(ingest["snapshot_id"])
    scope_id = str(ingest["scope_id"])
    graph.execute("UPDATE repositories SET snapshot_id=? WHERE id=?", (snapshot_id, repository_id))
    graph.execute(
        """
        INSERT INTO source_snapshots(
          id, engagement_id, source_kind, origin, source_root, commit_hash, dirty_digest,
          remote, source_manifest_hash, scope_manifest_hash, compiler_artifact_hashes_json,
          codegraph_boundary_hashes_json, acquired_at
        )
        SELECT ?, engagement_id, source_kind, origin, source_root, commit_hash, dirty_digest,
               remote, source_manifest_hash, scope_manifest_hash, compiler_artifact_hashes_json,
               codegraph_boundary_hashes_json, acquired_at
        FROM source_snapshots WHERE id=?
        """,
        ("other-snapshot", snapshot_id),
    )
    graph.execute(
        """
        INSERT INTO scopes(id, snapshot_id, manifest_hash, paths_json, files_json, metadata_json)
        SELECT ?, ?, manifest_hash, paths_json, files_json, metadata_json FROM scopes WHERE id=?
        """,
        ("other-scope", "other-snapshot", scope_id),
    )
    with pytest.raises(InvestigationError, match="not coherent"):
        InvestigationRepository(graph).create(
            InvestigationCreateRequest(
                repository_id=repository_id,
                snapshot_id="other-snapshot",
                scope_id="other-scope",
                operator="auditor-1",
                purpose="Must not cross repository snapshot provenance.",
            )
        )
    investigation_id = InvestigationRepository(graph).create(
        InvestigationCreateRequest(
            repository_id=repository_id,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            operator="auditor-1",
            purpose="Review external calls.",
        )
    )
    tables = (
        "security_nodes",
        "security_edges",
        "evidence",
        "coverage_gaps",
        "audit_coverage_events",
        "security_findings",
    )
    before = {table: graph.scalar(f"SELECT COUNT(*) FROM {table}") for table in tables}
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

    result = InvestigationInvocationService(graph).invoke(
        investigation_id=investigation_id,
        profile=profile,
        model="fixture-model",
        context=BoundedContext(
            snapshot_id=str(ingest["snapshot_id"]),
            scope_id=str(ingest["scope_id"]),
            items=(
                BoundedContextItem(
                    kind="graph_query",
                    canonical_json='{"operation":"callees"}',
                    content_hash="context-item-hash",
                ),
            ),
            context_hash="context-hash",
        ),
        adapter=FakeAdapter(),
        credential_resolver=RecordingCredentialResolver(),
        transcript_key_provider=RecordingTranscriptKeyProvider(),
        transcript_key_reference="env:TEST_KEY",
    )

    assert events == ["transcript-key", "credential", "adapter"]
    assert result.proposals[0].kind.value == "hypothesis"
    profile_snapshot = json.loads(
        str(graph.scalar("SELECT profile_snapshot_json FROM investigation_invocations"))
    )
    assert profile_snapshot["request_timeout_seconds"] == 17.5
    assert "provider-token" not in json.dumps(profile_snapshot)
    assert graph.scalar("SELECT COUNT(*) FROM investigation_invocations") == 1
    assert graph.scalar("SELECT COUNT(*) FROM investigation_encrypted_bodies") == 2
    assert graph.scalar("SELECT COUNT(*) FROM investigation_context_items") == 1
    assert graph.scalar("SELECT COUNT(*) FROM investigation_proposals") == 1
    assert graph.scalar("SELECT COUNT(*) FROM investigation_claims") == 0
    assert {table: graph.scalar(f"SELECT COUNT(*) FROM {table}") for table in tables} == before

    from forge_codegraph.chat_providers import ToolCallRequest

    class TwoRoundAdapter:
        def __init__(self) -> None:
            self.requests = []

        def invoke(self, request, profile, credential):
            self.requests.append(request)
            if len(self.requests) == 1:
                return ObservableProviderResponse(
                    content="",
                    usage={},
                    finish_reason="tool_calls",
                    resolved_model="fixture-model-v2",
                    tool_calls=(
                        ToolCallRequest(
                            call_id="tool-1",
                            name="exact_reference",
                            arguments={"reference_kind": "evidence", "id": "evidence-1"},
                        ),
                    ),
                )
            return ObservableProviderResponse(
                content="Bounded follow-up hypothesis.",
                usage={},
                finish_reason="stop",
                resolved_model="fixture-model-v2",
            )

    tool_adapter = TwoRoundAdapter()
    tool_result = InvestigationInvocationService(graph).invoke(
        investigation_id=investigation_id,
        profile=profile,
        model="fixture-model",
        context=BoundedContext(
            snapshot_id=str(ingest["snapshot_id"]),
            scope_id=str(ingest["scope_id"]),
            items=(),
            context_hash="tool-context-hash",
        ),
        adapter=tool_adapter,
        credential_resolver=RecordingCredentialResolver(),
        transcript_key_provider=RecordingTranscriptKeyProvider(),
        transcript_key_reference="env:TEST_KEY",
        tool_executor=lambda call: '{"id":"evidence-1","kind":"evidence"}',
    )
    assert tool_result.proposals[0].text == "Bounded follow-up hypothesis."
    assert len(tool_adapter.requests) == 2
    assert tool_adapter.requests[0].tools == (
        "graph_query",
        "semantic_query",
        "exact_reference",
        "source_manifest",
        "source_read",
        "model_worklist_next",
    )
    assert tool_adapter.requests[1].messages[-1][0] == "tool"
    assert (
        graph.scalar("SELECT COUNT(*) FROM investigation_context_items WHERE kind='tool_result'")
        == 1
    )

    class FailingAdapter:
        def invoke(self, request, profile, credential):
            raise InvestigationError("Authorization: Bearer provider-secret")

    with pytest.raises(InvestigationError, match="provider invocation failed"):
        InvestigationInvocationService(graph).invoke(
            investigation_id=investigation_id,
            profile=profile,
            model="fixture-model",
            context=BoundedContext(
                snapshot_id=str(ingest["snapshot_id"]),
                scope_id=str(ingest["scope_id"]),
                items=(),
                context_hash="failed-context-hash",
            ),
            adapter=FailingAdapter(),
            credential_resolver=RecordingCredentialResolver(),
            transcript_key_provider=RecordingTranscriptKeyProvider(),
            transcript_key_reference="env:TEST_KEY",
        )

    failure = graph.query(
        "SELECT status, failure_message FROM investigation_invocations ORDER BY rowid DESC LIMIT 1"
    )
    assert failure == [("failed", "provider invocation failed")]
    assert graph.scalar("SELECT COUNT(*) FROM investigation_proposals") == 2


def test_forge_investigation_invoke_binds_model_worklist_to_active_investigation(
    target, codegraph_db, build_info
) -> None:
    from forge_codegraph.chat_providers import (
        EnvCredentialResolver,
        EnvTranscriptKeyProvider,
        ObservableProviderResponse,
    )
    from forge_codegraph.investigation_context import ContextManifest
    from forge_codegraph.model_reading import ModelReadWorklistService

    class FinalAdapter:
        def invoke(self, request, profile, credential):
            assert credential == "provider-token"
            return ObservableProviderResponse(
                content="Bounded source-context hypothesis.",
                usage={"total_tokens": 5},
                finish_reason="stop",
                resolved_model="fixture-model-v2",
            )

    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    snapshot_id = str(ingest["snapshot_id"])
    scope_id = str(ingest["scope_id"])
    repository_id = str(
        graph.scalar(
            "SELECT repository_id FROM analysis_runs WHERE snapshot_id=? LIMIT 1", (snapshot_id,)
        )
    )
    investigation_id = "investigation-forge-source-tools"
    graph.execute(
        "INSERT INTO investigations(id, repository_id, snapshot_id, scope_id, operator, purpose) "
        "VALUES(?,?,?,?,?,?)",
        (investigation_id, repository_id, snapshot_id, scope_id, "operator", "source tool wiring"),
    )
    worklist_id = ModelReadWorklistService(
        graph, snapshot_id=snapshot_id, scope_id=scope_id
    ).create(investigation_id=investigation_id, created_by="operator")
    manifest = ContextManifest.from_json(
        {
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            "requests": [
                {"kind": "model_worklist_next", "worklist_id": worklist_id, "max_items": 2}
            ],
        }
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

    invocation_id, proposals = app.investigation_invoke(
        investigation_id=investigation_id,
        profile=profile,
        model="fixture-model",
        manifest=manifest,
        adapter=FinalAdapter(),
        credential_resolver=EnvCredentialResolver({"PROVIDER_TOKEN": "provider-token"}),
        transcript_key_provider=EnvTranscriptKeyProvider(
            {"TEST_KEY": base64.b64encode(b"b" * 32).decode("ascii")}
        ),
        transcript_key_reference="env:TEST_KEY",
    )

    assert invocation_id
    assert proposals[0].text == "Bounded source-context hypothesis."
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM investigation_context_items "
            "WHERE invocation_id=? AND kind='tool_result'",
            (invocation_id,),
        )
        == 1
    )


def test_render_prompt_uses_provider_only_payload_without_changing_durable_metadata() -> None:
    from forge_codegraph.investigation import InvestigationInvocationService
    from forge_codegraph.investigation_context import BoundedContext, BoundedContextItem

    item = BoundedContextItem(
        kind="tool_result",
        canonical_json='{"tool":"source_read","result":{"text_hash":"abc"}}',
        content_hash="durable-hash",
        provider_json='{"tool":"source_read","result":{"text":"pragma solidity ^0.8.24;"}}',
    )
    context = BoundedContext(
        snapshot_id="snapshot-1",
        scope_id="scope-1",
        items=(item,),
        context_hash="context-hash",
    )

    rendered = InvestigationInvocationService._render_prompt(context, 4000)

    assert "pragma solidity ^0.8.24;" in rendered
    assert item.canonical_json == '{"tool":"source_read","result":{"text_hash":"abc"}}'


def test_dynamic_source_read_tool_keeps_plaintext_out_of_durable_context(
    target, codegraph_db, build_info
) -> None:
    from forge_codegraph.chat_providers import (
        EnvCredentialResolver,
        EnvTranscriptKeyProvider,
        ObservableProviderResponse,
        ToolCallRequest,
    )
    from forge_codegraph.investigation import (
        InvestigationCreateRequest,
        InvestigationInvocationService,
        InvestigationRepository,
    )
    from forge_codegraph.investigation_context import (
        BoundedContext,
        InvestigationContextAssembler,
    )

    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    snapshot_id = str(ingest["snapshot_id"])
    scope_id = str(ingest["scope_id"])
    repository_id = str(
        graph.scalar(
            "SELECT repository_id FROM analysis_runs WHERE snapshot_id=? LIMIT 1", (snapshot_id,)
        )
    )
    investigation_id = InvestigationRepository(graph).create(
        InvestigationCreateRequest(
            repository_id=repository_id,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            operator="operator",
            purpose="dynamic source tool custody",
        )
    )
    assembler = InvestigationContextAssembler(
        graph,
        snapshot_id=snapshot_id,
        scope_id=scope_id,
        investigation_id=investigation_id,
    )

    class SourceToolAdapter:
        def __init__(self) -> None:
            self.requests = []

        def invoke(self, request, profile, credential):
            self.requests.append(request)
            if len(self.requests) == 1:
                return ObservableProviderResponse(
                    content="",
                    usage={},
                    finish_reason="tool_calls",
                    resolved_model="fixture-model-v2",
                    tool_calls=(
                        ToolCallRequest(
                            call_id="SOURCE_PLAINTEXT_MUST_STAY_ENCRYPTED",
                            name="source_read",
                            arguments={
                                "file_path": "src/Fixture.sol",
                                "start_offset": 0,
                                "end_offset": 80,
                            },
                        ),
                    ),
                )
            return ObservableProviderResponse(
                content="Bounded source follow-up.",
                usage={},
                finish_reason="stop",
                resolved_model="fixture-model-v2",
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
    adapter = SourceToolAdapter()
    result = InvestigationInvocationService(graph).invoke(
        investigation_id=investigation_id,
        profile=profile,
        model="fixture-model",
        context=BoundedContext(
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            items=(),
            context_hash="dynamic-source-context",
        ),
        adapter=adapter,
        credential_resolver=EnvCredentialResolver({"PROVIDER_TOKEN": "provider-token"}),
        transcript_key_provider=EnvTranscriptKeyProvider(
            {"TEST_KEY": base64.b64encode(b"c" * 32).decode("ascii")}
        ),
        transcript_key_reference="env:TEST_KEY",
        tool_executor=assembler.execute_tool_call,
    )
    assert result.proposals[0].text == "Bounded source follow-up."
    assert len(adapter.requests) == 2
    tool_message = adapter.requests[1].messages[-1]
    assert tool_message[0] == "tool"
    assert "pragma solidity ^0.8.24;" in tool_message[1]
    assert "SOURCE_PLAINTEXT_MUST_STAY_ENCRYPTED" in tool_message[1]

    durable_rows = graph.query(
        "SELECT canonical_json FROM investigation_context_items "
        "WHERE invocation_id=? AND kind='tool_result'",
        (result.invocation_id,),
    )
    assert len(durable_rows) == 1
    durable_json = str(durable_rows[0][0])
    assert "pragma solidity ^0.8.24;" not in durable_json
    assert "SOURCE_PLAINTEXT_MUST_STAY_ENCRYPTED" not in durable_json
    expected_call_id_hash = hashlib.sha256(b"SOURCE_PLAINTEXT_MUST_STAY_ENCRYPTED").hexdigest()
    assert json.loads(durable_json)["call_id_hash"] == expected_call_id_hash
    assert '"text":' not in durable_json
    assert "text_hash" in durable_json
