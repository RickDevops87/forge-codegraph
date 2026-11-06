from __future__ import annotations

import base64
import json

import pytest

from forge_codegraph.chat_providers import ObservableProviderResponse, ProviderProfile
from forge_codegraph.cli import main
from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph


def test_investigation_cli_has_only_bounded_explicit_inputs(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as error:
        main(["investigation", "invoke", "--endpoint", "https://example.invalid"])

    assert error.value.code == 2
    assert "--investigation-id" in capsys.readouterr().err

    with pytest.raises(SystemExit) as error:
        main(["investigation", "accept", "--accepted-text", "inline"])

    assert error.value.code == 2
    assert "--accepted-text-file" in capsys.readouterr().err


def test_investigation_cli_create_status_and_file_only_acceptance(
    target,
    codegraph_db,
    build_info,
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from forge_codegraph.chat_providers import EnvCredentialResolver, EnvTranscriptKeyProvider
    from forge_codegraph.investigation import InvestigationInvocationService
    from forge_codegraph.investigation_context import BoundedContext

    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    graph = SecurityGraph(app.db_path)
    repository_id = str(graph.scalar("SELECT id FROM repositories ORDER BY id LIMIT 1"))

    assert (
        main(
            [
                "--source",
                str(target),
                "--workspace",
                str(target),
                "--json",
                "investigation",
                "create",
                "--repository-id",
                repository_id,
                "--snapshot-id",
                str(ingest["snapshot_id"]),
                "--scope-id",
                str(ingest["scope_id"]),
                "--operator",
                "auditor-1",
                "--purpose",
                "Review bounded fixture evidence.",
            ]
        )
        == 0
    )
    investigation_id = json.loads(capsys.readouterr().out)["investigation_id"]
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

    class FakeAdapter:
        def invoke(self, request, profile, credential):
            return ObservableProviderResponse(
                content="Potential unchecked external call.",
                usage={},
                finish_reason="stop",
                resolved_model="fixture-model-v2",
            )

    key_value = base64.b64encode(b"c" * 32).decode("ascii")
    monkeypatch.setenv("TEST_KEY", key_value)
    invocation = InvestigationInvocationService(graph).invoke(
        investigation_id=str(investigation_id),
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
        transcript_key_provider=EnvTranscriptKeyProvider({"TEST_KEY": key_value}),
        transcript_key_reference="env:TEST_KEY",
    )
    accepted_text = tmp_path / "accepted.txt"
    accepted_text.write_text("Explicit operator observation.", encoding="utf-8")
    assert (
        main(
            [
                "--source",
                str(target),
                "--workspace",
                str(target),
                "--json",
                "investigation",
                "accept",
                "--invocation-id",
                invocation.invocation_id,
                "--proposal-hash",
                invocation.proposals[0].hash,
                "--kind",
                "observation",
                "--operator",
                "auditor-1",
                "--accepted-text-file",
                str(accepted_text),
                "--edited",
                "--transcript-key-ref",
                "env:TEST_KEY",
            ]
        )
        == 0
    )
    accepted = json.loads(capsys.readouterr().out)
    assert accepted["kind"] == "observation"
    assert "Explicit operator observation." not in json.dumps(accepted)
    assert graph.scalar("SELECT COUNT(*) FROM investigation_claims") == 1

    assert (
        main(
            [
                "--source",
                str(target),
                "--workspace",
                str(target),
                "--json",
                "investigation",
                "status",
                "--invocation-id",
                invocation.invocation_id,
            ]
        )
        == 0
    )
    status = json.loads(capsys.readouterr().out)
    assert status["invocations"][0]["status"] == "succeeded"
    assert "Potential unchecked external call." not in json.dumps(status)

    transcript_output = tmp_path / "response.txt"
    assert (
        main(
            [
                "--source",
                str(target),
                "--workspace",
                str(target),
                "--json",
                "investigation",
                "transcript",
                "export",
                "--invocation-id",
                invocation.invocation_id,
                "--type",
                "raw_response",
                "--operator",
                "auditor-1",
                "--transcript-key-ref",
                "env:TEST_KEY",
                "--output",
                str(transcript_output),
            ]
        )
        == 0
    )
    exported = json.loads(capsys.readouterr().out)
    assert "Potential unchecked external call." not in json.dumps(exported)
    assert transcript_output.read_text(encoding="utf-8") == "Potential unchecked external call."
    assert graph.scalar("SELECT COUNT(*) FROM investigation_transcript_exports") == 1
