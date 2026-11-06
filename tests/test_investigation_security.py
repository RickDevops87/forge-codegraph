from __future__ import annotations

import base64
from dataclasses import replace
from pathlib import Path

import pytest

from forge_codegraph.investigation import EncryptedBodyType, InvestigationError


def test_env_transcript_key_encrypts_and_authenticates_bound_prompt() -> None:
    from forge_codegraph.chat_providers import EnvTranscriptKeyProvider
    from forge_codegraph.investigation import canonical_aad, decrypt_body, encrypt_body

    key = base64.b64encode(b"a" * 32).decode("ascii")
    provider = EnvTranscriptKeyProvider({"TEST_TRANSCRIPT_KEY": key})
    resolved = provider.resolve("env:TEST_TRANSCRIPT_KEY")
    aad = canonical_aad(
        investigation_id="investigation-1",
        snapshot_id="snapshot-1",
        scope_id="scope-1",
        invocation_id="invocation-1",
        body_type=EncryptedBodyType.RENDERED_PROMPT,
    )
    body = encrypt_body(b"exact rendered prompt", resolved, aad)

    assert decrypt_body(body, resolved, aad) == b"exact rendered prompt"
    with pytest.raises(InvestigationError, match="authentication"):
        decrypt_body(replace(body, ciphertext=b"x" + body.ciphertext[1:]), resolved, aad)
    with pytest.raises(InvestigationError, match="authentication"):
        decrypt_body(
            body,
            resolved,
            canonical_aad(
                investigation_id="investigation-1",
                snapshot_id="snapshot-1",
                scope_id="scope-1",
                invocation_id="other-invocation",
                body_type=EncryptedBodyType.RENDERED_PROMPT,
            ),
        )


@pytest.mark.parametrize("value", [None, "not-base64", base64.b64encode(b"short").decode("ascii")])
def test_env_transcript_key_rejects_missing_or_non_aes256_material(value: str | None) -> None:
    from forge_codegraph.chat_providers import EnvTranscriptKeyProvider

    environment = {} if value is None else {"TEST_TRANSCRIPT_KEY": value}

    with pytest.raises(InvestigationError, match="transcript key"):
        EnvTranscriptKeyProvider(environment).resolve("env:TEST_TRANSCRIPT_KEY")


def test_profile_loader_rejects_remote_http_and_embedded_credentials(tmp_path: Path) -> None:
    from forge_codegraph.chat_providers import ProviderProfileLoader

    profiles = tmp_path / "profiles.json"
    profiles.write_text(
        """
        {"profiles": [
          {
            "name": "insecure-remote",
            "adapter_kind": "openai_compatible_chat_v1",
            "endpoint": "http://provider.example/v1",
            "allowed_models": ["fixture-model"],
            "credential_reference": "env:PROVIDER_TOKEN",
            "max_completion_rounds": 2,
            "max_tool_calls": 4,
            "max_context_characters": 4000,
            "request_timeout_seconds": 30
          },
          {
            "name": "embedded-secret",
            "adapter_kind": "openai_compatible_chat_v1",
            "endpoint": "https://token@provider.example/v1",
            "allowed_models": ["fixture-model"],
            "credential_reference": "env:PROVIDER_TOKEN",
            "max_completion_rounds": 2,
            "max_tool_calls": 4,
            "max_context_characters": 4000,
            "request_timeout_seconds": 30
          }
        ]}
        """,
        encoding="utf-8",
    )

    loader = ProviderProfileLoader()
    with pytest.raises(InvestigationError, match="HTTPS"):
        loader.load(profiles, "insecure-remote")
    with pytest.raises(InvestigationError, match="embedded credentials"):
        loader.load(profiles, "embedded-secret")


@pytest.mark.parametrize(
    "parameters, message",
    [
        ({"temperature": 9999}, "temperature must be between"),
        ({"max_tokens": -5}, "max_tokens must be between"),
    ],
)
def test_provider_request_rejects_unbounded_generation_parameters(
    parameters: dict[str, object], message: str
) -> None:
    from forge_codegraph.chat_providers import ProviderNeutralRequest, ProviderProfile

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
    with pytest.raises(InvestigationError, match=message):
        ProviderNeutralRequest(
            model="fixture-model",
            messages=(("user", "bounded evidence"),),
            generation_parameters=parameters,
        ).validate(profile)


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan"), True])
def test_provider_profile_rejects_non_finite_or_non_positive_timeout(timeout: object) -> None:
    from forge_codegraph.chat_providers import ProviderProfile

    with pytest.raises(InvestigationError, match="timeout"):
        ProviderProfile(
            name="fixture",
            adapter_kind="openai_compatible_chat_v1",
            endpoint="https://provider.example/v1",
            allowed_models=("fixture-model",),
            credential_reference="env:PROVIDER_TOKEN",
            max_completion_rounds=2,
            max_tool_calls=4,
            max_context_characters=4000,
            request_timeout_seconds=timeout,  # type: ignore[arg-type]
        ).validate()


def test_provider_visible_output_redacts_the_active_credential() -> None:
    from forge_codegraph.investigation import InvestigationInvocationService

    assert (
        InvestigationInvocationService._redact_secret(
            "The credential is provider-secret.", "provider-secret"
        )
        == "The credential is [REDACTED]."
    )


def test_provider_boundary_allows_only_the_six_fixed_evidence_tools() -> None:
    from forge_codegraph.chat_providers import (
        ProviderNeutralRequest,
        ProviderProfile,
        ToolCallRequest,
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
    allowed_tools = (
        "graph_query",
        "semantic_query",
        "exact_reference",
        "source_manifest",
        "source_read",
        "model_worklist_next",
    )
    ProviderNeutralRequest(
        model="fixture-model",
        messages=(("user", "bounded evidence"),),
        generation_parameters={},
        tools=allowed_tools,
    ).validate(profile)

    for name in allowed_tools:
        ToolCallRequest(call_id=f"call-{name}", name=name, arguments={}).validate()

    with pytest.raises(InvestigationError, match="provider tool"):
        ProviderNeutralRequest(
            model="fixture-model",
            messages=(("user", "bounded evidence"),),
            generation_parameters={},
            tools=("arbitrary_tool",),
        ).validate(profile)
    with pytest.raises(InvestigationError, match="provider tool call"):
        ToolCallRequest(call_id="call-invalid", name="arbitrary_tool", arguments={}).validate()
