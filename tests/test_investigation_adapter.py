from __future__ import annotations

import json


def test_openai_compatible_adapter_sends_only_normalized_observable_request() -> None:
    from forge_codegraph.chat_providers import (
        OpenAICompatibleChatAdapter,
        ProviderNeutralRequest,
        ProviderProfile,
    )

    captured: dict[str, object] = {}

    def transport(endpoint: str, headers: dict[str, str], body: bytes, timeout: float) -> bytes:
        captured["endpoint"] = endpoint
        captured["headers"] = headers
        captured["body"] = json.loads(body)
        captured["timeout"] = timeout
        return (
            b'{"id":"response-1","model":"fixture-model-v2",'
            b'"choices":[{"finish_reason":"stop","message":{"content":"Visible answer"}}],'
            b'"usage":{"total_tokens":7}}'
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
    response = OpenAICompatibleChatAdapter(transport=transport).invoke(
        ProviderNeutralRequest(
            model="fixture-model",
            messages=(("system", "Bounded evidence only."), ("user", "Inspect this function.")),
            generation_parameters={"temperature": 0},
        ),
        profile,
        "provider-secret",
    )

    assert captured["endpoint"] == "https://provider.example/v1/chat/completions"
    assert captured["headers"] == {
        "Authorization": "Bearer provider-secret",
        "Content-Type": "application/json",
    }
    assert captured["body"] == {
        "messages": [
            {"content": "Bounded evidence only.", "role": "system"},
            {"content": "Inspect this function.", "role": "user"},
        ],
        "model": "fixture-model",
        "temperature": 0,
    }
    assert captured["timeout"] == 17.5
    assert response.content == "Visible answer"
    assert response.resolved_model == "fixture-model-v2"
    assert response.usage == {"total_tokens": 7}
    assert response.raw_response is not None


def test_openai_compatible_adapter_normalizes_only_named_tool_calls_and_citations() -> None:
    from forge_codegraph.chat_providers import (
        OpenAICompatibleChatAdapter,
        ProviderNeutralRequest,
        ProviderProfile,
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
    response = OpenAICompatibleChatAdapter(
        transport=lambda endpoint, headers, body, timeout: (
            b'{"model":"fixture-model-v2","citations":[{"source":"untrusted"}],'
            b'"choices":[{"finish_reason":"tool_calls","message":{"content":null,'
            b'"tool_calls":[{"id":"tool-1","type":"function","function":'
            b'{"name":"exact_reference","arguments":"{\\"reference_kind\\":\\"evidence\\",\\"id\\":\\"e-1\\"}"}}]}}]}'
        )
    ).invoke(
        ProviderNeutralRequest(
            model="fixture-model",
            messages=(("system", "Bounded evidence only."), ("user", "Inspect this function.")),
            generation_parameters={},
            tools=("exact_reference",),
        ),
        profile,
        "provider-secret",
    )

    assert response.content == ""
    assert response.tool_calls[0].name == "exact_reference"
    assert response.tool_calls[0].arguments == {"reference_kind": "evidence", "id": "e-1"}
    assert response.citations == ({"source": "untrusted"},)
