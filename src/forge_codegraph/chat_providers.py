from __future__ import annotations

import base64
import json
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib import request as urllib_request
from urllib.parse import urlparse

from forge_codegraph.investigation import InvestigationError, TranscriptKey

_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
_PROVIDER_TOOL_NAMES = frozenset(
    {
        "graph_query",
        "semantic_query",
        "exact_reference",
        "source_manifest",
        "source_read",
        "model_worklist_next",
    }
)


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
    request_timeout_seconds: float

    def validate(self) -> None:
        if not self.name.strip():
            raise InvestigationError("profile name must be non-blank")
        if self.adapter_kind != "openai_compatible_chat_v1":
            raise InvestigationError("unsupported provider adapter kind")
        parsed = urlparse(self.endpoint)
        if not parsed.hostname or parsed.username or parsed.password:
            raise InvestigationError("profile endpoint must not contain embedded credentials")
        if parsed.scheme == "http" and parsed.hostname not in _LOOPBACK_HOSTS:
            raise InvestigationError("remote profile endpoint must use HTTPS")
        if parsed.scheme not in {"http", "https"}:
            raise InvestigationError("profile endpoint must use HTTPS or loopback HTTP")
        if parsed.query or parsed.fragment:
            raise InvestigationError("profile endpoint must not contain query or fragment")
        if not self.allowed_models or any(not model.strip() for model in self.allowed_models):
            raise InvestigationError("profile must permit at least one non-blank model")
        if len(set(self.allowed_models)) != len(self.allowed_models):
            raise InvestigationError("profile allowed models must be unique")
        if not self.credential_reference.startswith("env:") or len(self.credential_reference) <= 4:
            raise InvestigationError("profile credential reference must use env:NAME")
        if not 1 <= self.max_completion_rounds <= 2:
            raise InvestigationError("profile completion rounds must be between 1 and 2")
        if not 0 <= self.max_tool_calls <= 4:
            raise InvestigationError("profile tool calls must be between 0 and 4")
        if self.max_context_characters <= 0:
            raise InvestigationError("profile context character limit must be positive")
        if (
            isinstance(self.request_timeout_seconds, bool)
            or not isinstance(self.request_timeout_seconds, (int, float))
            or not math.isfinite(self.request_timeout_seconds)
            or self.request_timeout_seconds <= 0
        ):
            raise InvestigationError("profile request timeout must be finite and positive")

    def snapshot(self) -> dict[str, object]:
        self.validate()
        return {
            "adapter_kind": self.adapter_kind,
            "allowed_models": list(self.allowed_models),
            "credential_reference": self.credential_reference,
            "endpoint": self.endpoint,
            "max_completion_rounds": self.max_completion_rounds,
            "max_context_characters": self.max_context_characters,
            "max_tool_calls": self.max_tool_calls,
            "name": self.name,
            "request_timeout_seconds": self.request_timeout_seconds,
        }


@dataclass(frozen=True)
class ProviderNeutralRequest:
    model: str
    messages: tuple[tuple[str, str], ...]
    generation_parameters: dict[str, object]
    tools: tuple[str, ...] = ()

    def validate(self, profile: ProviderProfile) -> None:
        profile.validate()
        if self.model not in profile.allowed_models:
            raise InvestigationError("requested model is not allowed by provider profile")
        if not self.messages or any(
            role not in {"system", "user", "tool"} for role, _ in self.messages
        ):
            raise InvestigationError("provider messages must use supported roles")
        if any(not content.strip() for _, content in self.messages):
            raise InvestigationError("provider message content must be non-blank")
        if set(self.generation_parameters) - {"temperature", "max_tokens"}:
            raise InvestigationError("provider generation parameter is not allowed")
        temperature = self.generation_parameters.get("temperature")
        if temperature is not None and (
            isinstance(temperature, bool)
            or not isinstance(temperature, (int, float))
            or not 0 <= temperature <= 2
        ):
            raise InvestigationError("temperature must be between 0 and 2")
        max_tokens = self.generation_parameters.get("max_tokens")
        if max_tokens is not None and (
            isinstance(max_tokens, bool)
            or not isinstance(max_tokens, int)
            or not 1 <= max_tokens <= 8192
        ):
            raise InvestigationError("max_tokens must be between 1 and 8192")
        if any(name not in _PROVIDER_TOOL_NAMES for name in self.tools):
            raise InvestigationError("provider tool is not allowed")


@dataclass(frozen=True)
class ObservableProviderResponse:
    content: str
    usage: dict[str, object]
    finish_reason: str | None
    resolved_model: str | None
    tool_calls: tuple[ToolCallRequest, ...] = ()
    citations: tuple[dict[str, object], ...] = ()
    raw_response: str | None = None


@dataclass(frozen=True)
class ToolCallRequest:
    call_id: str
    name: str
    arguments: dict[str, object]

    def validate(self) -> None:
        if not self.call_id.strip() or self.name not in _PROVIDER_TOOL_NAMES:
            raise InvestigationError("provider tool call is invalid")


class ChatProviderAdapter(Protocol):
    def invoke(
        self,
        request: ProviderNeutralRequest,
        profile: ProviderProfile,
        credential: str,
    ) -> ObservableProviderResponse: ...


class OpenAICompatibleChatAdapter:
    """Translate a validated provider-neutral request to Chat Completions."""

    def __init__(
        self,
        *,
        transport: Callable[[str, dict[str, str], bytes, float], bytes] | None = None,
    ) -> None:
        self._transport = transport or self._default_transport

    def invoke(
        self,
        request: ProviderNeutralRequest,
        profile: ProviderProfile,
        credential: str,
    ) -> ObservableProviderResponse:
        request.validate(profile)
        if not credential:
            raise InvestigationError("credential is unavailable")
        payload: dict[str, object] = {
            "messages": [{"role": role, "content": content} for role, content in request.messages],
            "model": request.model,
            **request.generation_parameters,
        }
        if request.tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": "Execute one bounded local evidence request.",
                        "parameters": {"type": "object"},
                    },
                }
                for name in request.tools
            ]
        try:
            raw = self._transport(
                f"{profile.endpoint.rstrip('/')}/chat/completions",
                {"Authorization": f"Bearer {credential}", "Content-Type": "application/json"},
                json.dumps(payload, separators=(",", ":")).encode("utf-8"),
                float(profile.request_timeout_seconds),
            )
            raw_response = raw.decode("utf-8")
            decoded = json.loads(raw_response)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise InvestigationError("provider request failed") from error
        return self._normalize(decoded, raw_response)

    @staticmethod
    def _normalize(value: object, raw_response: str) -> ObservableProviderResponse:
        if not isinstance(value, dict):
            raise InvestigationError("provider response is invalid")
        choices = value.get("choices")
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise InvestigationError("provider response has no single observable choice")
        choice = choices[0]
        message = choice.get("message")
        if not isinstance(message, dict):
            raise InvestigationError("provider response has no observable content")
        raw_content = message.get("content")
        if raw_content is None:
            content = ""
        elif isinstance(raw_content, str):
            content = raw_content
        else:
            raise InvestigationError("provider response content is invalid")
        usage = value.get("usage", {})
        if not isinstance(usage, dict):
            raise InvestigationError("provider response usage is invalid")
        finish_reason = choice.get("finish_reason")
        model = value.get("model")
        if finish_reason is not None and not isinstance(finish_reason, str):
            raise InvestigationError("provider finish reason is invalid")
        if model is not None and not isinstance(model, str):
            raise InvestigationError("provider model identity is invalid")
        tool_calls = OpenAICompatibleChatAdapter._tool_calls(message.get("tool_calls", []))
        citations = OpenAICompatibleChatAdapter._citations(value.get("citations", []))
        return ObservableProviderResponse(
            content=content,
            usage=usage,
            finish_reason=finish_reason,
            resolved_model=model,
            tool_calls=tool_calls,
            citations=citations,
            raw_response=raw_response,
        )

    @staticmethod
    def _tool_calls(value: object) -> tuple[ToolCallRequest, ...]:
        if not isinstance(value, list):
            raise InvestigationError("provider tool calls are invalid")
        calls: list[ToolCallRequest] = []
        for item in value:
            if not isinstance(item, dict) or item.get("type") != "function":
                raise InvestigationError("provider tool call is invalid")
            function = item.get("function")
            if not isinstance(function, dict):
                raise InvestigationError("provider tool call is invalid")
            call_id, name, raw_arguments = (
                item.get("id"),
                function.get("name"),
                function.get("arguments"),
            )
            if (
                not isinstance(call_id, str)
                or not isinstance(name, str)
                or not isinstance(raw_arguments, str)
            ):
                raise InvestigationError("provider tool call is invalid")
            try:
                arguments = json.loads(raw_arguments)
            except json.JSONDecodeError as error:
                raise InvestigationError("provider tool call arguments are invalid") from error
            if not isinstance(arguments, dict):
                raise InvestigationError("provider tool call arguments are invalid")
            call = ToolCallRequest(call_id=call_id, name=name, arguments=arguments)
            call.validate()
            calls.append(call)
        return tuple(calls)

    @staticmethod
    def _citations(value: object) -> tuple[dict[str, object], ...]:
        if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
            raise InvestigationError("provider citations are invalid")
        return tuple(value)

    @staticmethod
    def _default_transport(
        endpoint: str,
        headers: dict[str, str],
        body: bytes,
        timeout: float,
    ) -> bytes:
        request = urllib_request.Request(endpoint, data=body, headers=headers, method="POST")
        with urllib_request.urlopen(request, timeout=timeout) as response:
            payload = response.read()
        if not isinstance(payload, bytes):
            raise InvestigationError("provider response payload is invalid")
        return payload


class ProviderProfileLoader:
    def load(self, path: Path, name: str) -> ProviderProfile:
        if not name.strip():
            raise InvestigationError("profile name must be non-blank")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise InvestigationError("unable to load provider profile configuration") from error
        if not isinstance(raw, dict) or set(raw) != {"profiles"}:
            raise InvestigationError("provider profile configuration must contain only profiles")
        profiles = raw["profiles"]
        if not isinstance(profiles, list):
            raise InvestigationError("provider profiles must be a list")
        for item in profiles:
            if not isinstance(item, dict) or item.get("name") != name:
                continue
            expected = {
                "name",
                "adapter_kind",
                "endpoint",
                "allowed_models",
                "credential_reference",
                "max_completion_rounds",
                "max_tool_calls",
                "max_context_characters",
                "request_timeout_seconds",
            }
            if set(item) != expected:
                raise InvestigationError("provider profile fields are invalid")
            allowed_models = item["allowed_models"]
            if not isinstance(allowed_models, list) or not all(
                isinstance(model, str) for model in allowed_models
            ):
                raise InvestigationError("profile allowed_models must be a list of strings")
            profile = ProviderProfile(
                name=self._text(item, "name"),
                adapter_kind=self._text(item, "adapter_kind"),
                endpoint=self._text(item, "endpoint"),
                allowed_models=tuple(allowed_models),
                credential_reference=self._text(item, "credential_reference"),
                max_completion_rounds=self._integer(item, "max_completion_rounds"),
                max_tool_calls=self._integer(item, "max_tool_calls"),
                max_context_characters=self._integer(item, "max_context_characters"),
                request_timeout_seconds=self._number(item, "request_timeout_seconds"),
            )
            profile.validate()
            return profile
        raise InvestigationError("named provider profile was not found")

    @staticmethod
    def _text(item: dict[str, object], field: str) -> str:
        value = item[field]
        if not isinstance(value, str):
            raise InvestigationError(f"profile {field} must be a string")
        return value

    @staticmethod
    def _integer(item: dict[str, object], field: str) -> int:
        value = item[field]
        if not isinstance(value, int) or isinstance(value, bool):
            raise InvestigationError(f"profile {field} must be an integer")
        return value

    @staticmethod
    def _number(item: dict[str, object], field: str) -> float:
        value = item[field]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise InvestigationError(f"profile {field} must be a number")
        return float(value)


class CredentialResolver(Protocol):
    def resolve(self, reference: str) -> str: ...


class TranscriptKeyProvider(Protocol):
    def resolve(self, reference: str) -> TranscriptKey: ...


class EnvCredentialResolver:
    def __init__(self, environment: Mapping[str, str]) -> None:
        self._environment = environment

    def resolve(self, reference: str) -> str:
        name = _environment_name(reference, "credential")
        value = self._environment.get(name)
        if not value:
            raise InvestigationError("credential is unavailable")
        return value


class EnvTranscriptKeyProvider:
    def __init__(self, environment: Mapping[str, str]) -> None:
        self._environment = environment

    def resolve(self, reference: str) -> TranscriptKey:
        name = _environment_name(reference, "transcript key")
        encoded = self._environment.get(name)
        if not encoded:
            raise InvestigationError("transcript key is unavailable")
        try:
            material = base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError) as error:
            raise InvestigationError("transcript key is not valid base64") from error
        key = TranscriptKey(key_id=reference, material=material)
        key.validate()
        return key


def _environment_name(reference: str, label: str) -> str:
    if not reference.startswith("env:") or len(reference) <= 4:
        raise InvestigationError(f"{label} reference must use env:NAME")
    return reference[4:]
