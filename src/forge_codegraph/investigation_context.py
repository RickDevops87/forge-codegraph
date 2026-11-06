from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING

from forge_codegraph.db import SecurityGraph
from forge_codegraph.investigation import InvestigationError, ToolExecutionResult
from forge_codegraph.model_reading import ModelReadError, ModelReadWorklistService
from forge_codegraph.queries import (
    QUERY_OPERATIONS,
    GraphQueryService,
    QueryLimitError,
    QueryLimits,
)
from forge_codegraph.semantic import (
    EmbeddingProvider,
    SemanticRetrievalError,
    SemanticRetrievalService,
)
from forge_codegraph.source_access import (
    SourceAccessError,
    SourceManifestService,
    SourceReadService,
)

if TYPE_CHECKING:
    from forge_codegraph.chat_providers import ToolCallRequest


@dataclass(frozen=True)
class GraphContextRequest:
    operation: str
    subject: str
    target: str | None
    max_depth: int
    max_results: int

    def validate(self) -> None:
        if self.operation not in QUERY_OPERATIONS:
            raise InvestigationError("unsupported graph query operation")
        if not self.subject.strip():
            raise InvestigationError("graph query subject must be non-blank")
        if self.operation == "paths" and not self.target:
            raise InvestigationError("paths context request requires target")
        try:
            QueryLimits(max_depth=self.max_depth, max_results=self.max_results).validate()
        except QueryLimitError as error:
            raise InvestigationError(str(error)) from error


@dataclass(frozen=True)
class SemanticContextRequest:
    index_id: str
    model: str
    text: str
    max_results: int

    def validate(self) -> None:
        if any(not value.strip() for value in (self.index_id, self.model, self.text)):
            raise InvestigationError("semantic context fields must be non-blank")
        if not 1 <= self.max_results <= 100:
            raise InvestigationError("semantic context max_results must be between 1 and 100")


@dataclass(frozen=True)
class ExactReferenceRequest:
    kind: str
    identifier: str

    def validate(self) -> None:
        if self.kind not in {
            "coverage_gap",
            "security_edge",
            "evidence",
            "security_finding",
            "semantic_chunk",
        }:
            raise InvestigationError("unsupported exact reference kind")
        if not self.identifier.strip():
            raise InvestigationError("exact reference id must be non-blank")


@dataclass(frozen=True)
class SourceManifestContextRequest:
    max_items: int

    def validate(self) -> None:
        if not 1 <= self.max_items <= 500:
            raise InvestigationError("source manifest max_items must be between 1 and 500")


@dataclass(frozen=True)
class SourceReadContextRequest:
    file_path: str
    start_offset: int
    end_offset: int

    def validate(self) -> None:
        if not self.file_path.strip():
            raise InvestigationError("source read file_path must be non-blank")
        if self.file_path.startswith("/") or "\\" in self.file_path:
            raise InvestigationError("source read file_path is unsafe")
        if ".." in self.file_path.split("/") or "." in self.file_path.split("/"):
            raise InvestigationError("source read file_path is unsafe")
        if self.start_offset < 0 or self.end_offset <= self.start_offset:
            raise InvestigationError("source read offsets are invalid")
        if self.end_offset - self.start_offset > 20_000:
            raise InvestigationError("source read exceeds 20000 character limit")


@dataclass(frozen=True)
class ModelWorklistNextContextRequest:
    worklist_id: str
    max_items: int

    def validate(self) -> None:
        if not self.worklist_id.strip():
            raise InvestigationError("model worklist id must be non-blank")
        if not 1 <= self.max_items <= 20:
            raise InvestigationError("model worklist max_items must be between 1 and 20")


@dataclass(frozen=True)
class ContextManifest:
    snapshot_id: str
    scope_id: str
    graph_requests: tuple[GraphContextRequest, ...]
    semantic_requests: tuple[SemanticContextRequest, ...]
    exact_references: tuple[ExactReferenceRequest, ...]
    source_manifest_requests: tuple[SourceManifestContextRequest, ...]
    source_read_requests: tuple[SourceReadContextRequest, ...]
    model_worklist_requests: tuple[ModelWorklistNextContextRequest, ...]

    @classmethod
    def from_json(cls, value: object) -> ContextManifest:
        if not isinstance(value, dict):
            raise InvestigationError("context manifest must be an object")
        expected = {"snapshot_id", "scope_id", "requests"}
        if set(value) != expected:
            raise InvestigationError("context manifest fields are invalid")
        snapshot_id = cls._string(value, "snapshot_id")
        scope_id = cls._string(value, "scope_id")
        if not snapshot_id.strip() or not scope_id.strip():
            raise InvestigationError("context snapshot and scope must be non-blank")
        raw_requests = value["requests"]
        if not isinstance(raw_requests, list):
            raise InvestigationError("context requests must be a list")
        graph_requests: list[GraphContextRequest] = []
        semantic_requests: list[SemanticContextRequest] = []
        exact_references: list[ExactReferenceRequest] = []
        source_manifest_requests: list[SourceManifestContextRequest] = []
        source_read_requests: list[SourceReadContextRequest] = []
        model_worklist_requests: list[ModelWorklistNextContextRequest] = []
        for item in raw_requests:
            if not isinstance(item, dict) or not isinstance(item.get("kind"), str):
                raise InvestigationError("unsupported context request")
            if item["kind"] == "graph_query":
                graph_request = GraphContextRequest(
                    operation=cls._string(item, "operation"),
                    subject=cls._string(item, "subject"),
                    target=cls._optional_string(item, "target"),
                    max_depth=cls._integer(item, "max_depth"),
                    max_results=cls._integer(item, "max_results"),
                )
                graph_request.validate()
                graph_requests.append(graph_request)
            elif item["kind"] == "semantic_query":
                semantic_request = SemanticContextRequest(
                    index_id=cls._string(item, "index_id"),
                    model=cls._string(item, "model"),
                    text=cls._string(item, "text"),
                    max_results=cls._integer(item, "max_results"),
                )
                semantic_request.validate()
                semantic_requests.append(semantic_request)
            elif item["kind"] == "exact_reference":
                exact_reference = ExactReferenceRequest(
                    kind=cls._string(item, "reference_kind"),
                    identifier=cls._string(item, "id"),
                )
                exact_reference.validate()
                exact_references.append(exact_reference)
            elif item["kind"] == "source_manifest":
                cls._require_fields(item, {"kind", "max_items"}, "source_manifest")
                source_manifest_request = SourceManifestContextRequest(
                    max_items=cls._integer(item, "max_items")
                )
                source_manifest_request.validate()
                source_manifest_requests.append(source_manifest_request)
            elif item["kind"] == "source_read":
                cls._require_fields(
                    item,
                    {"kind", "file_path", "start_offset", "end_offset"},
                    "source_read",
                )
                source_read_request = SourceReadContextRequest(
                    file_path=cls._string(item, "file_path"),
                    start_offset=cls._integer(item, "start_offset"),
                    end_offset=cls._integer(item, "end_offset"),
                )
                source_read_request.validate()
                source_read_requests.append(source_read_request)
            elif item["kind"] == "model_worklist_next":
                cls._require_fields(
                    item, {"kind", "worklist_id", "max_items"}, "model_worklist_next"
                )
                model_worklist_request = ModelWorklistNextContextRequest(
                    worklist_id=cls._string(item, "worklist_id"),
                    max_items=cls._integer(item, "max_items"),
                )
                model_worklist_request.validate()
                model_worklist_requests.append(model_worklist_request)
            else:
                raise InvestigationError("unsupported context request")
        return cls(
            snapshot_id,
            scope_id,
            tuple(graph_requests),
            tuple(semantic_requests),
            tuple(exact_references),
            tuple(source_manifest_requests),
            tuple(source_read_requests),
            tuple(model_worklist_requests),
        )

    @staticmethod
    def _require_fields(value: dict[str, object], expected: set[str], kind: str) -> None:
        if set(value) != expected:
            raise InvestigationError(f"{kind} context request fields are invalid")

    @staticmethod
    def _string(value: dict[str, object], field: str) -> str:
        item = value.get(field)
        if not isinstance(item, str):
            raise InvestigationError(f"context {field} must be a string")
        return item

    @staticmethod
    def _optional_string(value: dict[str, object], field: str) -> str | None:
        item = value.get(field)
        if item is None:
            return None
        if not isinstance(item, str):
            raise InvestigationError(f"context {field} must be a string")
        return item

    @staticmethod
    def _integer(value: dict[str, object], field: str) -> int:
        item = value.get(field)
        if not isinstance(item, int) or isinstance(item, bool):
            raise InvestigationError(f"context {field} must be an integer")
        return item


@dataclass(frozen=True)
class BoundedContextItem:
    kind: str
    canonical_json: str
    content_hash: str
    provider_json: str | None = None


@dataclass(frozen=True)
class BoundedContext:
    snapshot_id: str
    scope_id: str
    items: tuple[BoundedContextItem, ...]
    context_hash: str


class ToolCallBudget:
    """Per-invocation resource budget; adapters never execute these calls."""

    def __init__(self, *, max_completion_rounds: int, max_tool_calls: int) -> None:
        if not 1 <= max_completion_rounds <= 2:
            raise InvestigationError("completion rounds must be between 1 and 2")
        if not 0 <= max_tool_calls <= 4:
            raise InvestigationError("tool calls must be between 0 and 4")
        self._max_completion_rounds = max_completion_rounds
        self._max_tool_calls = max_tool_calls
        self._completion_rounds = 0
        self._tool_calls = 0

    def record_completion(self) -> None:
        if self._completion_rounds >= self._max_completion_rounds:
            raise InvestigationError("provider completion rounds are exhausted")
        self._completion_rounds += 1

    def record_tool_call(self) -> None:
        if self._tool_calls >= self._max_tool_calls:
            raise InvestigationError("provider tool calls are exhausted")
        self._tool_calls += 1


class InvestigationContextAssembler:
    """Build provider-visible context from fixed read-only graph operations."""

    def __init__(
        self,
        graph: SecurityGraph,
        *,
        snapshot_id: str,
        scope_id: str,
        investigation_id: str | None = None,
        embedding_provider: EmbeddingProvider | None = None,
    ) -> None:
        if not snapshot_id.strip() or not scope_id.strip():
            raise InvestigationError("context snapshot and scope must be non-blank")
        self._graph = graph
        self._snapshot_id = snapshot_id
        self._scope_id = scope_id
        self._investigation_id = investigation_id
        self._embedding_provider = embedding_provider

    def build(self, manifest: ContextManifest) -> BoundedContext:
        if (manifest.snapshot_id, manifest.scope_id) != (self._snapshot_id, self._scope_id):
            raise InvestigationError(
                "context manifest snapshot and scope do not match investigation"
            )
        if manifest.semantic_requests and self._embedding_provider is None:
            raise InvestigationError(
                "semantic context execution requires an explicit embedding provider"
            )
        query_service = GraphQueryService(self._graph, self._snapshot_id, self._scope_id)
        graph_items = tuple(
            self._graph_item(query_service, request) for request in manifest.graph_requests
        )
        semantic_items = tuple(
            self._semantic_item(request) for request in manifest.semantic_requests
        )
        reference_items = tuple(
            self._reference_item(request) for request in manifest.exact_references
        )
        source_manifest_items = tuple(
            self._source_manifest_item(request) for request in manifest.source_manifest_requests
        )
        source_read_items = tuple(
            self._source_read_item(request) for request in manifest.source_read_requests
        )
        worklist_items = tuple(
            self._model_worklist_item(request) for request in manifest.model_worklist_requests
        )
        items = (
            graph_items
            + semantic_items
            + reference_items
            + source_manifest_items
            + source_read_items
            + worklist_items
        )
        canonical_items = [item.canonical_json for item in items]
        context_hash = hashlib.sha256(
            json.dumps(canonical_items, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return BoundedContext(
            snapshot_id=self._snapshot_id,
            scope_id=self._scope_id,
            items=items,
            context_hash=context_hash,
        )

    def execute_tool_call(self, call: ToolCallRequest) -> ToolExecutionResult:
        """Execute one provider request through the same fixed context contract."""
        call.validate()
        request = {"kind": call.name, **call.arguments}
        manifest = ContextManifest.from_json(
            {
                "snapshot_id": self._snapshot_id,
                "scope_id": self._scope_id,
                "requests": [request],
            }
        )
        context = self.build(manifest)
        if len(context.items) != 1:
            raise InvestigationError("tool call did not produce one bounded result")
        item = context.items[0]
        return ToolExecutionResult(
            durable_json=item.canonical_json,
            provider_json=item.provider_json or item.canonical_json,
        )

    def _graph_item(
        self, query_service: GraphQueryService, request: GraphContextRequest
    ) -> BoundedContextItem:
        limits = QueryLimits(max_depth=request.max_depth, max_results=request.max_results)
        if request.operation == "paths":
            if request.target is None:
                raise InvestigationError("paths context request requires target")
            result = query_service.paths(request.subject, request.target, limits)
        else:
            method = getattr(query_service, request.operation.replace("-", "_"))
            result = method(request.subject, limits)
        payload = {
            "operation": request.operation,
            "result": asdict(result),
            "snapshot_id": self._snapshot_id,
            "scope_id": self._scope_id,
        }
        canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return BoundedContextItem(
            kind="graph_query",
            canonical_json=canonical_json,
            content_hash=hashlib.sha256(canonical_json.encode("utf-8")).hexdigest(),
        )

    def _semantic_item(self, request: SemanticContextRequest) -> BoundedContextItem:
        if self._embedding_provider is None:
            raise InvestigationError(
                "semantic context execution requires an explicit embedding provider"
            )
        try:
            result = SemanticRetrievalService(self._graph).query(
                index_id=request.index_id,
                snapshot_id=self._snapshot_id,
                scope_id=self._scope_id,
                model=request.model,
                provider=self._embedding_provider,
                text=request.text,
                max_results=request.max_results,
            )
        except SemanticRetrievalError as error:
            raise InvestigationError(str(error)) from error
        canonical_json = json.dumps(result, sort_keys=True, separators=(",", ":"))
        return BoundedContextItem(
            kind="semantic_result",
            canonical_json=canonical_json,
            content_hash=hashlib.sha256(canonical_json.encode("utf-8")).hexdigest(),
        )

    def _source_manifest_item(self, request: SourceManifestContextRequest) -> BoundedContextItem:
        try:
            result = SourceManifestService(
                self._graph,
                snapshot_id=self._snapshot_id,
                scope_id=self._scope_id,
            ).manifest(max_items=request.max_items)
        except SourceAccessError as error:
            raise InvestigationError(str(error)) from error
        result_payload = asdict(result)
        return self._tool_result_item(
            "source_manifest",
            {
                "result": result_payload,
                "result_hash": self._payload_hash(result_payload),
            },
        )

    def _source_read_item(self, request: SourceReadContextRequest) -> BoundedContextItem:
        try:
            result = SourceReadService(
                self._graph,
                snapshot_id=self._snapshot_id,
                scope_id=self._scope_id,
            ).read_range(request.file_path, request.start_offset, request.end_offset)
        except SourceAccessError as error:
            raise InvestigationError(str(error)) from error
        result_payload = asdict(result)
        durable_result = {key: value for key, value in result_payload.items() if key != "text"}
        durable_result["text_hash"] = hashlib.sha256(result.text.encode("utf-8")).hexdigest()
        return self._tool_result_item(
            "source_read",
            {
                "result": durable_result,
                "result_hash": self._payload_hash(result_payload),
            },
            provider_payload={
                "result": result_payload,
                "result_hash": self._payload_hash(result_payload),
            },
        )

    def _model_worklist_item(self, request: ModelWorklistNextContextRequest) -> BoundedContextItem:
        if self._investigation_id is None:
            raise InvestigationError("model worklist context requires an investigation boundary")
        row = self._graph.query(
            """SELECT manifest_hash FROM model_read_worklists
            WHERE id=? AND investigation_id=? AND snapshot_id=? AND scope_id=?""",
            (
                request.worklist_id,
                self._investigation_id,
                self._snapshot_id,
                self._scope_id,
            ),
        )
        if len(row) != 1:
            raise InvestigationError("model worklist is outside investigation boundary")
        try:
            items = ModelReadWorklistService(
                self._graph,
                snapshot_id=self._snapshot_id,
                scope_id=self._scope_id,
            ).next_items(request.worklist_id, request.max_items)
        except ModelReadError as error:
            raise InvestigationError(str(error)) from error
        item_payload = [asdict(item) for item in items]
        return self._tool_result_item(
            "model_worklist_next",
            {
                "worklist_id": request.worklist_id,
                "worklist_manifest_hash": str(row[0][0]),
                "items": item_payload,
                "result_hash": self._payload_hash(item_payload),
            },
        )

    def _tool_result_item(
        self,
        tool: str,
        payload: dict[str, object],
        *,
        provider_payload: dict[str, object] | None = None,
    ) -> BoundedContextItem:
        value = {
            "tool": tool,
            "snapshot_id": self._snapshot_id,
            "scope_id": self._scope_id,
            **payload,
        }
        canonical_json = json.dumps(value, sort_keys=True, separators=(",", ":"))
        provider_json = None
        if provider_payload is not None:
            provider_value = {
                "tool": tool,
                "snapshot_id": self._snapshot_id,
                "scope_id": self._scope_id,
                **provider_payload,
            }
            provider_json = json.dumps(provider_value, sort_keys=True, separators=(",", ":"))
        return BoundedContextItem(
            kind="tool_result",
            canonical_json=canonical_json,
            content_hash=hashlib.sha256(canonical_json.encode("utf-8")).hexdigest(),
            provider_json=provider_json,
        )

    @staticmethod
    def _payload_hash(payload: object) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _reference_item(self, request: ExactReferenceRequest) -> BoundedContextItem:
        statements = {
            "coverage_gap": (
                "SELECT id FROM coverage_gaps WHERE id=? AND snapshot_id=? AND scope_id=?"
            ),
            "security_edge": (
                "SELECT id FROM security_edges WHERE id=? AND snapshot_id=? AND scope_id=?"
            ),
            "security_finding": (
                "SELECT id FROM security_findings WHERE id=? AND snapshot_id=? AND scope_id=?"
            ),
            "semantic_chunk": (
                "SELECT id FROM semantic_chunks WHERE id=? AND snapshot_id=? AND scope_id=?"
            ),
            "evidence": (
                "SELECT evidence.id FROM evidence JOIN security_edges "
                "ON security_edges.id=evidence.edge_id "
                "WHERE evidence.id=? AND security_edges.snapshot_id=? AND security_edges.scope_id=?"
            ),
        }
        if (
            self._graph.scalar(
                statements[request.kind],
                (request.identifier, self._snapshot_id, self._scope_id),
            )
            is None
        ):
            raise InvestigationError("exact reference is outside investigation boundary")
        payload = {
            "id": request.identifier,
            "kind": request.kind,
            "scope_id": self._scope_id,
            "snapshot_id": self._snapshot_id,
        }
        canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return BoundedContextItem(
            kind="exact_reference",
            canonical_json=canonical_json,
            content_hash=hashlib.sha256(canonical_json.encode("utf-8")).hexdigest(),
        )
