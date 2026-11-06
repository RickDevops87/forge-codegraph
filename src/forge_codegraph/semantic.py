"""Local semantic retrieval contracts and embedding-provider boundaries."""

from __future__ import annotations

import hashlib
import json
import math
import re
import resource
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from forge_codegraph.db import SecurityGraph, stable_id


class SemanticRetrievalError(ValueError):
    """A semantic retrieval input or persisted identity is incoherent."""


class CorpusKind(StrEnum):
    SOURCE = "source"
    EVIDENCE = "evidence"


@dataclass(frozen=True)
class ChunkConfig:
    """Versioned deterministic character chunking configuration."""

    max_characters: int = 1_200
    overlap_characters: int = 200
    version: str = "solidity-character-v1"

    def validate(self) -> None:
        if not 32 <= self.max_characters <= 8_000:
            raise SemanticRetrievalError("max_characters must be between 32 and 8000")
        if not 0 <= self.overlap_characters < self.max_characters:
            raise SemanticRetrievalError(
                "overlap_characters must be non-negative and smaller than max"
            )
        if not self.version.strip():
            raise SemanticRetrievalError("chunk configuration version must be non-blank")

    @property
    def fingerprint(self) -> str:
        self.validate()
        return _fingerprint(
            {
                "max_characters": self.max_characters,
                "overlap_characters": self.overlap_characters,
                "version": self.version,
            }
        )


DEFAULT_CHUNK_CONFIG = ChunkConfig()
DEFAULT_OLLAMA_EMBEDDING_BATCH_SIZE = 8


@dataclass(frozen=True)
class EmbeddingModelIdentity:
    """The complete immutable identity of one embedding configuration."""

    provider: str
    requested_model: str
    resolved_model: str
    dimension: int
    normalization: str

    def validate(self) -> None:
        if not self.provider.strip() or not self.requested_model.strip():
            raise SemanticRetrievalError("embedding provider and requested model must be non-blank")
        if not self.resolved_model.strip():
            raise SemanticRetrievalError("embedding model must expose a resolved identity")
        if self.dimension <= 0:
            raise SemanticRetrievalError("embedding dimension must be positive")
        if self.normalization != "l2-unit-v1":
            raise SemanticRetrievalError("unsupported embedding normalization semantics")


@dataclass(frozen=True)
class EmbeddingBatch:
    """A validated, normalized set of vectors from one exact model identity."""

    model: EmbeddingModelIdentity
    vectors: tuple[tuple[float, ...], ...]


class EmbeddingProvider(Protocol):
    """Local embedding boundary used by semantic index construction and queries."""

    def embed(self, texts: tuple[str, ...], requested_model: str) -> EmbeddingBatch: ...


@dataclass(frozen=True)
class _Chunk:
    id: str
    ordinal: int
    corpus_kind: CorpusKind
    snapshot_id: str
    scope_id: str
    content: str
    content_hash: str
    repository_id: str | None = None
    source_file_path: str | None = None
    source_file_hash: str | None = None
    start_offset: int | None = None
    end_offset: int | None = None
    start_line: int | None = None
    end_line: int | None = None
    evidence_id: str | None = None
    edge_id: str | None = None
    evidence_source: str | None = None
    evidence_file_path: str | None = None
    evidence_line: int | None = None
    evidence_column: int | None = None
    evidence_detail_hash: str | None = None


class DeterministicEmbeddingProvider:
    """Offline test provider with repeatable, normalized token-hash vectors."""

    def __init__(self, *, dimension: int = 32, version: str = "deterministic-v1") -> None:
        if dimension <= 0:
            raise ValueError("dimension must be positive")
        if not version.strip():
            raise ValueError("version must be non-blank")
        self._dimension = dimension
        self._version = version

    def embed(self, texts: tuple[str, ...], requested_model: str) -> EmbeddingBatch:
        model = EmbeddingModelIdentity(
            provider="deterministic",
            requested_model=requested_model,
            resolved_model=self._version,
            dimension=self._dimension,
            normalization="l2-unit-v1",
        )
        model.validate()
        return EmbeddingBatch(model=model, vectors=tuple(self._vector(text) for text in texts))

    def _vector(self, text: str) -> tuple[float, ...]:
        values = [0.0] * self._dimension
        for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]*|\d+", text.lower()):
            digest = hashlib.sha256(token.encode()).digest()
            values[int.from_bytes(digest[:4], "big") % self._dimension] += (
                1.0 if digest[4] % 2 else -1.0
            )
        if not any(values):
            values[0] = 1.0
        return _normalize(tuple(values))


class OllamaEmbeddingProvider:
    """Production provider constrained to a loopback Ollama daemon."""

    def __init__(
        self,
        endpoint: str = "http://127.0.0.1:11434",
        request_timeout_seconds: float = 120.0,
        max_batch_size: int = DEFAULT_OLLAMA_EMBEDDING_BATCH_SIZE,
    ) -> None:
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
            raise SemanticRetrievalError("Ollama endpoint must be a loopback HTTP address")
        if not math.isfinite(request_timeout_seconds) or request_timeout_seconds <= 0:
            raise SemanticRetrievalError("Ollama request timeout must be positive and finite")
        if isinstance(max_batch_size, bool) or not 1 <= max_batch_size <= 512:
            raise SemanticRetrievalError("Ollama embedding batch size must be between 1 and 512")
        self._endpoint = endpoint.rstrip("/")
        self._request_timeout_seconds = request_timeout_seconds
        self._max_batch_size = max_batch_size

    def embed(self, texts: tuple[str, ...], requested_model: str) -> EmbeddingBatch:
        if not requested_model.strip():
            raise SemanticRetrievalError("embedding model must be non-blank")
        resolved_model = self._resolved_model(requested_model)
        vectors: list[tuple[float, ...]] = []
        for start in range(0, len(texts), self._max_batch_size):
            batch_texts = texts[start : start + self._max_batch_size]
            response = self._request(
                "/api/embed", {"model": requested_model, "input": list(batch_texts)}
            )
            raw_vectors = response.get("embeddings")
            if not isinstance(raw_vectors, list) or len(raw_vectors) != len(batch_texts):
                raise SemanticRetrievalError("Ollama returned an invalid embedding batch")
            for raw in raw_vectors:
                if not isinstance(raw, list) or not raw:
                    raise SemanticRetrievalError("Ollama returned an invalid embedding vector")
                try:
                    vector = tuple(float(value) for value in raw)
                except (TypeError, ValueError) as error:
                    raise SemanticRetrievalError(
                        "Ollama returned an invalid embedding vector"
                    ) from error
                vectors.append(_normalize(vector))
        dimension = len(vectors[0]) if vectors else 0
        if any(len(vector) != dimension for vector in vectors):
            raise SemanticRetrievalError("Ollama returned inconsistent embedding dimensions")
        model = EmbeddingModelIdentity(
            provider="ollama",
            requested_model=requested_model,
            resolved_model=resolved_model,
            dimension=dimension,
            normalization="l2-unit-v1",
        )
        model.validate()
        return EmbeddingBatch(model=model, vectors=tuple(vectors))

    def _resolved_model(self, requested_model: str) -> str:
        response = self._request("/api/tags", None)
        models = response.get("models")
        if not isinstance(models, list):
            raise SemanticRetrievalError("Ollama did not expose model metadata")
        for item in models:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            digest = item.get("digest")
            if (
                name in {requested_model, f"{requested_model}:latest"}
                and isinstance(digest, str)
                and digest.strip()
            ):
                return digest
        raise SemanticRetrievalError("Ollama did not expose an immutable model identity")

    def _request(self, path: str, payload: dict[str, object] | None) -> dict[str, object]:
        request = urllib.request.Request(
            f"{self._endpoint}{path}",
            data=None if payload is None else json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="GET" if payload is None else "POST",
        )
        try:
            with urllib.request.urlopen(  # noqa: S310
                request, timeout=self._request_timeout_seconds
            ) as response:
                raw = json.loads(response.read().decode("utf-8"))
        except (OSError, urllib.error.URLError, json.JSONDecodeError) as error:
            raise SemanticRetrievalError(f"local Ollama request failed: {error}") from error
        if not isinstance(raw, dict):
            raise SemanticRetrievalError("local Ollama returned a non-object response")
        return raw


def _normalize(vector: tuple[float, ...]) -> tuple[float, ...]:
    if not vector or not all(math.isfinite(value) for value in vector):
        raise SemanticRetrievalError("embedding provider returned a non-finite vector")
    magnitude = math.sqrt(sum(value * value for value in vector))
    if magnitude == 0:
        raise SemanticRetrievalError("embedding provider returned a zero vector")
    return tuple(value / magnitude for value in vector)


def _fingerprint(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()


def _content_hash(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


class SemanticRetrievalService:
    """Build immutable, provenance-bound local semantic index material."""

    def __init__(self, graph: SecurityGraph) -> None:
        self._graph = graph

    def build(
        self,
        *,
        snapshot_id: str,
        scope_id: str,
        model: str,
        provider: EmbeddingProvider,
        chunk_config: ChunkConfig = DEFAULT_CHUNK_CONFIG,
        corpus_kinds: tuple[CorpusKind, ...] = (CorpusKind.SOURCE, CorpusKind.EVIDENCE),
    ) -> dict[str, object]:
        chunk_config.validate()
        corpora = self._canonical_corpora(corpus_kinds)
        chunks, source_manifest_hash = self._current_chunks(
            snapshot_id, scope_id, chunk_config, corpora
        )
        if not chunks:
            raise SemanticRetrievalError("semantic corpus has no indexable records")
        batch = provider.embed(tuple(chunk.content for chunk in chunks), model)
        vectors = self._validated_vectors(batch, expected_count=len(chunks))
        corpus_fingerprint = _fingerprint(
            [
                {
                    "id": chunk.id,
                    "kind": chunk.corpus_kind.value,
                    "content_hash": chunk.content_hash,
                    "source_file_hash": chunk.source_file_hash,
                    "evidence_detail_hash": chunk.evidence_detail_hash,
                }
                for chunk in chunks
            ]
        )
        model_fingerprint = _fingerprint(
            {
                "provider": batch.model.provider,
                "requested_model": batch.model.requested_model,
                "resolved_model": batch.model.resolved_model,
                "dimension": batch.model.dimension,
                "normalization": batch.model.normalization,
            }
        )
        index_id = stable_id(
            "semantic-index",
            snapshot_id,
            scope_id,
            corpus_fingerprint,
            chunk_config.fingerprint,
            model_fingerprint,
        )
        existing = self._graph.query("SELECT state FROM semantic_indexes WHERE id=?", (index_id,))
        if existing:
            if str(existing[0][0]) != "ready":
                raise SemanticRetrievalError("existing semantic index is not coherently ready")
            return self._build_result(
                index_id,
                snapshot_id,
                scope_id,
                corpus_fingerprint,
                chunk_config,
                batch.model,
                chunks,
            )

        with self._graph.immediate_transaction():
            self._graph.execute(
                """
                INSERT INTO semantic_indexes(
                  id, snapshot_id, scope_id, corpus_kinds_json, corpus_fingerprint,
                  chunk_config_json, chunk_config_fingerprint, model_identity_json,
                  model_fingerprint, source_manifest_hash, state
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    index_id,
                    snapshot_id,
                    scope_id,
                    json.dumps([kind.value for kind in corpora]),
                    corpus_fingerprint,
                    json.dumps(
                        {
                            "max_characters": chunk_config.max_characters,
                            "overlap_characters": chunk_config.overlap_characters,
                            "version": chunk_config.version,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    chunk_config.fingerprint,
                    json.dumps(
                        {
                            "provider": batch.model.provider,
                            "requested_model": batch.model.requested_model,
                            "resolved_model": batch.model.resolved_model,
                            "dimension": batch.model.dimension,
                            "normalization": batch.model.normalization,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    model_fingerprint,
                    source_manifest_hash,
                    "ready",
                ),
            )
            for chunk, vector in zip(chunks, vectors, strict=True):
                self._graph.execute(
                    """
                    INSERT INTO semantic_chunks(
                      id, index_id, ordinal, corpus_kind, snapshot_id, scope_id, repository_id,
                      source_file_path, source_file_hash, start_offset, end_offset,
                      start_line, end_line, evidence_id, edge_id, evidence_source,
                      evidence_file_path, evidence_line, evidence_column, content_hash,
                      evidence_detail_hash, content
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        chunk.id,
                        index_id,
                        chunk.ordinal,
                        chunk.corpus_kind.value,
                        chunk.snapshot_id,
                        chunk.scope_id,
                        chunk.repository_id,
                        chunk.source_file_path,
                        chunk.source_file_hash,
                        chunk.start_offset,
                        chunk.end_offset,
                        chunk.start_line,
                        chunk.end_line,
                        chunk.evidence_id,
                        chunk.edge_id,
                        chunk.evidence_source,
                        chunk.evidence_file_path,
                        chunk.evidence_line,
                        chunk.evidence_column,
                        chunk.content_hash,
                        chunk.evidence_detail_hash,
                        chunk.content,
                    ),
                )
                self._graph.execute(
                    """
                    INSERT INTO semantic_embeddings(
                      index_id, chunk_id, model_fingerprint, dimension, normalized_vector_json
                    ) VALUES(?,?,?,?,?)
                    """,
                    (
                        index_id,
                        chunk.id,
                        model_fingerprint,
                        batch.model.dimension,
                        json.dumps(vector, separators=(",", ":"), allow_nan=False),
                    ),
                )
        return self._build_result(
            index_id,
            snapshot_id,
            scope_id,
            corpus_fingerprint,
            chunk_config,
            batch.model,
            chunks,
        )

    def status(
        self,
        *,
        index_id: str,
        snapshot_id: str,
        scope_id: str,
        model: str,
        provider: EmbeddingProvider,
    ) -> dict[str, object]:
        """Derive whether one explicit index is still coherent and queryable."""
        record = self._index_record(index_id, snapshot_id, scope_id)
        if str(record["state"]) != "ready":
            return self._status_result(record, "stale", "persisted index state is not ready")
        config = self._config_from_record(record)
        corpora = self._corpora_from_record(record)
        try:
            chunks, manifest = self._current_chunks(snapshot_id, scope_id, config, corpora)
        except SemanticRetrievalError as error:
            return self._status_result(record, "stale", str(error))
        corpus_fingerprint = self._corpus_fingerprint(chunks)
        stored_model = self._model_from_record(record)
        if model != stored_model.requested_model:
            return self._status_result(record, "invalid", "requested model does not match index")
        try:
            probe = provider.embed(("semantic retrieval identity probe",), model)
            self._validated_vectors(probe, expected_count=1)
        except SemanticRetrievalError as error:
            return self._status_result(record, "invalid", str(error))
        if self._model_fingerprint(probe.model) != str(record["model_fingerprint"]):
            return self._status_result(
                record, "invalid", "embedding model identity or dimension mismatch"
            )
        if (
            corpus_fingerprint != str(record["corpus_fingerprint"])
            or manifest != str(record["source_manifest_hash"])
            or len(chunks) != self._chunk_count(index_id)
            or not self._stored_vectors_are_valid(index_id, probe.model)
        ):
            return self._status_result(record, "stale", "stored corpus or vectors are incoherent")
        return self._status_result(record, "ready", None)

    def query(
        self,
        *,
        index_id: str,
        snapshot_id: str,
        scope_id: str,
        model: str,
        provider: EmbeddingProvider,
        text: str,
        max_results: int = 10,
    ) -> dict[str, object]:
        """Return bounded similarity candidates with exact stored provenance."""
        if not text.strip():
            raise SemanticRetrievalError("query text must be non-blank")
        if not 1 <= max_results <= 100:
            raise SemanticRetrievalError("max_results must be between 1 and 100")
        status = self.status(
            index_id=index_id,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            model=model,
            provider=provider,
        )
        if status["state"] != "ready":
            raise SemanticRetrievalError(
                f"semantic index is {status['state']}: {status.get('reason', '')}"
            )
        query_batch = provider.embed((text,), model)
        vectors = self._validated_vectors(query_batch, expected_count=1)
        if self._model_fingerprint(query_batch.model) != str(status["model_fingerprint"]):
            raise SemanticRetrievalError("embedding model identity or dimension mismatch")
        rows = self._graph.query(
            """
            SELECT chunk.id, chunk.corpus_kind, chunk.snapshot_id, chunk.scope_id,
                   chunk.source_file_path, chunk.source_file_hash, chunk.start_offset,
                   chunk.end_offset, chunk.start_line, chunk.end_line, chunk.evidence_id,
                   chunk.edge_id, chunk.evidence_source, chunk.evidence_file_path,
                   chunk.evidence_line, chunk.evidence_column, chunk.evidence_detail_hash,
                   embedding.dimension, embedding.normalized_vector_json
            FROM semantic_chunks AS chunk
            JOIN semantic_embeddings AS embedding
              ON embedding.index_id=chunk.index_id AND embedding.chunk_id=chunk.id
            WHERE chunk.index_id=?
            ORDER BY chunk.ordinal
            LIMIT 10001
            """,
            (index_id,),
        )
        candidate_truncated = len(rows) > 10_000
        scored: list[tuple[float, tuple[object, ...]]] = []
        for row in rows[:10_000]:
            stored = self._stored_vector(str(row[18]), int(row[17]), query_batch.model.dimension)
            score = math.fsum(left * right for left, right in zip(vectors[0], stored, strict=True))
            scored.append((score, row))
        scored.sort(key=lambda item: (-item[0], str(item[1][0])))
        result_rows = scored[:max_results]
        return {
            "index_id": index_id,
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            "state": "ready",
            "corpus_fingerprint": status["corpus_fingerprint"],
            "model": status["model"],
            "model_fingerprint": status["model_fingerprint"],
            "results": [self._result(score, row) for score, row in result_rows],
            "truncated": candidate_truncated or len(scored) > max_results,
            "retrieval_only": True,
        }

    def benchmark(
        self,
        *,
        index_id: str,
        snapshot_id: str,
        scope_id: str,
        model: str,
        provider: EmbeddingProvider,
        questions_path: Path,
        max_results: int = 10,
    ) -> dict[str, object]:
        """Measure attributable retrieval recall and local resource use only."""
        try:
            raw = json.loads(questions_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise SemanticRetrievalError("semantic benchmark questions are unreadable") from error
        questions = raw.get("questions") if isinstance(raw, dict) else None
        if not isinstance(questions, list) or not questions:
            raise SemanticRetrievalError("semantic benchmark requires non-empty questions")
        started = time.perf_counter()
        cpu_started = time.process_time()
        results: list[dict[str, object]] = []
        hits = 0
        for question in questions:
            if not isinstance(question, dict):
                raise SemanticRetrievalError("semantic benchmark question is invalid")
            question_id = question.get("id")
            text = question.get("text")
            expected = question.get("expected")
            if (
                not isinstance(question_id, str)
                or not isinstance(text, str)
                or not isinstance(expected, list)
            ):
                raise SemanticRetrievalError("semantic benchmark question is invalid")
            question_started = time.perf_counter()
            retrieved = self.query(
                index_id=index_id,
                snapshot_id=snapshot_id,
                scope_id=scope_id,
                model=model,
                provider=provider,
                text=text,
                max_results=max_results,
            )
            candidates = retrieved["results"]
            if not isinstance(candidates, list):
                raise SemanticRetrievalError("semantic query returned invalid benchmark results")
            hit = any(
                self._expected_reference_matches(candidate, reference)
                for candidate in candidates
                for reference in expected
                if isinstance(candidate, dict) and isinstance(reference, dict)
            )
            hits += int(hit)
            results.append(
                {
                    "id": question_id,
                    "hit": hit,
                    "latency_ms": (time.perf_counter() - question_started) * 1_000,
                }
            )
        status = self.status(
            index_id=index_id,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            model=model,
            provider=provider,
        )
        usage = resource.getrusage(resource.RUSAGE_SELF)
        return {
            "index_id": index_id,
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            "model": status["model"],
            "model_fingerprint": status["model_fingerprint"],
            "corpus_fingerprint": status["corpus_fingerprint"],
            "recall_at_k": hits / len(questions),
            "latency_ms": (time.perf_counter() - started) * 1_000,
            "cpu_seconds": time.process_time() - cpu_started,
            "max_rss_kib": usage.ru_maxrss,
            "questions": results,
            "retrieval_only": True,
        }

    def _index_record(self, index_id: str, snapshot_id: str, scope_id: str) -> dict[str, object]:
        rows = self._graph.query(
            """
            SELECT id, snapshot_id, scope_id, corpus_kinds_json, corpus_fingerprint,
                   chunk_config_json, chunk_config_fingerprint, model_identity_json,
                   model_fingerprint, source_manifest_hash, state
            FROM semantic_indexes WHERE id=?
            """,
            (index_id,),
        )
        if not rows:
            raise SemanticRetrievalError("semantic index does not exist")
        keys = (
            "id",
            "snapshot_id",
            "scope_id",
            "corpus_kinds_json",
            "corpus_fingerprint",
            "chunk_config_json",
            "chunk_config_fingerprint",
            "model_identity_json",
            "model_fingerprint",
            "source_manifest_hash",
            "state",
        )
        record = dict(zip(keys, rows[0], strict=True))
        if record["snapshot_id"] != snapshot_id or record["scope_id"] != scope_id:
            raise SemanticRetrievalError(
                "semantic index does not match supplied snapshot and scope"
            )
        return record

    def _config_from_record(self, record: dict[str, object]) -> ChunkConfig:
        raw = json.loads(str(record["chunk_config_json"]))
        if not isinstance(raw, dict):
            raise SemanticRetrievalError("stored chunk configuration is invalid")
        config = ChunkConfig(
            max_characters=int(raw["max_characters"]),
            overlap_characters=int(raw["overlap_characters"]),
            version=str(raw["version"]),
        )
        if config.fingerprint != record["chunk_config_fingerprint"]:
            raise SemanticRetrievalError("stored chunk configuration fingerprint is invalid")
        return config

    def _corpora_from_record(self, record: dict[str, object]) -> tuple[CorpusKind, ...]:
        raw = json.loads(str(record["corpus_kinds_json"]))
        if not isinstance(raw, list):
            raise SemanticRetrievalError("stored corpus kinds are invalid")
        return self._canonical_corpora(tuple(CorpusKind(str(item)) for item in raw))

    def _model_from_record(self, record: dict[str, object]) -> EmbeddingModelIdentity:
        raw = json.loads(str(record["model_identity_json"]))
        if not isinstance(raw, dict):
            raise SemanticRetrievalError("stored embedding model identity is invalid")
        model = EmbeddingModelIdentity(
            provider=str(raw["provider"]),
            requested_model=str(raw["requested_model"]),
            resolved_model=str(raw["resolved_model"]),
            dimension=int(raw["dimension"]),
            normalization=str(raw["normalization"]),
        )
        model.validate()
        if self._model_fingerprint(model) != record["model_fingerprint"]:
            raise SemanticRetrievalError("stored embedding model fingerprint is invalid")
        return model

    def _chunk_count(self, index_id: str) -> int:
        return int(
            self._graph.scalar("SELECT COUNT(*) FROM semantic_chunks WHERE index_id=?", (index_id,))
        )

    def _stored_vectors_are_valid(self, index_id: str, model: EmbeddingModelIdentity) -> bool:
        rows = self._graph.query(
            """
            SELECT dimension, normalized_vector_json FROM semantic_embeddings
            WHERE index_id=? ORDER BY chunk_id
            """,
            (index_id,),
        )
        try:
            return bool(rows) and all(
                self._stored_vector(str(vector), int(dimension), model.dimension)
                for dimension, vector in rows
            )
        except SemanticRetrievalError:
            return False

    def _stored_vector(
        self, encoded: str, stored_dimension: int, expected_dimension: int
    ) -> tuple[float, ...]:
        try:
            raw = json.loads(encoded)
        except json.JSONDecodeError as error:
            raise SemanticRetrievalError("stored semantic vector is not valid JSON") from error
        if not isinstance(raw, list) or stored_dimension != expected_dimension:
            raise SemanticRetrievalError("stored semantic vector dimension is incoherent")
        try:
            vector = tuple(float(value) for value in raw)
        except (TypeError, ValueError) as error:
            raise SemanticRetrievalError("stored semantic vector is invalid") from error
        if len(vector) != expected_dimension:
            raise SemanticRetrievalError("stored semantic vector dimension is incoherent")
        normalized = _normalize(vector)
        if not all(
            math.isclose(left, right, abs_tol=1e-9)
            for left, right in zip(vector, normalized, strict=True)
        ):
            raise SemanticRetrievalError("stored semantic vector is not normalized")
        return vector

    def _status_result(
        self, record: dict[str, object], state: str, reason: str | None
    ) -> dict[str, object]:
        model = self._model_from_record(record)
        result: dict[str, object] = {
            "index_id": record["id"],
            "snapshot_id": record["snapshot_id"],
            "scope_id": record["scope_id"],
            "state": state,
            "corpus_fingerprint": record["corpus_fingerprint"],
            "model": {
                "provider": model.provider,
                "requested_model": model.requested_model,
                "resolved_model": model.resolved_model,
                "dimension": model.dimension,
                "normalization": model.normalization,
            },
            "model_fingerprint": record["model_fingerprint"],
            "retrieval_only": True,
        }
        if reason is not None:
            result["reason"] = reason
        return result

    def _corpus_fingerprint(self, chunks: tuple[_Chunk, ...]) -> str:
        return _fingerprint(
            [
                {
                    "id": chunk.id,
                    "kind": chunk.corpus_kind.value,
                    "content_hash": chunk.content_hash,
                    "source_file_hash": chunk.source_file_hash,
                    "evidence_detail_hash": chunk.evidence_detail_hash,
                }
                for chunk in chunks
            ]
        )

    def _model_fingerprint(self, model: EmbeddingModelIdentity) -> str:
        model.validate()
        return _fingerprint(
            {
                "provider": model.provider,
                "requested_model": model.requested_model,
                "resolved_model": model.resolved_model,
                "dimension": model.dimension,
                "normalization": model.normalization,
            }
        )

    def _result(self, score: float, row: tuple[object, ...]) -> dict[str, object]:
        (
            chunk_id,
            corpus_kind,
            chunk_snapshot_id,
            chunk_scope_id,
            source_file_path,
            source_file_hash,
            start_offset,
            end_offset,
            start_line,
            end_line,
            evidence_id,
            edge_id,
            evidence_source,
            evidence_file_path,
            evidence_line,
            evidence_column,
            evidence_detail_hash,
            _,
            _,
        ) = row
        return {
            "chunk_id": str(chunk_id),
            "corpus_kind": str(corpus_kind),
            "snapshot_id": str(chunk_snapshot_id),
            "scope_id": str(chunk_scope_id),
            "similarity": score,
            "source": (
                {
                    "file_path": str(source_file_path),
                    "file_hash": str(source_file_hash),
                    "start_offset": self._required_int(start_offset, "source start offset"),
                    "end_offset": self._required_int(end_offset, "source end offset"),
                    "start_line": self._required_int(start_line, "source start line"),
                    "end_line": self._required_int(end_line, "source end line"),
                }
                if source_file_path is not None
                else None
            ),
            "evidence": (
                {
                    "evidence_id": str(evidence_id),
                    "edge_id": str(edge_id),
                    "source": str(evidence_source),
                    "file_path": str(evidence_file_path),
                    "line": (
                        None
                        if evidence_line is None
                        else self._required_int(evidence_line, "evidence line")
                    ),
                    "column": (
                        None
                        if evidence_column is None
                        else self._required_int(evidence_column, "evidence column")
                    ),
                    "detail_hash": str(evidence_detail_hash),
                }
                if evidence_id is not None
                else None
            ),
        }

    def _expected_reference_matches(
        self, candidate: dict[str, object], reference: dict[str, object]
    ) -> bool:
        source = candidate.get("source")
        if isinstance(source, dict) and reference.get("source_file_path") == source.get(
            "file_path"
        ):
            start_line = reference.get("start_line")
            end_line = reference.get("end_line")
            if start_line is not None and not isinstance(start_line, int):
                return False
            if end_line is not None and not isinstance(end_line, int):
                return False
            candidate_start = source.get("start_line")
            candidate_end = source.get("end_line")
            if start_line is None and end_line is None:
                return True
            if not isinstance(candidate_start, int) or not isinstance(candidate_end, int):
                return False
            candidate_start_line = int(candidate_start)
            candidate_end_line = int(candidate_end)
            if start_line is not None and not (
                candidate_start_line <= start_line <= candidate_end_line
            ):
                return False
            return end_line is None or candidate_start_line <= end_line <= candidate_end_line
        evidence = candidate.get("evidence")
        return isinstance(evidence, dict) and reference.get("evidence_id") == evidence.get(
            "evidence_id"
        )

    def _required_int(self, value: object, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise SemanticRetrievalError(f"stored {field} is invalid")
        return value

    def _current_chunks(
        self,
        snapshot_id: str,
        scope_id: str,
        chunk_config: ChunkConfig,
        corpus_kinds: tuple[CorpusKind, ...],
    ) -> tuple[tuple[_Chunk, ...], str]:
        boundary = self._graph.query(
            """
            SELECT snapshot.source_root, snapshot.source_manifest_hash, scope.snapshot_id
            FROM source_snapshots AS snapshot
            JOIN scopes AS scope ON scope.id=?
            WHERE snapshot.id=?
            """,
            (scope_id, snapshot_id),
        )
        if not boundary or str(boundary[0][2]) != snapshot_id:
            raise SemanticRetrievalError("semantic snapshot and scope boundary is invalid")
        source_root, source_manifest_hash, _ = boundary[0]
        chunks: list[_Chunk] = []
        if CorpusKind.SOURCE in corpus_kinds:
            chunks.extend(
                self._source_chunks(snapshot_id, scope_id, Path(str(source_root)), chunk_config)
            )
        if CorpusKind.EVIDENCE in corpus_kinds:
            chunks.extend(self._evidence_chunks(snapshot_id, scope_id))
        ordered = sorted(
            chunks,
            key=lambda item: (
                item.corpus_kind.value,
                item.source_file_path or "",
                item.start_offset if item.start_offset is not None else -1,
                item.evidence_id or "",
                item.id,
            ),
        )
        return (
            tuple(
                _Chunk(**{**chunk.__dict__, "ordinal": ordinal})
                for ordinal, chunk in enumerate(ordered)
            ),
            str(source_manifest_hash),
        )

    def _source_chunks(
        self,
        snapshot_id: str,
        scope_id: str,
        source_root: Path,
        config: ChunkConfig,
    ) -> list[_Chunk]:
        root = source_root.resolve()
        records = self._graph.query(
            """
            SELECT file_path, content_hash FROM snapshot_files
            WHERE snapshot_id=? AND in_scope=1 AND file_path GLOB '*.sol'
            ORDER BY file_path
            """,
            (snapshot_id,),
        )
        chunks: list[_Chunk] = []
        for file_path, expected_hash in records:
            relative = Path(str(file_path))
            if relative.is_absolute() or ".." in relative.parts:
                raise SemanticRetrievalError("snapshot file path escapes source root")
            path = (root / relative).resolve()
            if not path.is_relative_to(root):
                raise SemanticRetrievalError("snapshot file path escapes source root")
            try:
                raw = path.read_bytes()
                content = raw.decode("utf-8")
            except OSError as error:
                raise SemanticRetrievalError(
                    f"snapshot source file is unavailable: {file_path}"
                ) from error
            except UnicodeDecodeError as error:
                raise SemanticRetrievalError(
                    f"snapshot source file is not UTF-8: {file_path}"
                ) from error
            actual_hash = hashlib.sha256(raw).hexdigest()
            if actual_hash != str(expected_hash):
                raise SemanticRetrievalError(f"snapshot source content hash mismatch: {file_path}")
            start = 0
            while start < len(content):
                end = min(len(content), start + config.max_characters)
                text = content[start:end]
                start_line = content.count("\n", 0, start) + 1
                end_line = content.count("\n", 0, end) + 1
                digest = _content_hash(text)
                chunks.append(
                    _Chunk(
                        id=stable_id(
                            "semantic-source-chunk", snapshot_id, file_path, actual_hash, start, end
                        ),
                        ordinal=0,
                        corpus_kind=CorpusKind.SOURCE,
                        snapshot_id=snapshot_id,
                        scope_id=scope_id,
                        content=text,
                        content_hash=digest,
                        source_file_path=str(file_path),
                        source_file_hash=actual_hash,
                        start_offset=start,
                        end_offset=end,
                        start_line=start_line,
                        end_line=end_line,
                    )
                )
                if end == len(content):
                    break
                start = end - config.overlap_characters
        return chunks

    def _evidence_chunks(self, snapshot_id: str, scope_id: str) -> list[_Chunk]:
        rows = self._graph.query(
            """
            SELECT evidence.id, evidence.edge_id, evidence.source, evidence.file_path,
                   evidence.line, evidence.column_no, evidence.detail_json,
                   edge.repository_id, edge.snapshot_id, edge.scope_id
            FROM evidence
            JOIN security_edges AS edge ON edge.id=evidence.edge_id
            WHERE edge.snapshot_id=? AND edge.scope_id=?
            ORDER BY evidence.id
            """,
            (snapshot_id, scope_id),
        )
        chunks: list[_Chunk] = []
        for row in rows:
            (
                evidence_id,
                edge_id,
                evidence_source,
                file_path,
                line,
                column,
                detail_json,
                repository_id,
                edge_snapshot_id,
                edge_scope_id,
            ) = row
            if str(edge_snapshot_id) != snapshot_id or str(edge_scope_id) != scope_id:
                raise SemanticRetrievalError("evidence is outside the semantic boundary")
            try:
                detail = json.dumps(
                    json.loads(str(detail_json)), sort_keys=True, separators=(",", ":")
                )
            except json.JSONDecodeError as error:
                raise SemanticRetrievalError(
                    f"evidence detail is not valid JSON: {evidence_id}"
                ) from error
            text = "\n".join(
                (
                    f"evidence_id: {evidence_id}",
                    f"edge_id: {edge_id}",
                    f"source: {evidence_source}",
                    f"file: {file_path}",
                    f"line: {line}",
                    f"column: {column}",
                    f"detail: {detail}",
                )
            )
            detail_hash = _content_hash(detail)
            chunks.append(
                _Chunk(
                    id=stable_id("semantic-evidence-chunk", snapshot_id, evidence_id, detail_hash),
                    ordinal=0,
                    corpus_kind=CorpusKind.EVIDENCE,
                    snapshot_id=snapshot_id,
                    scope_id=scope_id,
                    repository_id=str(repository_id),
                    content=text,
                    content_hash=_content_hash(text),
                    evidence_id=str(evidence_id),
                    edge_id=str(edge_id),
                    evidence_source=str(evidence_source),
                    evidence_file_path=str(file_path),
                    evidence_line=None if line is None else int(line),
                    evidence_column=None if column is None else int(column),
                    evidence_detail_hash=detail_hash,
                )
            )
        return chunks

    def _canonical_corpora(self, corpus_kinds: tuple[CorpusKind, ...]) -> tuple[CorpusKind, ...]:
        if not corpus_kinds:
            raise SemanticRetrievalError("at least one corpus kind is required")
        canonical = tuple(sorted(set(corpus_kinds), key=lambda item: item.value))
        if len(canonical) != len(corpus_kinds):
            raise SemanticRetrievalError("corpus kinds must not repeat")
        return canonical

    def _validated_vectors(
        self, batch: EmbeddingBatch, *, expected_count: int
    ) -> tuple[tuple[float, ...], ...]:
        batch.model.validate()
        if len(batch.vectors) != expected_count:
            raise SemanticRetrievalError("embedding provider returned the wrong vector count")
        vectors = tuple(_normalize(vector) for vector in batch.vectors)
        if any(len(vector) != batch.model.dimension for vector in vectors):
            raise SemanticRetrievalError("embedding provider returned a dimension mismatch")
        return vectors

    def _build_result(
        self,
        index_id: str,
        snapshot_id: str,
        scope_id: str,
        corpus_fingerprint: str,
        chunk_config: ChunkConfig,
        model: EmbeddingModelIdentity,
        chunks: tuple[_Chunk, ...],
    ) -> dict[str, object]:
        return {
            "index_id": index_id,
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            "state": "ready",
            "corpus_fingerprint": corpus_fingerprint,
            "chunk_config": {
                "max_characters": chunk_config.max_characters,
                "overlap_characters": chunk_config.overlap_characters,
                "version": chunk_config.version,
            },
            "model": {
                "provider": model.provider,
                "requested_model": model.requested_model,
                "resolved_model": model.resolved_model,
                "dimension": model.dimension,
                "normalization": model.normalization,
            },
            "chunk_ids": [chunk.id for chunk in chunks],
            "retrieval_only": True,
        }
