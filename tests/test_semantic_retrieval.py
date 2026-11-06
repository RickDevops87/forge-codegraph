from __future__ import annotations

import hashlib
import math
from pathlib import Path

import pytest

from forge_codegraph.db import SecurityGraph
from forge_codegraph.semantic import (
    ChunkConfig,
    CorpusKind,
    DeterministicEmbeddingProvider,
    EmbeddingModelIdentity,
    OllamaEmbeddingProvider,
    SemanticRetrievalError,
    SemanticRetrievalService,
)
from forge_codegraph.service import ForgeCodeGraph


def test_deterministic_provider_returns_repeatable_unit_vectors() -> None:
    provider = DeterministicEmbeddingProvider(dimension=8)

    first = provider.embed(("withdraw funds",), "offline-test-v1")
    second = provider.embed(("withdraw funds",), "offline-test-v1")

    assert first == second
    assert first.model.provider == "deterministic"
    assert first.model.requested_model == "offline-test-v1"
    assert math.fsum(value * value for value in first.vectors[0]) == pytest.approx(1.0)


@pytest.mark.parametrize(
    ("resolved_model", "dimension", "normalization", "message"),
    [
        ("", 8, "l2-unit-v1", "resolved identity"),
        ("deterministic-v1", 0, "l2-unit-v1", "dimension"),
        ("deterministic-v1", 8, "raw", "normalization"),
    ],
)
def test_model_identity_rejects_incomplete_or_incompatible_configuration(
    resolved_model: str,
    dimension: int,
    normalization: str,
    message: str,
) -> None:
    identity = EmbeddingModelIdentity(
        provider="deterministic",
        requested_model="offline-test-v1",
        resolved_model=resolved_model,
        dimension=dimension,
        normalization=normalization,
    )

    with pytest.raises(SemanticRetrievalError, match=message):
        identity.validate()


def test_ollama_provider_rejects_nonlocal_endpoints() -> None:
    with pytest.raises(SemanticRetrievalError, match="loopback"):
        OllamaEmbeddingProvider("https://embeddings.example")


def test_ollama_provider_resolves_untagged_request_to_latest_local_tag() -> None:
    class FixtureOllamaProvider(OllamaEmbeddingProvider):
        def _request(self, path: str, payload: dict[str, object] | None) -> dict[str, object]:
            if path == "/api/tags":
                return {
                    "models": [
                        {
                            "name": "embeddinggemma:latest",
                            "model": "embeddinggemma:latest",
                            "digest": "fixture-embeddinggemma-digest",
                        }
                    ]
                }
            assert path == "/api/embed"
            assert payload == {"model": "embeddinggemma", "input": ["set value"]}
            return {"embeddings": [[1.0, 0.0]]}

    batch = FixtureOllamaProvider().embed(("set value",), "embeddinggemma")

    assert batch.model.requested_model == "embeddinggemma"
    assert batch.model.resolved_model == "fixture-embeddinggemma-digest"


def test_ollama_provider_uses_configured_bounded_request_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FixtureResponse:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def __enter__(self) -> FixtureResponse:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def read(self) -> bytes:
            return self._body

    responses = iter(
        (
            b'{"models":[{"name":"embeddinggemma:latest","digest":"fixture-digest"}]}',
            b'{"embeddings":[[1.0,0.0]]}',
        )
    )
    observed_timeouts: list[float] = []

    def fake_urlopen(_request: object, *, timeout: float) -> FixtureResponse:
        observed_timeouts.append(timeout)
        return FixtureResponse(next(responses))

    monkeypatch.setattr("forge_codegraph.semantic.urllib.request.urlopen", fake_urlopen)

    OllamaEmbeddingProvider(request_timeout_seconds=60).embed(("set value",), "embeddinggemma")

    assert observed_timeouts == [60, 60]


def test_ollama_provider_batches_large_embedding_requests() -> None:
    observed_inputs: list[list[str]] = []

    class FixtureOllamaProvider(OllamaEmbeddingProvider):
        def _request(self, path: str, payload: dict[str, object] | None) -> dict[str, object]:
            if path == "/api/tags":
                return {"models": [{"name": "embeddinggemma:latest", "digest": "fixture-digest"}]}
            assert path == "/api/embed"
            assert payload is not None
            inputs = payload["input"]
            assert isinstance(inputs, list)
            observed_inputs.append(inputs)
            return {"embeddings": [[1.0, 0.0] for _ in inputs]}

    batch = FixtureOllamaProvider(max_batch_size=2).embed(
        ("one", "two", "three", "four", "five"), "embeddinggemma"
    )

    assert observed_inputs == [["one", "two"], ["three", "four"], ["five"]]
    assert len(batch.vectors) == 5


def test_ollama_provider_defaults_to_small_embedding_batches() -> None:
    observed_batch_sizes: list[int] = []

    class FixtureOllamaProvider(OllamaEmbeddingProvider):
        def _request(self, path: str, payload: dict[str, object] | None) -> dict[str, object]:
            if path == "/api/tags":
                return {"models": [{"name": "embeddinggemma:latest", "digest": "fixture-digest"}]}
            assert path == "/api/embed"
            assert payload is not None
            inputs = payload["input"]
            assert isinstance(inputs, list)
            observed_batch_sizes.append(len(inputs))
            return {"embeddings": [[1.0, 0.0] for _ in inputs]}

    texts = tuple(f"chunk-{index}" for index in range(9))
    batch = FixtureOllamaProvider().embed(texts, "embeddinggemma")

    assert observed_batch_sizes == [8, 1]
    assert len(batch.vectors) == 9


def test_ingest_persists_in_scope_snapshot_file_hashes(
    target: Path,
    codegraph_db: Path,
    build_info: Path,
) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)

    rows = graph.query(
        """
        SELECT file_path, content_hash, in_scope
        FROM snapshot_files WHERE snapshot_id=? ORDER BY file_path
        """,
        (str(ingest["snapshot_id"]),),
    )

    assert (
        "src/Fixture.sol",
        hashlib.sha256((target / "src" / "Fixture.sol").read_bytes()).hexdigest(),
        1,
    ) in rows


def test_build_persists_deterministic_source_and_evidence_provenance(
    target: Path,
    codegraph_db: Path,
    build_info: Path,
) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    service = SemanticRetrievalService(SecurityGraph(app.db_path))
    provider = DeterministicEmbeddingProvider(dimension=16)
    request = {
        "snapshot_id": str(ingest["snapshot_id"]),
        "scope_id": str(ingest["scope_id"]),
        "model": "offline-test-v1",
        "provider": provider,
        "chunk_config": ChunkConfig(max_characters=200, overlap_characters=20),
        "corpus_kinds": (CorpusKind.SOURCE, CorpusKind.EVIDENCE),
    }

    first = service.build(**request)
    second = service.build(**request)
    rows = SecurityGraph(app.db_path).query(
        """
        SELECT corpus_kind, source_file_path, source_file_hash, start_offset, end_offset,
               evidence_id, edge_id, evidence_source, evidence_file_path, evidence_detail_hash
        FROM semantic_chunks WHERE index_id=? ORDER BY ordinal
        """,
        (str(first["index_id"]),),
    )

    assert first["index_id"] == second["index_id"]
    assert first["corpus_fingerprint"] == second["corpus_fingerprint"]
    assert any(
        row[0] == "source"
        and row[1] == "src/Fixture.sol"
        and row[2] == hashlib.sha256((target / "src" / "Fixture.sol").read_bytes()).hexdigest()
        and row[3] == 0
        and row[4]
        for row in rows
    )
    assert any(row[0] == "evidence" and all(row[index] for index in range(5, 10)) for row in rows)


def test_status_and_query_reject_stale_or_cross_boundary_indexes(
    target: Path,
    codegraph_db: Path,
    build_info: Path,
) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    service = SemanticRetrievalService(SecurityGraph(app.db_path))
    provider = DeterministicEmbeddingProvider(dimension=16)
    config = ChunkConfig(max_characters=200, overlap_characters=20)
    built = service.build(
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
        model="offline-test-v1",
        provider=provider,
        chunk_config=config,
    )

    with pytest.raises(SemanticRetrievalError, match="snapshot and scope"):
        service.query(
            index_id=str(built["index_id"]),
            snapshot_id="snapshot-other",
            scope_id=str(ingest["scope_id"]),
            model="offline-test-v1",
            provider=provider,
            text="set value",
        )

    (target / "src" / "Fixture.sol").write_text("contract Changed {}", encoding="utf-8")
    status = service.status(
        index_id=str(built["index_id"]),
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
        model="offline-test-v1",
        provider=provider,
    )

    assert status["state"] == "stale"
    with pytest.raises(SemanticRetrievalError, match="stale"):
        service.query(
            index_id=str(built["index_id"]),
            snapshot_id=str(ingest["snapshot_id"]),
            scope_id=str(ingest["scope_id"]),
            model="offline-test-v1",
            provider=provider,
            text="set value",
        )


def test_query_is_bounded_and_returns_exact_provenance(
    target: Path,
    codegraph_db: Path,
    build_info: Path,
) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    service = SemanticRetrievalService(SecurityGraph(app.db_path))
    provider = DeterministicEmbeddingProvider(dimension=16)
    built = service.build(
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
        model="offline-test-v1",
        provider=provider,
        chunk_config=ChunkConfig(max_characters=80, overlap_characters=20),
    )

    result = service.query(
        index_id=str(built["index_id"]),
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
        model="offline-test-v1",
        provider=provider,
        text="set value uint256",
        max_results=1,
    )

    assert len(result["results"]) == 1
    assert result["truncated"] is True
    assert result["results"][0]["source"] or result["results"][0]["evidence"]


def test_public_semantic_operations_do_not_mutate_authoritative_records(
    target: Path,
    codegraph_db: Path,
    build_info: Path,
) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    graph = SecurityGraph(app.db_path)
    tables = (
        "security_nodes",
        "security_edges",
        "evidence",
        "coverage_gaps",
        "security_findings",
        "audit_coverage_events",
    )
    before = {table: graph.scalar(f"SELECT COUNT(*) FROM {table}") for table in tables}
    provider = DeterministicEmbeddingProvider(dimension=16)
    config = ChunkConfig(max_characters=200, overlap_characters=20)
    common = {
        "snapshot_id": str(ingest["snapshot_id"]),
        "scope_id": str(ingest["scope_id"]),
        "model": "offline-test-v1",
        "provider": provider,
    }
    built = app.semantic_build(
        chunk_config=config,
        corpus_kinds=(CorpusKind.SOURCE, CorpusKind.EVIDENCE),
        **common,
    )
    app.semantic_status(index_id=str(built["index_id"]), **common)
    app.semantic_query(index_id=str(built["index_id"]), text="set value", **common)
    questions = Path(__file__).parent / "qualification" / "semantic_retrieval_questions.json"
    app.semantic_benchmark(index_id=str(built["index_id"]), questions_path=questions, **common)

    assert {table: graph.scalar(f"SELECT COUNT(*) FROM {table}") for table in tables} == before
