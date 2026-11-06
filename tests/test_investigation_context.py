from __future__ import annotations

import pytest

from forge_codegraph.db import SecurityGraph
from forge_codegraph.investigation import InvestigationError
from forge_codegraph.semantic import (
    ChunkConfig,
    CorpusKind,
    DeterministicEmbeddingProvider,
    SemanticRetrievalService,
)
from forge_codegraph.service import ForgeCodeGraph


def test_context_manifest_rejects_raw_sql_and_unbounded_graph_request() -> None:
    from forge_codegraph.investigation_context import ContextManifest

    with pytest.raises(InvestigationError, match="unsupported context request"):
        ContextManifest.from_json(
            {
                "snapshot_id": "snapshot-1",
                "scope_id": "scope-1",
                "requests": [{"kind": "sql", "statement": "SELECT * FROM evidence"}],
            }
        )
    with pytest.raises(InvestigationError, match="max_depth"):
        ContextManifest.from_json(
            {
                "snapshot_id": "snapshot-1",
                "scope_id": "scope-1",
                "requests": [
                    {
                        "kind": "graph_query",
                        "operation": "callees",
                        "subject": "function:Vault.withdraw()",
                        "max_depth": 9,
                        "max_results": 10,
                    }
                ],
            }
        )


def test_context_assembler_uses_only_its_explicit_snapshot_and_scope(
    target, codegraph_db, build_info
) -> None:
    from forge_codegraph.investigation_context import (
        ContextManifest,
        InvestigationContextAssembler,
    )

    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    graph = SecurityGraph(app.db_path)
    subject = str(
        graph.scalar(
            "SELECT stable_key FROM security_nodes WHERE snapshot_id=? ORDER BY stable_key LIMIT 1",
            (str(ingest["snapshot_id"]),),
        )
    )
    manifest = ContextManifest.from_json(
        {
            "snapshot_id": str(ingest["snapshot_id"]),
            "scope_id": str(ingest["scope_id"]),
            "requests": [
                {
                    "kind": "graph_query",
                    "operation": "callees",
                    "subject": subject,
                    "max_depth": 1,
                    "max_results": 10,
                }
            ],
        }
    )

    context = InvestigationContextAssembler(
        graph,
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
    ).build(manifest)

    assert context.snapshot_id == str(ingest["snapshot_id"])
    assert context.scope_id == str(ingest["scope_id"])
    assert context.context_hash
    assert context.items[0].kind == "graph_query"
    with pytest.raises(InvestigationError, match="snapshot and scope"):
        InvestigationContextAssembler(
            graph,
            snapshot_id="other-snapshot",
            scope_id=str(ingest["scope_id"]),
        ).build(manifest)


def test_context_assembler_requires_a_ready_exact_model_semantic_index(
    target, codegraph_db, build_info
) -> None:
    from forge_codegraph.investigation_context import (
        ContextManifest,
        InvestigationContextAssembler,
    )

    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    graph = SecurityGraph(app.db_path)
    provider = DeterministicEmbeddingProvider(dimension=16)
    index = SemanticRetrievalService(graph).build(
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
        model="offline-test-v1",
        provider=provider,
        chunk_config=ChunkConfig(max_characters=200, overlap_characters=20),
        corpus_kinds=(CorpusKind.SOURCE, CorpusKind.EVIDENCE),
    )
    manifest = ContextManifest.from_json(
        {
            "snapshot_id": str(ingest["snapshot_id"]),
            "scope_id": str(ingest["scope_id"]),
            "requests": [
                {
                    "kind": "semantic_query",
                    "index_id": str(index["index_id"]),
                    "model": "offline-test-v1",
                    "text": "state write",
                    "max_results": 2,
                }
            ],
        }
    )

    context = InvestigationContextAssembler(
        graph,
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
        embedding_provider=provider,
    ).build(manifest)

    assert context.items[0].kind == "semantic_result"
    with pytest.raises(InvestigationError, match="embedding provider"):
        InvestigationContextAssembler(
            graph,
            snapshot_id=str(ingest["snapshot_id"]),
            scope_id=str(ingest["scope_id"]),
        ).build(manifest)


def test_tool_budget_rejects_a_third_completion_or_fifth_tool_call() -> None:
    from forge_codegraph.investigation_context import ToolCallBudget

    budget = ToolCallBudget(max_completion_rounds=2, max_tool_calls=4)
    budget.record_completion()
    budget.record_completion()
    for _ in range(4):
        budget.record_tool_call()

    with pytest.raises(InvestigationError, match="completion rounds"):
        budget.record_completion()
    with pytest.raises(InvestigationError, match="tool calls"):
        budget.record_tool_call()


def test_context_assembler_rejects_exact_reference_outside_its_boundary(
    target, codegraph_db, build_info
) -> None:
    from forge_codegraph.investigation_context import (
        ContextManifest,
        InvestigationContextAssembler,
    )

    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    graph = SecurityGraph(app.db_path)
    evidence_id = str(graph.scalar("SELECT id FROM evidence ORDER BY id LIMIT 1"))
    manifest = ContextManifest.from_json(
        {
            "snapshot_id": str(ingest["snapshot_id"]),
            "scope_id": str(ingest["scope_id"]),
            "requests": [
                {
                    "kind": "exact_reference",
                    "reference_kind": "evidence",
                    "id": evidence_id,
                }
            ],
        }
    )

    context = InvestigationContextAssembler(
        graph,
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
    ).build(manifest)

    assert context.items[0].kind == "exact_reference"
    with pytest.raises(InvestigationError, match="outside investigation boundary"):
        InvestigationContextAssembler(
            graph,
            snapshot_id="other-snapshot",
            scope_id=str(ingest["scope_id"]),
        ).build(
            ContextManifest.from_json(
                {
                    "snapshot_id": "other-snapshot",
                    "scope_id": str(ingest["scope_id"]),
                    "requests": [
                        {"kind": "exact_reference", "reference_kind": "evidence", "id": evidence_id}
                    ],
                }
            )
        )


def test_context_manifest_accepts_bounded_source_and_worklist_requests() -> None:
    from forge_codegraph.investigation_context import ContextManifest

    manifest = ContextManifest.from_json(
        {
            "snapshot_id": "snapshot-1",
            "scope_id": "scope-1",
            "requests": [
                {"kind": "source_manifest", "max_items": 50},
                {
                    "kind": "source_read",
                    "file_path": "src/Fixture.sol",
                    "start_offset": 0,
                    "end_offset": 80,
                },
                {"kind": "model_worklist_next", "worklist_id": "worklist-1", "max_items": 3},
            ],
        }
    )

    assert manifest.source_manifest_requests[0].max_items == 50
    assert manifest.source_read_requests[0].end_offset == 80
    assert manifest.model_worklist_requests[0].max_items == 3


@pytest.mark.parametrize(
    "context_request, message",
    (
        ({"kind": "source_manifest", "max_items": 0}, "source manifest max_items"),
        ({"kind": "source_manifest", "max_items": 501}, "source manifest max_items"),
        (
            {
                "kind": "source_read",
                "file_path": "/etc/passwd",
                "start_offset": 0,
                "end_offset": 20,
            },
            "file_path",
        ),
        (
            {
                "kind": "source_read",
                "file_path": "../Fixture.sol",
                "start_offset": 0,
                "end_offset": 20,
            },
            "file_path",
        ),
    ),
)
def test_context_manifest_rejects_unsafe_or_unbounded_source_requests(
    context_request: dict[str, object], message: str
) -> None:
    from forge_codegraph.investigation_context import ContextManifest

    with pytest.raises(InvestigationError, match=message):
        ContextManifest.from_json(
            {"snapshot_id": "snapshot-1", "scope_id": "scope-1", "requests": [context_request]}
        )


@pytest.mark.parametrize(
    "context_request, message",
    (
        (
            {
                "kind": "source_read",
                "file_path": "src/Fixture.sol",
                "start_offset": -1,
                "end_offset": 20,
            },
            "offsets",
        ),
        (
            {
                "kind": "source_read",
                "file_path": "src/Fixture.sol",
                "start_offset": 20,
                "end_offset": 20,
            },
            "offsets",
        ),
        (
            {
                "kind": "source_read",
                "file_path": "src/Fixture.sol",
                "start_offset": 0,
                "end_offset": 20_001,
            },
            "20000",
        ),
        (
            {"kind": "model_worklist_next", "worklist_id": "worklist-1", "max_items": 21},
            "max_items",
        ),
    ),
)
def test_context_manifest_enforces_source_and_worklist_caps(
    context_request: dict[str, object], message: str
) -> None:
    from forge_codegraph.investigation_context import ContextManifest

    with pytest.raises(InvestigationError, match=message):
        ContextManifest.from_json(
            {"snapshot_id": "snapshot-1", "scope_id": "scope-1", "requests": [context_request]}
        )


def test_source_tool_requests_reject_provider_selected_boundary_fields() -> None:
    from forge_codegraph.investigation_context import ContextManifest

    with pytest.raises(InvestigationError, match="source_read context request fields"):
        ContextManifest.from_json(
            {
                "snapshot_id": "snapshot-1",
                "scope_id": "scope-1",
                "requests": [
                    {
                        "kind": "source_read",
                        "file_path": "src/Fixture.sol",
                        "start_offset": 0,
                        "end_offset": 80,
                        "snapshot_id": "provider-selected-snapshot",
                    }
                ],
            }
        )


def test_context_assembler_executes_bounded_source_and_worklist_requests(
    target, codegraph_db, build_info
) -> None:
    import json

    from forge_codegraph.investigation_context import (
        ContextManifest,
        InvestigationContextAssembler,
    )
    from forge_codegraph.model_reading import ModelReadWorklistService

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
    investigation_id = "investigation-source-tools"
    graph.execute(
        "INSERT INTO investigations(id, repository_id, snapshot_id, scope_id, operator, purpose) "
        "VALUES(?,?,?,?,?,?)",
        (investigation_id, repository_id, snapshot_id, scope_id, "operator", "source tools"),
    )
    worklist_id = ModelReadWorklistService(
        graph, snapshot_id=snapshot_id, scope_id=scope_id
    ).create(investigation_id=investigation_id, created_by="operator")
    manifest = ContextManifest.from_json(
        {
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            "requests": [
                {"kind": "source_manifest", "max_items": 50},
                {
                    "kind": "source_read",
                    "file_path": "src/Fixture.sol",
                    "start_offset": 0,
                    "end_offset": 80,
                },
                {"kind": "model_worklist_next", "worklist_id": worklist_id, "max_items": 3},
            ],
        }
    )

    context = InvestigationContextAssembler(
        graph,
        snapshot_id=snapshot_id,
        scope_id=scope_id,
        investigation_id=investigation_id,
    ).build(manifest)
    payloads = [json.loads(item.canonical_json) for item in context.items]

    assert [item.kind for item in context.items] == ["tool_result", "tool_result", "tool_result"]
    assert [payload["tool"] for payload in payloads] == [
        "source_manifest",
        "source_read",
        "model_worklist_next",
    ]
    source_item = context.items[1]
    source_payload = payloads[1]
    assert source_payload["snapshot_id"] == snapshot_id
    assert source_payload["scope_id"] == scope_id
    assert source_payload["result"]["file_hash"]
    assert source_payload["result"]["start_offset"] == 0
    assert source_payload["result"]["end_offset"] == 80
    assert "text" not in source_payload["result"]
    assert source_payload["result"]["text_hash"]
    assert source_item.provider_json is not None
    provider_payload = json.loads(source_item.provider_json)
    assert provider_payload["result"]["text"] == (target / "src/Fixture.sol").read_bytes()[
        :80
    ].decode("utf-8")

    worklist_payload = payloads[2]
    assert worklist_payload["worklist_id"] == worklist_id
    assert 1 <= len(worklist_payload["items"]) <= 3
    assert all(item["reference_hash"] for item in worklist_payload["items"])


def test_context_assembler_rejects_worklist_from_other_investigation(
    target, codegraph_db, build_info
) -> None:
    from forge_codegraph.investigation_context import (
        ContextManifest,
        InvestigationContextAssembler,
    )
    from forge_codegraph.model_reading import ModelReadWorklistService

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
    for investigation_id in ("investigation-owner", "investigation-other"):
        graph.execute(
            "INSERT INTO investigations("
            "id, repository_id, snapshot_id, scope_id, operator, purpose"
            ") VALUES(?,?,?,?,?,?)",
            (
                investigation_id,
                repository_id,
                snapshot_id,
                scope_id,
                "operator",
                "worklist boundary",
            ),
        )
    worklist_id = ModelReadWorklistService(
        graph, snapshot_id=snapshot_id, scope_id=scope_id
    ).create(investigation_id="investigation-owner", created_by="operator")
    manifest = ContextManifest.from_json(
        {
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            "requests": [
                {"kind": "model_worklist_next", "worklist_id": worklist_id, "max_items": 3}
            ],
        }
    )

    with pytest.raises(InvestigationError, match="worklist is outside investigation boundary"):
        InvestigationContextAssembler(
            graph,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            investigation_id="investigation-other",
        ).build(manifest)
