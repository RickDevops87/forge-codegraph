from __future__ import annotations

import pytest

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers.common import fact_key
from forge_codegraph.db import SecurityGraph
from forge_codegraph.domain import (
    Confidence,
    EvidenceSource,
    Relationship,
    RelationshipFact,
    SourceLocation,
    ValidationStatus,
)
from forge_codegraph.queries import GraphQueryService, QueryLimitError, QueryLimits
from forge_codegraph.service import ForgeCodeGraph


@pytest.fixture
def query_service(target, codegraph_db, build_info) -> GraphQueryService:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    return GraphQueryService(
        SecurityGraph(app.db_path),
        snapshot_id=str(ingest["snapshot_id"]),
        scope_id=str(ingest["scope_id"]),
    )


def test_paths_rejects_unbounded_requests(query_service: GraphQueryService) -> None:
    with pytest.raises(QueryLimitError, match="max_depth must be between 1 and 8"):
        query_service.paths("source", "target", QueryLimits(max_depth=9))


def test_state_readers_return_edge_provenance(
    query_service: GraphQueryService, target, build_info
) -> None:
    contract = next(
        item
        for item in CompilerArtifactAdapter(target, [build_info]).load().contracts
        if item.name == "Fixture"
    )
    state = next(item for item in contract.variables if item.name == "value")

    result = query_service.state_readers(fact_key(contract, "state", state.ast_id))

    assert result.edges[0].relationship == Relationship.READS_STATE
    assert result.edges[0].evidence_source == EvidenceSource.SOLC_AST


def test_fixed_queries_return_an_empty_result_for_an_unknown_subject(
    query_service: GraphQueryService,
) -> None:
    operations = (
        query_service.callers,
        query_service.callees,
        query_service.state_readers,
        query_service.state_writers,
        query_service.external_calls,
        query_service.privileged_functions,
        query_service.dependencies,
        query_service.upgrade_paths,
    )

    for operation in operations:
        result = operation("missing:subject")
        assert result.items == ()
        assert result.nodes == ()
        assert result.edges == ()
        assert result.truncated is False


def test_paths_avoid_cycles_and_return_stable_path_order(
    query_service: GraphQueryService, target, codegraph_db, build_info
) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    snapshot_id = str(ingest["snapshot_id"])
    scope_id = str(ingest["scope_id"])
    run_id = str(ingest["run_id"])
    repository_id = str(ingest["repository_id"])
    commit = str(ingest["commit"])

    _insert_query_edge(
        graph, repository_id, commit, snapshot_id, scope_id, run_id, "path:a", "path:b", 1
    )
    _insert_query_edge(
        graph, repository_id, commit, snapshot_id, scope_id, run_id, "path:b", "path:a", 2
    )
    _insert_query_edge(
        graph, repository_id, commit, snapshot_id, scope_id, run_id, "path:b", "path:target", 3
    )

    result = query_service.paths("path:a", "path:target", QueryLimits(max_depth=3))

    assert [node.stable_key for node in result.items[0].nodes] == [
        "path:a",
        "path:b",
        "path:target",
    ]
    assert result.truncated is False


def test_paths_report_truncation_at_the_result_limit(
    query_service: GraphQueryService, target, codegraph_db, build_info
) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    snapshot_id = str(ingest["snapshot_id"])
    scope_id = str(ingest["scope_id"])
    run_id = str(ingest["run_id"])
    repository_id = str(ingest["repository_id"])
    commit = str(ingest["commit"])

    for offset, branch in enumerate(("b", "c", "d"), start=1):
        _insert_query_edge(
            graph,
            repository_id,
            commit,
            snapshot_id,
            scope_id,
            run_id,
            "fanout:source",
            f"fanout:{branch}",
            offset,
        )
        _insert_query_edge(
            graph,
            repository_id,
            commit,
            snapshot_id,
            scope_id,
            run_id,
            f"fanout:{branch}",
            "fanout:target",
            offset + 10,
        )

    result = query_service.paths(
        "fanout:source", "fanout:target", QueryLimits(max_depth=2, max_results=2)
    )

    assert [path.nodes[1].stable_key for path in result.items] == ["fanout:b", "fanout:c"]
    assert result.truncated is True


def _insert_query_edge(
    graph: SecurityGraph,
    repository_id: str,
    commit: str,
    snapshot_id: str,
    scope_id: str,
    run_id: str,
    source_key: str,
    target_key: str,
    line: int,
) -> None:
    source_id = graph.upsert_security_node(
        stable_key=source_key,
        category="function",
        name=source_key,
        repository_id=repository_id,
        commit_hash=commit,
        snapshot_id=snapshot_id,
        scope_id=scope_id,
        analysis_run_id=run_id,
        file_path="src/Fixture.sol",
        line=line,
        column=0,
    )
    target_id = graph.upsert_security_node(
        stable_key=target_key,
        category="function",
        name=target_key,
        repository_id=repository_id,
        commit_hash=commit,
        snapshot_id=snapshot_id,
        scope_id=scope_id,
        analysis_run_id=run_id,
        file_path="src/Fixture.sol",
        line=line,
        column=0,
    )
    graph.insert_relationship(
        fact=RelationshipFact(
            source_key=source_key,
            target_key=target_key,
            relationship=Relationship.CALLS,
            location=SourceLocation("src/Fixture.sol", line, 0),
            evidence_source=EvidenceSource.SOLC_AST,
            confidence=Confidence.HIGH,
            validation_status=ValidationStatus.UNREVIEWED,
            analyzer="query-test/1.0.0",
            metadata={},
        ),
        source_node_id=source_id,
        target_node_id=target_id,
        repository_id=repository_id,
        commit_hash=commit,
        analysis_run_id=run_id,
        artifact_hash=None,
        snapshot_id=snapshot_id,
        scope_id=scope_id,
    )
