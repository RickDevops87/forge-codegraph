"""Relationship identity preserves distinct compiler evidence and deterministic replay."""

from __future__ import annotations

import json
import subprocess
from dataclasses import replace
from pathlib import Path

import pytest

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers.external_call import analyze_external_calls
from forge_codegraph.db import SecurityGraph, stable_id
from forge_codegraph.domain import (
    Confidence,
    EvidenceSource,
    Relationship,
    RelationshipFact,
    SourceLocation,
    ValidationStatus,
)
from forge_codegraph.service import ForgeCodeGraph

SOURCE = """
pragma solidity >=0.6.0 <0.9.0;
interface IEnd { function ping() external; }
interface IStart { function next() external returns (IEnd); }
contract Chain {
    IEnd public endpoint;
    function chained(address candidate) external { IStart(candidate).next().ping(); }
    function ordinary() external { endpoint.ping(); }
}
"""


@pytest.mark.parametrize("version", ("0.6.0", "0.7.6", "0.8.25"))
def test_chained_unresolved_calls_persist_distinctly_and_replay_stably(
    tmp_path: Path, version: str
) -> None:
    compiler = Path.home() / ".solc-select/artifacts" / f"solc-{version}" / f"solc-{version}"
    if not compiler.is_file():
        pytest.skip(f"install real compiler with solc-select install {version}")
    source = tmp_path / "repo"
    source.mkdir()
    (source / "Chain.sol").write_text(SOURCE)
    subprocess.run(["git", "init", "-b", "main"], cwd=source, check=True, capture_output=True)
    subprocess.run(["git", "add", "Chain.sol"], cwd=source, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            "fixture",
        ],
        cwd=source,
        check=True,
        capture_output=True,
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    app = ForgeCodeGraph(source, workspace)
    ingestion = app.ingest_fresh(compiler=str(compiler))
    artifact = workspace / ".forge-codegraph/artifacts/build-info/fresh-build-info.json"
    bundle = CompilerArtifactAdapter(source, [artifact]).load()
    contract = next(c for c in bundle.contracts if c.name == "Chain")
    facts = analyze_external_calls(contract).relationships
    assert len(facts) == 3
    chained = [f for f in facts if f.unresolved_target]
    assert len(chained) == 2
    assert {f.unresolved_target for f in chained} == {"unknown"}
    assert all(f.target_key is None for f in chained)
    assert len({(f.source_key, f.location.line, f.location.column) for f in chained}) == 1
    assert len({f.location.offset for f in chained}) == 1
    assert len({f.location.length for f in chained}) == 2
    assert {f.metadata["method"] for f in chained} == {"next", "ping"}
    for fact in facts:
        assert fact.metadata["ast_src"] == (f"{fact.location.offset}:{fact.location.length}:0")
    expected = {str(f.metadata["ast_src"]): f for f in facts}
    graph = SecurityGraph(app.db_path)

    def persisted(run_id: str) -> list[tuple[object, ...]]:
        return graph.query(
            "SELECT e.id,e.source_node_id,t.stable_key,e.snapshot_id,e.scope_id,"
            "e.compilation_unit_id,ev.compilation_unit_id,ev.artifact_hash,e.metadata_json,"
            "ev.detail_json,e.validation_status,ev.source,e.file_path,e.line,e.column_no "
            "FROM analysis_run_security_edges m JOIN security_edges e ON e.id=m.security_edge_id "
            "LEFT JOIN security_nodes t ON t.id=e.target_node_id "
            "JOIN evidence ev ON ev.edge_id=e.id "
            "WHERE m.analysis_run_id=? AND e.relationship='external_call' ORDER BY e.id",
            (run_id,),
        )

    first = app.analyze()
    rows = persisted(str(first["run_id"]))
    assert len(rows) == len(facts), "distinct emitted compiler facts were lost at persistence"
    assert len({row[0] for row in rows}) == 3
    for row in rows:
        metadata = json.loads(str(row[8]))
        fact = expected[metadata["ast_src"]]
        assert row[2] == fact.target_key
        assert row[3] == ingestion["snapshot_id"]
        assert row[4] == ingestion["scope_id"]
        assert row[5] == row[6] == contract.compilation_unit_id
        assert row[7] == contract.artifact_hash
        assert metadata == json.loads(str(row[9])) == fact.metadata
        assert row[10] == fact.validation_status.value
        assert row[11] == fact.evidence_source.value
        assert row[12:] == (fact.location.file_path, fact.location.line, fact.location.column)

    # Exact replay in the same run and changed non-identity annotations cannot add an edge.
    unresolved_row = next(row for row in rows if row[2] is None)
    fact = expected[json.loads(str(unresolved_row[8]))["ast_src"]]
    for repeated in (fact, replace(fact, metadata={**fact.metadata, "annotation": "reviewed"})):
        assert not graph.insert_relationship(
            fact=repeated,
            source_node_id=str(unresolved_row[1]),
            target_node_id=None,
            repository_id=str(ingestion["repository_id"]),
            commit_hash=str(ingestion["commit"]),
            analysis_run_id=str(first["run_id"]),
            artifact_hash=contract.artifact_hash,
            snapshot_id=str(ingestion["snapshot_id"]),
            scope_id=str(ingestion["scope_id"]),
            compilation_unit_id=contract.compilation_unit_id,
        )
    assert persisted(str(first["run_id"])) == rows

    # Re-adapt compiler evidence and replay in a new analysis run, retaining old membership.
    replay = CompilerArtifactAdapter(source, [artifact]).load()
    assert (
        analyze_external_calls(next(c for c in replay.contracts if c.name == "Chain")).relationships
        == facts
    )
    second = app.analyze()
    assert second["run_id"] != first["run_id"]
    assert persisted(str(second["run_id"])) == rows
    assert persisted(str(first["run_id"])) == rows
    assert (
        graph.scalar("SELECT COUNT(*) FROM security_edges WHERE relationship='external_call'") == 3
    )


def test_generic_spans_and_legacy_spanless_identity(target, codegraph_db, build_info) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    repository = str(ingest["repository_id"])
    snapshot = str(ingest["snapshot_id"])
    scope = str(ingest["scope_id"])
    run = str(ingest["run_id"])
    commit = str(ingest["commit"])
    node = graph.upsert_security_node(
        stable_key="identity:source",
        category="function",
        name="identity-source",
        repository_id=repository,
        commit_hash=commit,
        snapshot_id=snapshot,
        scope_id=scope,
        analysis_run_id=run,
        file_path="src/Fixture.sol",
        line=1,
        column=0,
    )
    base = RelationshipFact(
        source_key="identity:source",
        target_key=None,
        unresolved_target="unknown",
        relationship=Relationship.CALLS,
        location=SourceLocation("src/Fixture.sol", 1, 0),
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.HIGH,
        validation_status=ValidationStatus.UNRESOLVED,
        analyzer="identity-test/1.0",
        metadata={},
    )
    spans = ((None, None), (0, 0), (0, 1), (1, 1), (None, 1), (0, None))
    for offset, length in spans:
        fact = replace(base, location=replace(base.location, offset=offset, length=length))
        for expected_insert in (True, False):
            assert (
                graph.insert_relationship(
                    fact=fact,
                    source_node_id=node,
                    target_node_id=None,
                    repository_id=repository,
                    commit_hash=commit,
                    analysis_run_id=run,
                    artifact_hash="fixture-artifact",
                    snapshot_id=snapshot,
                    scope_id=scope,
                )
                is expected_insert
            )
    ids = graph.query("SELECT id FROM security_edges WHERE analyzer_version=?", (base.analyzer,))
    assert len(ids) == len(spans)
    legacy_id = stable_id(
        "edge",
        snapshot,
        scope,
        base.source_key,
        base.unresolved_target,
        base.relationship.value,
        base.location.file_path,
        base.location.line,
        base.location.column,
        base.analyzer,
        "fixture-artifact",
    )
    assert (legacy_id,) in ids
