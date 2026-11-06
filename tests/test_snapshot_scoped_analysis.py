import shutil
import subprocess
from pathlib import Path

from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph


def _fixture_repo(tmp_path: Path) -> Path:
    source = Path(__file__).parent / "fixtures" / "phase2_repo"
    target = tmp_path / "phase2_repo"
    shutil.copytree(source, target)
    subprocess.run(["git", "init", "-b", "main"], cwd=target, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "fixture@example.invalid"], cwd=target, check=True
    )
    subprocess.run(["git", "config", "user.name", "Fixture"], cwd=target, check=True)
    subprocess.run(["git", "add", "."], cwd=target, check=True)
    subprocess.run(["git", "commit", "-m", "fixture"], cwd=target, check=True, capture_output=True)
    return target


def _run_edge_nodes(graph: SecurityGraph, run_id: str) -> list[tuple[object, ...]]:
    return graph.query(
        """
        SELECT edge.id, source.snapshot_id, source.scope_id,
               target.snapshot_id, target.scope_id
        FROM analysis_run_security_edges AS membership
        JOIN security_edges AS edge ON edge.id=membership.security_edge_id
        JOIN security_nodes AS source ON source.id=edge.source_node_id
        LEFT JOIN security_nodes AS target ON target.id=edge.target_node_id
        WHERE membership.analysis_run_id=?
        """,
        (run_id,),
    )


def test_analysis_source_nodes_follow_active_scope_snapshot(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    first = ForgeCodeGraph(target, target, scope_paths=("src/Vault.sol",))
    first_ingest = first.ingest_fresh()
    first.analyze()

    second = ForgeCodeGraph(target, target, scope_paths=("src/BaseVault.sol",))
    second_ingest = second.ingest_fresh()
    second_analysis = second.analyze()

    assert second_ingest["snapshot_id"] != first_ingest["snapshot_id"]
    graph = SecurityGraph(second.db_path)
    rows = _run_edge_nodes(graph, str(second_analysis["run_id"]))
    assert rows
    assert {str(row[1]) for row in rows} == {str(second_ingest["snapshot_id"])}
    assert {str(row[2]) for row in rows} == {str(second_ingest["scope_id"])}


def test_derived_targets_belong_to_active_snapshot_and_scope(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    app = ForgeCodeGraph(target, target, scope_paths=("src/Vault.sol",))
    ingest = app.ingest_fresh()
    analysis = app.analyze()

    graph = SecurityGraph(app.db_path)
    rows = _run_edge_nodes(graph, str(analysis["run_id"]))
    target_rows = [row for row in rows if row[3] is not None]

    assert target_rows
    assert {str(row[3]) for row in target_rows} == {str(ingest["snapshot_id"])}
    assert {str(row[4]) for row in target_rows} == {str(ingest["scope_id"])}


def test_fresh_ingest_structural_facts_are_snapshot_and_scope_owned(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    app = ForgeCodeGraph(target, target, scope_paths=("src/Vault.sol",))
    ingest = app.ingest_fresh()
    graph = SecurityGraph(app.db_path)

    node_rows = graph.query(
        """
        SELECT node.snapshot_id, node.scope_id
        FROM analysis_run_security_nodes AS membership
        JOIN security_nodes AS node ON node.id=membership.security_node_id
        WHERE membership.analysis_run_id=?
        """,
        (str(ingest["run_id"]),),
    )
    edge_rows = graph.query(
        """
        SELECT edge.snapshot_id, edge.scope_id
        FROM analysis_run_security_edges AS membership
        JOIN security_edges AS edge ON edge.id=membership.security_edge_id
        WHERE membership.analysis_run_id=?
        """,
        (str(ingest["run_id"]),),
    )
    expected_snapshot = str(ingest["snapshot_id"])
    expected_scope = str(ingest["scope_id"])
    assert node_rows and edge_rows
    assert {str(row[0]) for row in node_rows} == {expected_snapshot}
    assert {str(row[1]) for row in node_rows} == {expected_scope}
    assert {str(row[0]) for row in edge_rows} == {expected_snapshot}
    assert {str(row[1]) for row in edge_rows} == {expected_scope}


def _scope_files(graph: SecurityGraph, scope_id: str) -> set[str]:
    import json

    value = graph.scalar("SELECT files_json FROM scopes WHERE id=?", (scope_id,))
    return set(json.loads(str(value)))


def test_fresh_ingest_in_scope_flags_follow_fact_source_files(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    app = ForgeCodeGraph(target, target, scope_paths=("src/Vault.sol",))
    ingest = app.ingest_fresh()
    graph = SecurityGraph(app.db_path)
    scope_files = _scope_files(graph, str(ingest["scope_id"]))

    nodes = graph.query(
        """SELECT node.file_path, node.in_scope
        FROM analysis_run_security_nodes AS membership
        JOIN security_nodes AS node ON node.id=membership.security_node_id
        WHERE membership.analysis_run_id=?""",
        (str(ingest["run_id"]),),
    )
    edges = graph.query(
        """SELECT edge.file_path, edge.in_scope
        FROM analysis_run_security_edges AS membership
        JOIN security_edges AS edge ON edge.id=membership.security_edge_id
        WHERE membership.analysis_run_id=?""",
        (str(ingest["run_id"]),),
    )
    assert nodes and edges
    assert any(not bool(row[1]) for row in nodes)
    assert any(not bool(row[1]) for row in edges)
    assert all(bool(row[1]) == (str(row[0]) in scope_files) for row in nodes)
    assert all(bool(row[1]) == (str(row[0]) in scope_files) for row in edges)


def test_analysis_relationship_scope_follows_evidence_file(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    app = ForgeCodeGraph(target, target, scope_paths=("src/Vault.sol",))
    ingest = app.ingest_fresh()
    analysis = app.analyze()
    graph = SecurityGraph(app.db_path)
    scope_files = _scope_files(graph, str(ingest["scope_id"]))

    edges = graph.query(
        """SELECT edge.file_path, edge.in_scope
        FROM analysis_run_security_edges AS membership
        JOIN security_edges AS edge ON edge.id=membership.security_edge_id
        WHERE membership.analysis_run_id=?""",
        (str(analysis["run_id"]),),
    )
    assert edges
    assert any(not bool(row[1]) for row in edges)
    assert all(bool(row[1]) == (str(row[0]) in scope_files) for row in edges)


def test_out_of_scope_derived_targets_are_not_marked_in_scope(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    app = ForgeCodeGraph(target, target, scope_paths=("src/BaseVault.sol",))
    app.ingest_fresh()
    app.analyze()
    graph = SecurityGraph(app.db_path)

    rows = graph.query(
        """SELECT file_path, in_scope
        FROM security_nodes
        WHERE category='external_contract' AND file_path='src/Vault.sol'"""
    )
    assert rows
    assert {int(row[1]) for row in rows} == {0}


def test_analysis_does_not_persist_out_of_scope_findings(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    (target / "src/OutOfScope.sol").write_text(
        "pragma solidity ^0.8.24;\n"
        "contract OutOfScope {\n"
        "  address public owner;\n"
        "  function setOwner(address nextOwner) external { owner = nextOwner; }\n"
        "}\n"
    )
    subprocess.run(["git", "add", "src/OutOfScope.sol"], cwd=target, check=True)
    subprocess.run(
        ["git", "commit", "-m", "add out of scope contract"],
        cwd=target,
        check=True,
        capture_output=True,
    )
    app = ForgeCodeGraph(target, target, scope_paths=("src/Vault.sol",))
    app.ingest_fresh()
    analysis = app.analyze()
    graph = SecurityGraph(app.db_path)

    rows = graph.query(
        "SELECT file_path FROM security_findings WHERE analysis_run_id=?",
        (str(analysis["run_id"]),),
    )
    assert rows == []
    assert analysis["findings_written"] == 0


def test_analysis_coverage_gaps_are_bounded_to_scope_files(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    app = ForgeCodeGraph(target, target, scope_paths=("src/Vault.sol",))
    app.ingest_fresh()
    analysis = app.analyze()
    graph = SecurityGraph(app.db_path)

    rows = graph.query(
        "SELECT file_path FROM coverage_gaps WHERE analysis_run_id=? ORDER BY file_path",
        (str(analysis["run_id"]),),
    )
    assert rows
    assert {str(row[0]) for row in rows} == {"src/Vault.sol"}
    assert analysis["new_coverage_gaps"] == len(rows)
