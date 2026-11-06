from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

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


def test_fresh_ingest_finishes_successful_run_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _fixture_repo(tmp_path)
    finish_calls: list[str] = []
    original = ForgeCodeGraph._finish_run

    def record_finish(graph: SecurityGraph, run_id: str) -> None:
        finish_calls.append(run_id)
        original(graph, run_id)

    monkeypatch.setattr(ForgeCodeGraph, "_finish_run", staticmethod(record_finish))
    result = ForgeCodeGraph(target, target).ingest_fresh()

    assert finish_calls == [result["run_id"]]


def test_fresh_ingest_reports_contracts_separately_from_all_nodes(tmp_path: Path) -> None:
    target = _fixture_repo(tmp_path)
    result = ForgeCodeGraph(target, target).ingest_fresh()
    graph = SecurityGraph(target / ".forge-codegraph" / "graph" / "security.db")

    contract_count = graph.scalar("SELECT COUNT(*) FROM security_nodes WHERE category='contract'")
    node_count = graph.scalar("SELECT COUNT(*) FROM security_nodes")

    assert result["contracts"] == contract_count
    assert result["structural_nodes"] == node_count
    assert result["structural_nodes"] > result["contracts"]
