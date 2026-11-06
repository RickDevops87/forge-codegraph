from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph


def _export_source(tmp_path: Path, target: Path) -> Path:
    export = tmp_path / "export"
    (export / "src").mkdir(parents=True)
    shutil.copy2(target / "src" / "Fixture.sol", export / "src" / "Fixture.sol")
    return export


def test_non_git_source_uses_separate_writable_workspace(
    tmp_path: Path, target: Path, codegraph_db: Path, build_info: Path
) -> None:
    source = _export_source(tmp_path, target)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    app = ForgeCodeGraph(source=source, workspace=workspace)

    result = app.ingest(codegraph_db, [build_info])
    analysis = app.analyze()

    assert result["commit"] is None
    assert result["dirty"] is False
    assert result["snapshot_id"] == analysis["snapshot_id"]
    assert app.db_path == workspace / ".forge-codegraph" / "graph" / "security.db"
    assert not (source / ".forge-codegraph").exists()


def test_source_content_change_requires_reingest(
    tmp_path: Path, target: Path, codegraph_db: Path, build_info: Path
) -> None:
    source = _export_source(tmp_path, target)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    app = ForgeCodeGraph(source=source, workspace=workspace)
    app.ingest(codegraph_db, [build_info])
    (source / "src" / "Fixture.sol").write_text("contract Mutated {}")

    with pytest.raises(RuntimeError, match="identity changed"):
        app.analyze()


def test_scope_is_persisted_and_marks_nodes_out_of_scope(
    tmp_path: Path, target: Path, codegraph_db: Path, build_info: Path
) -> None:
    source = _export_source(tmp_path, target)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    app = ForgeCodeGraph(
        source=source,
        workspace=workspace,
        scope_paths=("src/NotIncluded.sol",),
    )

    result = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)

    assert result["scope_id"]
    assert graph.scalar("SELECT COUNT(*) FROM security_nodes WHERE in_scope=1") == 0
    assert graph.scalar("SELECT COUNT(*) FROM security_nodes WHERE in_scope=0") > 0


def test_scope_change_requires_reingest(
    tmp_path: Path, target: Path, codegraph_db: Path, build_info: Path
) -> None:
    source = _export_source(tmp_path, target)
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    ForgeCodeGraph(
        source=source,
        workspace=workspace,
        scope_paths=("src/Fixture.sol",),
    ).ingest(codegraph_db, [build_info])

    changed = ForgeCodeGraph(
        source=source,
        workspace=workspace,
        scope_paths=("src/Other.sol",),
    )
    with pytest.raises(RuntimeError, match="identity changed"):
        changed.analyze()


def test_new_git_commit_requires_reingest(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])
    (target / "src" / "Fixture.sol").write_text((target / "src" / "Fixture.sol").read_text() + "\n")
    subprocess.run(["git", "add", "src/Fixture.sol"], cwd=target, check=True)
    subprocess.run(
        ["git", "commit", "-m", "changed source"],
        cwd=target,
        check=True,
        capture_output=True,
    )

    with pytest.raises(RuntimeError, match="identity changed"):
        app.analyze()
