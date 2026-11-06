from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers.common import fact_key
from forge_codegraph.cli import _parser, main
from forge_codegraph.service import ForgeCodeGraph


def test_canonical_cli_and_workspace_identity(tmp_path: Path) -> None:
    app = ForgeCodeGraph(source=tmp_path, workspace=tmp_path)

    assert app.db_path == tmp_path / ".forge-codegraph" / "graph" / "security.db"
    assert _parser().prog == "forge-codegraph"


def test_documented_source_workspace_command_accepts_ingest_source_kind(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "forge_codegraph.cli",
            "--source",
            str(target),
            "--workspace",
            str(target),
            "--json",
            "ingest",
            "--source-kind",
            "auto",
            "--codegraph-db",
            str(codegraph_db),
            "--build-info",
            str(build_info),
            "--dry-run",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    result = json.loads(completed.stdout)

    assert result["source"] == str(target)
    assert result["workspace"] == str(target)
    assert result["dry_run"] is True


def test_query_cli_rejects_unknown_operation(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main(["query", "--operation", "raw-sql", "--subject", "x"])

    assert error.value.code == 2
    assert "invalid choice: 'raw-sql'" in capsys.readouterr().err


def test_query_cli_rejects_unbounded_depth(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as error:
        main(
            [
                "query",
                "--operation",
                "paths",
                "--subject",
                "source",
                "--target",
                "target",
                "--max-depth",
                "9",
            ]
        )

    assert error.value.code == 2
    assert "max_depth must be between 1 and 8" in capsys.readouterr().err


def test_query_cli_returns_provenance_bearing_json(
    target: Path,
    codegraph_db: Path,
    build_info: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])
    app.analyze()
    contract = next(
        item
        for item in CompilerArtifactAdapter(target, [build_info]).load().contracts
        if item.name == "Fixture"
    )
    state = next(item for item in contract.variables if item.name == "value")

    assert (
        main(
            [
                "--source",
                str(target),
                "--workspace",
                str(target),
                "query",
                "--operation",
                "state-readers",
                "--subject",
                fact_key(contract, "state", state.ast_id),
                "--json",
            ]
        )
        == 0
    )

    result = json.loads(capsys.readouterr().out)
    assert result["operation"] == "state-readers"
    assert result["edges"][0]["relationship"] == "reads_state"
    assert result["edges"][0]["evidence_source"] == "solc-ast"


def test_semantic_cli_requires_explicit_index_boundary_and_query_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as error:
        main(["semantic", "query"])

    assert error.value.code == 2
    assert "--snapshot-id" in capsys.readouterr().err
