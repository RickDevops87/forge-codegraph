from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph


def test_repeated_identical_ingests_keep_two_run_records(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    first = app.ingest(codegraph_db, [build_info])
    second = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)

    rows = graph.query(
        """
        SELECT id, status, superseded_by_run_id FROM analysis_runs
        WHERE run_kind='ingest' ORDER BY started_at, rowid
        """
    )
    assert rows == [
        (first["run_id"], "superseded", second["run_id"]),
        (second["run_id"], "completed", None),
    ]
    assert first["run_id"] != second["run_id"]
    assert graph.scalar(
        """
        SELECT COUNT(*) FROM analysis_run_structural_entities
        WHERE analysis_run_id=? AND entity_kind='codegraph-node'
        """,
        (str(second["run_id"]),),
    ) == graph.scalar("SELECT COUNT(*) FROM codegraph_nodes")


def test_failed_run_records_bounded_error_and_does_not_replace_active_run(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    completed = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    graph.execute(
        """
        CREATE TRIGGER fail_analysis_lifecycle
        BEFORE INSERT ON security_edges
        BEGIN
          SELECT RAISE(ABORT, 'forced lifecycle failure');
        END
        """
    )

    with pytest.raises(sqlite3.IntegrityError, match="forced lifecycle failure"):
        app.analyze()

    failed = graph.query(
        """
        SELECT status, error_summary FROM analysis_runs
        WHERE run_kind='analyze' ORDER BY started_at DESC, rowid DESC LIMIT 1
        """
    )[0]
    status = app.status()
    assert failed[0] == "failed"
    assert "forced lifecycle failure" in failed[1]
    assert len(failed[1]) <= 1000
    assert status["active_run"]["id"] == completed["run_id"]
    assert status["last_attempt"]["status"] == "failed"


def test_status_reports_source_scope_compiler_and_codegraph_freshness(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])

    status = app.status()

    assert status["source_fresh"] is True
    assert status["scope_fresh"] is True
    assert status["compiler_fresh"] is True
    assert status["codegraph_fresh"] is True
    assert status["fresh"] is True


def test_coverage_defaults_to_latest_completed_snapshot_and_scope(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    first_app = ForgeCodeGraph(target, scope_paths=("src/Excluded.sol",))
    first = first_app.ingest(codegraph_db, [build_info])
    first_app.analyze()
    second_app = ForgeCodeGraph(target, scope_paths=("src/Fixture.sol",))
    second = second_app.ingest(codegraph_db, [build_info])

    coverage = second_app.coverage()

    assert coverage["snapshot_id"] == second["snapshot_id"]
    assert coverage["scope_id"] == second["scope_id"]
    assert coverage["snapshot_id"] != first["snapshot_id"]
    assert second_app.status()["snapshot_id"] == second["snapshot_id"]
