from __future__ import annotations

from pathlib import Path

from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph


def test_analyzer_limitations_keep_contract_source_file(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])
    result = app.analyze()
    graph = SecurityGraph(app.db_path)
    rows = graph.query(
        """
        SELECT g.file_path, g.detail, g.compilation_unit_id
        FROM analysis_run_coverage_gaps m
        JOIN coverage_gaps g ON g.id=m.coverage_gap_id
        WHERE m.analysis_run_id=? AND g.category='analyzer-limitation'
        ORDER BY g.id
        """,
        (result["run_id"],),
    )

    assert rows, "fixture must produce at least one analyzer limitation"
    assert {row[0] for row in rows} == {"src/Fixture.sol"}
    assert all(row[1] for row in rows)
    assert all(row[2] for row in rows)
