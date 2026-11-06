from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph


def test_full_codegraph_boundary_is_persisted_with_provenance(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    upstream = sqlite3.connect(codegraph_db)
    upstream.execute(
        """
        INSERT INTO nodes VALUES(
          'cg-function','function','setValue','Fixture.setValue',
          'src/Fixture.sol','solidity',12,14,4,5,NULL,'setValue(uint256)',
          'public',1,0,0,0,NULL,NULL,NULL,0
        )
        """
    )
    upstream.execute(
        """
        INSERT INTO edges(
          source, target, kind, metadata, line, col, provenance
        ) VALUES('cg-fixture','cg-function','contains','{"fixture":true}',12,4,'ast')
        """
    )
    upstream.commit()
    upstream.close()

    app = ForgeCodeGraph(target)
    result = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)

    assert graph.scalar("SELECT COUNT(*) FROM codegraph_files") == 1
    assert graph.scalar("SELECT COUNT(*) FROM codegraph_edges") == 1
    assert graph.scalar("SELECT COUNT(*) FROM codegraph_unresolved") == 1
    assert (
        graph.scalar(
            """
        SELECT COUNT(*) FROM compiler_codegraph_crosswalk
        WHERE snapshot_id=? AND validation_status='unreviewed'
        """,
            (str(result["snapshot_id"]),),
        )
        >= 2
    )


def test_ambiguous_crosswalk_is_preserved_and_emits_gap(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    upstream = sqlite3.connect(codegraph_db)
    for node_id, line in (("cg-duplicate-a", 5), ("cg-duplicate-b", 6)):
        upstream.execute(
            """
            INSERT INTO nodes VALUES(
              ?, 'class', 'Fixture', ?, 'src/Fixture.sol', 'solidity',
              ?, 56, 0, 1, NULL, 'contract Fixture', 'public', 1, 0, 0, 0,
              NULL, NULL, NULL, 0
            )
            """,
            (node_id, f"Fixture.{node_id}", line),
        )
    upstream.commit()
    upstream.close()

    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    rows = graph.query(
        """
        SELECT validation_status, ambiguity_json
        FROM compiler_codegraph_crosswalk c
        JOIN security_nodes n ON n.id=c.security_node_id
        WHERE n.category='contract'
        """
    )

    assert len(rows) == 3
    assert {row[0] for row in rows} == {"needs-review"}
    assert len(json.loads(rows[0][1])) == 3
    assert (
        graph.scalar(
            """
        SELECT COUNT(*) FROM coverage_gaps
        WHERE category='ambiguous-compiler-codegraph-crosswalk'
        """
        )
        == 1
    )
