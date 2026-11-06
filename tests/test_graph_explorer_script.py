from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph

SCRIPT = Path(__file__).parents[1] / "scripts" / "forge-graph-explorer.py"


def explorer(*args: str) -> str:
    result = subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def test_graph_explorer_drills_from_contract_to_evidence(
    target: Path,
    codegraph_db: Path,
    build_info: Path,
) -> None:
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    snapshot = str(ingest["snapshot_id"])
    scope = str(ingest["scope_id"])
    db_path = str(app.db_path)
    graph = SecurityGraph(app.db_path)

    contract_id = str(
        graph.query(
            """SELECT id FROM security_nodes
            WHERE snapshot_id=? AND scope_id=? AND category='contract' AND name='Fixture'""",
            (snapshot, scope),
        )[0][0]
    )
    function_id = str(
        graph.query(
            """SELECT id FROM security_nodes
            WHERE snapshot_id=? AND scope_id=? AND category='function' AND name='setValue'""",
            (snapshot, scope),
        )[0][0]
    )
    edge_id = str(
        graph.query(
            """SELECT id FROM security_edges
            WHERE snapshot_id=? AND scope_id=? AND source_node_id=?
              AND relationship='writes_state'
            ORDER BY line LIMIT 1""",
            (snapshot, scope, function_id),
        )[0][0]
    )

    contracts = explorer("--db", db_path, "contracts", "--snapshot", snapshot, "--scope", scope)
    functions = explorer(
        "--db",
        db_path,
        "functions",
        "--snapshot",
        snapshot,
        "--scope",
        scope,
        "--contract-id",
        contract_id,
    )
    relationships = explorer(
        "--db",
        db_path,
        "relationships",
        "--snapshot",
        snapshot,
        "--scope",
        scope,
        "--node-id",
        function_id,
    )
    evidence = explorer("--db", db_path, "evidence", "--edge-id", edge_id)
    source_location = explorer(
        "--db", db_path, "source-location", "--kind", "edge", "--id", edge_id
    )

    assert "\tFixture\t" in contracts
    assert "setValue · public · nonpayable" in functions
    assert "writes_state" in relationships
    assert "solc-ast" in evidence
    assert source_location.startswith("src/Fixture.sol\t")
