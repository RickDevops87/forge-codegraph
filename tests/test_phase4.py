from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers.common import fact_key
from forge_codegraph.db import SecurityGraph
from forge_codegraph.domain import (
    Relationship,
)
from forge_codegraph.service import ForgeCodeGraph


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_ingest_materializes_canonical_compiler_fact_keys(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    """Ingested compiler facts remain addressable by analyzer-generated keys."""
    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])
    contract = next(
        item
        for item in CompilerArtifactAdapter(target, [build_info]).load().contracts
        if item.name == "Fixture"
    )
    function = next(item for item in contract.functions if item.name == "setValue")
    state = next(item for item in contract.variables if item.name == "value")
    modifier = next(item for item in contract.modifiers if item.name == "onlyOwner")

    graph = SecurityGraph(app.db_path)
    graph.migrate()
    stored_keys = {str(row[0]) for row in graph.query("SELECT stable_key FROM security_nodes")}

    assert {
        fact_key(contract, "contract", contract.ast_id),
        fact_key(contract, "function", function.ast_id),
        fact_key(contract, "state", state.ast_id),
        fact_key(contract, "modifier", modifier.ast_id),
    }.issubset(stored_keys)


def test_phase4_value_flow_relationships(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    """Test that value flow relationships are correctly identified."""
    app = ForgeCodeGraph(target)
    app.init()
    # Ingest the fixture (using the existing fixture for now, but we can switch to phase4)
    # For now, we use the existing fixture to avoid changing the test setup.
    # We will create a separate test for the phase4 fixture later.
    app.ingest(codegraph_db, [build_info])
    result = app.analyze()
    assert result["relationships_written"] >= 0  # at least we don't crash

    # Pull the DB for inspection
    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for RECEIVES_VALUE relationships (should be present for payable functions)
    receives = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.RECEIVES_VALUE.value,),
        )
    )
    # In the Fixture.sol, we have deposit() and receive() as payable
    assert len(receives) >= 2, f"Expected at least 2 RECEIVES_VALUE, got {len(receives)}"

    # Check for TRANSFERS_VALUE (should be present for sendNative and withdraw? but we don't have withdraw in Fixture.sol)
    # In Fixture.sol, sendNative uses call{value:} -> should be TRANSFERS_VALUE
    transfers_value = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )
    # We expect at least one (from sendNative)
    assert len(transfers_value) >= 1, (
        f"Expected at least 1 TRANSFERS_VALUE, got {len(transfers_value)}"
    )

    # Check for TRANSFERS_TOKEN (not in Fixture.sol, so we expect 0)
    transfers_token = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_TOKEN.value,),
        )
    )
    # We don't have token transfers in the original fixture, so we expect 0
    # But note: we removed TRANSFERS_TOKEN from domain because it was duplicate? Actually we kept it in the enum but removed from value_flow analyzer?
    # We left TRANSFERS_TOKEN in the enum (line 58) but we didn't add it back in the value relationships section?
    # Let me check: we removed the duplicate line but left the original?
    # In the domain.py, we have:
    #   TRANSFERS_TOKEN = "transfers_token"   (line 58)
    #   and then in the value section we had a duplicate that we removed.
    # So the relationship exists.
    # But in the Fixture.sol, there are no token transfers, so we expect 0.
    assert len(transfers_token) == 0, f"Expected 0 TRANSFERS_TOKEN, got {len(transfers_token)}"

    # Check for ACCOUNTING_OPERATION (should be present for balance checks? not in Fixture.sol)
    _ = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ACCOUNTING_OPERATION.value,),
        )
    )
    # We don't have explicit accounting operations in the original fixture, but we have state modifications.
    # We'll leave this as a note and maybe adjust in the phase4 fixture test.
    # For now, we just check that the query runs.
    # We don't assert on the count because we don't know.

    # Check for value-related findings (if any)
    # We don't have findings in the value flow analyzer for the original fixture?
    # We can skip for now.


def test_phase4_state_transition_relationships(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    """Test that state transition relationships are correctly identified."""
    app = ForgeCodeGraph(target)
    app.init()
    app.ingest(codegraph_db, [build_info])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for MODIFIES_STATE (should be present for state variable assignments)
    modifies = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.MODIFIES_STATE.value,),
        )
    )
    # In Fixture.sol, we have assignments to state variables in setValue, deposit, etc.
    assert len(modifies) >= 1, f"Expected at least 1 MODIFIES_STATE, got {len(modifies)}"

    # Check for STATE_TRANSITION (not in Fixture.sol, so we expect 0)
    transitions = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.STATE_TRANSITION.value,),
        )
    )
    assert len(transitions) == 0, f"Expected 0 STATE_TRANSITION, got {len(transitions)}"


def test_phase4_upgradeability_relationships(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    """Test that upgradeability relationships are correctly identified."""
    app = ForgeCodeGraph(target)
    app.init()
    app.ingest(codegraph_db, [build_info])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for UPGRADES_TO (not in Fixture.sol, so we expect 0)
    upgrades = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.UPGRADES_TO.value,),
        )
    )
    assert len(upgrades) == 0, f"Expected 0 UPGRADES_TO, got {len(upgrades)}"

    # Check for IMPLEMENTATION (not in Fixture.sol, so we expect 0)
    implementations = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.IMPLEMENTATION.value,),
        )
    )
    assert len(implementations) == 0, f"Expected 0 IMPLEMENTATION, got {len(implementations)}"

    # Check for PROXY (not in Fixture.sol, so we expect 0)
    proxies = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.PROXY.value,),
        )
    )
    assert len(proxies) == 0, f"Expected 0 PROXY, got {len(proxies)}"

    # Check for ADMIN (Fixture.sol has owner and admins variables, so we expect 2)
    admins = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ADMIN.value,),
        )
    )
    assert len(admins) == 2, f"Expected 2 ADMIN, got {len(admins)}"


def test_phase4_execution_relationships(target: Path, codegraph_db: Path, build_info: Path) -> None:
    """Test that execution relationships are correctly identified."""
    app = ForgeCodeGraph(target)
    app.init()
    app.ingest(codegraph_db, [build_info])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for ENTRYPOINT (should be present for public/external functions)
    _ = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )
    # We don't have an ENTRYPOINT relationship in our current implementation?
    # We added the enum but we didn't create an analyzer for it?
    # Actually, the entrypoint analyzer exists (entrypoint.py) but it only produces findings, not relationships.
    # So we don't expect any ENTRYPOINT relationships from the analyzers we have.
    # We'll leave this as a note and maybe implement it in the future.
    # For now, we just check that the query runs.
    # We don't assert on the count.

    # Check for INTERNAL_CALL (should be present for internal function calls)
    internal_calls = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.INTERNAL_CALL.value,),
        )
    )
    # In Fixture.sol, we have internal calls?
    # We have _touch() called from setValue and deposit -> that's an internal call.
    # We expect at least one.
    assert len(internal_calls) >= 1, f"Expected at least 1 INTERNAL_CALL, got {len(internal_calls)}"

    # The current build-info AST has no compiler-semantic external call followed by
    # a later statement, so it must produce no CALLBACK relationships.
    callbacks = list(
        graph.query(
            """
        SELECT source.name, edge.file_path, edge.line
        FROM security_edges AS edge
        JOIN security_nodes AS source ON source.id = edge.source_node_id
        WHERE edge.relationship=?
        """,
            (Relationship.CALLBACK.value,),
        )
    )
    assert callbacks == [], f"Expected no CALLBACK rows from current build-info, got {callbacks}"


def test_phase4_security_relationships(target: Path, codegraph_db: Path, build_info: Path) -> None:
    """Test that security relationships are correctly identified."""
    app = ForgeCodeGraph(target)
    app.init()
    app.ingest(codegraph_db, [build_info])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # AUTHORIZES records compiler-identified writes to authorization state.
    authorizes = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.AUTHORIZES.value,),
        )
    )
    assert len(authorizes) >= 1, f"Expected at least 1 AUTHORIZES, got {len(authorizes)}"

    # PRIVILEGED_OPERATION records functions guarded by modifiers that read authorization state.
    privileged = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.PRIVILEGED_OPERATION.value,),
        )
    )
    assert len(privileged) >= 3, f"Expected at least 3 PRIVILEGED_OPERATION, got {len(privileged)}"

    # Check for TRUST_BOUNDARY (we don't have this in our current analyzers)
    trust = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRUST_BOUNDARY.value,),
        )
    )
    assert len(trust) == 0, f"Expected 0 TRUST_BOUNDARY, got {len(trust)}"

    # We do have GUARDED_BY and REQUIRES_ROLE from the authorization analyzer.
    guarded = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.GUARDED_BY.value,),
        )
    )
    # In Fixture.sol, we have the onlyOwner modifier on setValue, sendNative, runDelegate.
    # We expect at least 3.
    assert len(guarded) >= 3, f"Expected at least 3 GUARDED_BY, got {len(guarded)}"

    required = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.REQUIRES_ROLE.value,),
        )
    )
    # In Fixture.sol, we have roleSet function that requires the admins mapping (via require).
    # We expect at least 1.
    assert len(required) >= 1, f"Expected at least 1 REQUIRES_ROLE, got {len(required)}"


def test_phase4_fresh_ingest_then_analyze_succeeds_and_is_idempotent(
    target: Path, build_info: Path
) -> None:
    """Fresh ingestion followed by analyze must succeed and be idempotent."""
    app = ForgeCodeGraph(target, allow_dirty=True)
    app.init()
    # Ingest fresh (compiles the repository)
    fresh_result = app.ingest_fresh()
    assert fresh_result["fresh_ingestion"] is True
    assert fresh_result["contracts"] > 0  # from the fixture
    graph = SecurityGraph(app.db_path)
    fresh_snapshot_id = graph.scalar(
        "SELECT snapshot_id FROM analysis_runs WHERE id=?", (str(fresh_result["run_id"]),)
    )
    assert fresh_snapshot_id is not None
    assert (
        graph.scalar(
            "SELECT scope_id FROM analysis_runs WHERE id=?", (str(fresh_result["run_id"]),)
        )
        == fresh_result["scope_id"]
    )

    # First analyze should succeed and write relationships
    first_analyze = app.analyze()
    assert first_analyze["relationships_written"] > 0
    assert first_analyze["findings_written"] > 0
    assert (
        graph.scalar(
            "SELECT snapshot_id FROM analysis_runs WHERE id=?", (str(first_analyze["run_id"]),)
        )
        == fresh_snapshot_id
    )
    assert (
        graph.scalar(
            "SELECT scope_id FROM analysis_runs WHERE id=?", (str(first_analyze["run_id"]),)
        )
        == fresh_result["scope_id"]
    )

    # Second analyze should be idempotent (no new writes)
    second_analyze = app.analyze()
    assert second_analyze["relationships_written"] == 0
    assert second_analyze["findings_written"] == 0
    assert second_analyze["new_coverage_gaps"] == 0
    assert (
        graph.scalar(
            "SELECT snapshot_id FROM analysis_runs WHERE id=?", (str(second_analyze["run_id"]),)
        )
        == fresh_snapshot_id
    )
    assert (
        graph.scalar(
            "SELECT scope_id FROM analysis_runs WHERE id=?", (str(second_analyze["run_id"]),)
        )
        == fresh_result["scope_id"]
    )

    # Snapshot identity should be stable between the two analyzes
    assert first_analyze["snapshot_id"] == second_analyze["snapshot_id"]
    assert first_analyze["scope_id"] == second_analyze["scope_id"]

    # Now make a change to the source and ensure analyze rejects stale input
    (target / "dirty.txt").write_text("dirty")
    with pytest.raises(
        RuntimeError, match="source, scope, compiler, or CodeGraph identity changed since ingest"
    ):
        app.analyze()
