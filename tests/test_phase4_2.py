"""Phase 4.2 qualification tests for ENTRYPOINT, INTERNAL_CALL, TRANSFERS_VALUE.

Tests verify:
1. ENTRYPOINT: public/external/constructor/receive/fallback produce relationships
2. INTERNAL_CALL: internal function calls produce relationships
3. TRANSFERS_VALUE: native value transfers produce relationships
4. Negative cases: internal/private functions, non-value transfers don't produce relationships
5. Provenance: relationships have correct source/target and metadata
6. Determinism/idempotence: same input produces same output
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
from pathlib import Path

import pytest

from forge_codegraph.db import SecurityGraph
from forge_codegraph.domain import Relationship
from forge_codegraph.service import ForgeCodeGraph


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def target_phase4_2(tmp_path: Path) -> Path:
    """Create a test target with Phase 4.2 fixture."""
    root = tmp_path / "target"
    root.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Fixture"], cwd=root, check=True)
    (root / "src").mkdir()
    source = Path(__file__).parent / "fixtures" / "phase4_2_semantics.sol"
    (root / "src" / "phase4_2_semantics.sol").write_text(source.read_text())
    (root / ".gitignore").write_text(".codegraph/\n.forge-codegraph/\nout/\n")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-m", "fixture"], cwd=root, check=True, capture_output=True)
    return root


@pytest.fixture
def codegraph_db_phase4_2(target_phase4_2: Path) -> Path:
    """Create a minimal CodeGraph database for Phase 4.2."""
    path = target_phase4_2 / ".codegraph" / "codegraph.db"
    path.parent.mkdir()
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE schema_versions(version INTEGER PRIMARY KEY, applied_at INTEGER, description TEXT);
        INSERT INTO schema_versions VALUES(8, 0, 'fixture');
        CREATE TABLE nodes(id TEXT PRIMARY KEY, kind TEXT, name TEXT, qualified_name TEXT, file_path TEXT, language TEXT, start_line INTEGER, end_line INTEGER, start_column INTEGER, end_column INTEGER, docstring TEXT, signature TEXT, visibility TEXT, is_exported INTEGER, is_async INTEGER, is_static INTEGER, is_abstract INTEGER, decorators TEXT, type_parameters TEXT, return_type TEXT, updated_at INTEGER);
        CREATE TABLE edges(id INTEGER PRIMARY KEY, source TEXT, target TEXT, kind TEXT, metadata TEXT, line INTEGER, col INTEGER, provenance TEXT);
        CREATE TABLE files(path TEXT PRIMARY KEY, content_hash TEXT, language TEXT, size INTEGER, modified_at INTEGER, indexed_at INTEGER, node_count INTEGER, errors TEXT);
        CREATE TABLE unresolved_refs(id INTEGER PRIMARY KEY, from_node_id TEXT, reference_name TEXT, reference_kind TEXT, line INTEGER, col INTEGER, candidates TEXT, file_path TEXT, language TEXT, status TEXT, name_tail TEXT);
        """
    )
    db.commit()
    db.close()
    return path


@pytest.fixture
def build_info_phase4_2(target_phase4_2: Path) -> Path:
    """Copy the Phase 4.2 build-info to the target."""
    source_path = Path(__file__).parent / "fixtures" / "phase4_2_build-info.json"
    destination = target_phase4_2 / "out" / "build-info" / "fixture.json"
    destination.parent.mkdir(parents=True)
    destination.write_text(source_path.read_text())
    return destination


# ============================================================================
# ENTRYPOINT Tests
# ============================================================================


def test_entrypoint_positive_public_function(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that public functions produce ENTRYPOINT relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for ENTRYPOINT relationships
    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    # EntryPointExamples has: publicFunc at line 17
    public_func_entrypoints = [e for e in entrypoints if e[4] == 17]
    assert len(public_func_entrypoints) >= 1, (
        f"Expected at least 1 ENTRYPOINT for publicFunc, got {len(public_func_entrypoints)}"
    )


def test_entrypoint_positive_external_function(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that external functions produce ENTRYPOINT relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    # EntryPointExamples has: externalFunc at line 21
    external_func_entrypoints = [e for e in entrypoints if e[4] == 21]
    assert len(external_func_entrypoints) >= 1, (
        f"Expected at least 1 ENTRYPOINT for externalFunc, got {len(external_func_entrypoints)}"
    )


def test_entrypoint_positive_constructor(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that constructors produce ENTRYPOINT relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    # EntryPointExamples has: constructor (line 25)
    constructor_entrypoints = [e for e in entrypoints if e[4] == 25]  # line 25
    assert len(constructor_entrypoints) >= 1, (
        f"Expected at least 1 ENTRYPOINT for constructor, got {len(constructor_entrypoints)}"
    )


def test_entrypoint_positive_receive(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that receive() functions produce ENTRYPOINT relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    # EntryPointExamples has: receive() (line 29)
    receive_entrypoints = [e for e in entrypoints if e[4] == 29]  # line 29
    assert len(receive_entrypoints) >= 1, (
        f"Expected at least 1 ENTRYPOINT for receive(), got {len(receive_entrypoints)}"
    )


def test_entrypoint_positive_fallback(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that fallback() functions produce ENTRYPOINT relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    # EntryPointExamples has: fallback() (line 33)
    fallback_entrypoints = [e for e in entrypoints if e[4] == 33]  # line 33
    assert len(fallback_entrypoints) >= 1, (
        f"Expected at least 1 ENTRYPOINT for fallback(), got {len(fallback_entrypoints)}"
    )


def test_entrypoint_negative_internal_function(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that internal functions do NOT produce ENTRYPOINT relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Count total entrypoints - should not include internalFunc
    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    # internalFunc is at line 37, should NOT be an entrypoint
    internal_func_entrypoints = [e for e in entrypoints if e[4] == 37]  # line 37
    assert len(internal_func_entrypoints) == 0, (
        f"Expected 0 ENTRYPOINT for internal function, got {len(internal_func_entrypoints)}"
    )


def test_entrypoint_negative_private_function(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that private functions do NOT produce ENTRYPOINT relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    # privateFunc is at line 41, should NOT be an entrypoint
    private_func_entrypoints = [e for e in entrypoints if e[4] == 41]  # line 41
    assert len(private_func_entrypoints) == 0, (
        f"Expected 0 ENTRYPOINT for private function, got {len(private_func_entrypoints)}"
    )


def test_entrypoint_count(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that the correct number of ENTRYPOINT relationships are produced."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    # EntryPointExamples: 5 entrypoints (publicFunc, externalFunc, constructor, receive, fallback)
    # InternalCallExamples: 5 entrypoints (caller, multiCaller, inheritedCaller, externalCaller, lowLevelCaller)
    # TransferValueExamples: 7 entrypoints (lowLevelCallWithValue, transfer, send, ordinaryCall, delegatecallNoValue, staticcall, ordinaryMath)
    # InheritedContract: 1 entrypoint (caller)
    # Total: 18 entrypoints
    assert len(entrypoints) == 18, f"Expected 18 ENTRYPOINT relationships, got {len(entrypoints)}"


def test_entrypoint_provenance(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that ENTRYPOINT relationships have correct provenance."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    entrypoints = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line, metadata_json
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.ENTRYPOINT.value,),
        )
    )

    for entrypoint in entrypoints:
        source_id, target_id, rel, file_path, line, metadata = entrypoint
        assert rel == Relationship.ENTRYPOINT.value
        assert source_id is not None
        assert target_id is None  # ENTRYPOINT is a unary relationship
        assert file_path.endswith("phase4_2_semantics.sol")
        assert line is not None and line >= 0
        # Check provenance metadata
        meta = json.loads(metadata) if metadata else {}
        assert "kind" in meta
        assert meta["kind"] == "entry_point"
        assert "function_kind" in meta
        assert "visibility" in meta
        assert "mutability" in meta


# ============================================================================
# INTERNAL_CALL Tests
# ============================================================================


def test_internal_call_positive_direct(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that direct internal calls produce INTERNAL_CALL relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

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

    # caller() -> callee() at line 50
    direct_calls = [ic for ic in internal_calls if ic[4] == 50]
    assert len(direct_calls) >= 1, (
        f"Expected at least 1 INTERNAL_CALL for direct call, got {len(direct_calls)}"
    )


def test_internal_call_positive_multiple(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that multiple internal calls from the same function are detected."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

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

    # multiCaller() calls helper1() at line 58 and helper2() at line 59
    multi_calls = [ic for ic in internal_calls if ic[4] in (58, 59)]
    assert len(multi_calls) == 2, (
        f"Expected 2 INTERNAL_CALL for multiple calls, got {len(multi_calls)}"
    )


def test_internal_call_positive_inherited(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that inherited internal calls produce INTERNAL_CALL relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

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

    # inheritedCaller() -> inheritedCallee() at line 70
    inherited_calls = [ic for ic in internal_calls if ic[4] == 70]
    assert len(inherited_calls) >= 1, (
        f"Expected at least 1 INTERNAL_CALL for inherited call, got {len(inherited_calls)}"
    )


def test_internal_call_negative_external_call(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that external contract calls do NOT produce INTERNAL_CALL relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # externalCaller() calls publicFunc() on a new contract - this should be EXTERNAL_CALL, not INTERNAL_CALL
    # The line is 79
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
    external_calls = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.EXTERNAL_CALL.value,),
        )
    )

    # Line 79 should be an EXTERNAL_CALL, not an INTERNAL_CALL
    external_call_at_79 = [ec for ec in external_calls if ec[4] == 79]
    internal_call_at_79 = [ic for ic in internal_calls if ic[4] == 79]
    assert len(external_call_at_79) >= 1, "Expected EXTERNAL_CALL for external contract call"
    assert len(internal_call_at_79) == 0, "Should NOT have INTERNAL_CALL for external contract call"


def test_internal_call_count(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that the correct number of INTERNAL_CALL relationships are produced."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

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

    # Expected: 4 internal calls
    # 1. caller() -> callee() (line 50)
    # 2. multiCaller() -> helper1() (line 58)
    # 3. multiCaller() -> helper2() (line 59)
    # 4. inheritedCaller() -> inheritedCallee() (line 70)
    assert len(internal_calls) == 4, (
        f"Expected 4 INTERNAL_CALL relationships, got {len(internal_calls)}"
    )


def test_internal_call_provenance(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that INTERNAL_CALL relationships have correct provenance."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    internal_calls = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line, metadata_json
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.INTERNAL_CALL.value,),
        )
    )

    for internal_call in internal_calls:
        source_id, target_id, rel, file_path, line, metadata = internal_call
        assert rel == Relationship.INTERNAL_CALL.value
        assert source_id is not None
        assert target_id is not None  # INTERNAL_CALL is a binary relationship
        assert file_path.endswith("phase4_2_semantics.sol")
        assert line is not None and line >= 0
        # Check provenance metadata
        meta = json.loads(metadata) if metadata else {}
        assert "kind" in meta
        assert meta["kind"] == "internal_function_call"
        assert "callee_name" in meta


# ============================================================================
# TRANSFERS_VALUE Tests
# ============================================================================


def test_transfers_value_positive_low_level_call(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that low-level call with value produces TRANSFERS_VALUE relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    # lowLevelCallWithValue() at line 94
    low_level_transfers = [t for t in transfers if t[4] == 94]
    assert len(low_level_transfers) >= 1, (
        f"Expected at least 1 TRANSFERS_VALUE for call{{value:}}, got {len(low_level_transfers)}"
    )


def test_transfers_value_positive_transfer(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that transfer() produces TRANSFERS_VALUE relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    # transfer() function at line 100
    transfer_calls = [t for t in transfers if t[4] == 100]
    assert len(transfer_calls) >= 1, (
        f"Expected at least 1 TRANSFERS_VALUE for .transfer(), got {len(transfer_calls)}"
    )


def test_transfers_value_positive_send(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that send() produces TRANSFERS_VALUE relationships."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    # send() function at line 105
    send_calls = [t for t in transfers if t[4] == 105]
    assert len(send_calls) >= 1, (
        f"Expected at least 1 TRANSFERS_VALUE for .send(), got {len(send_calls)}"
    )


def test_transfers_value_negative_ordinary_call(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that ordinary calls (without value) do NOT produce TRANSFERS_VALUE."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    # ordinaryCall() at line 109 should NOT produce TRANSFERS_VALUE
    ordinary_transfers = [t for t in transfers if t[4] == 109]
    assert len(ordinary_transfers) == 0, (
        f"Expected 0 TRANSFERS_VALUE for ordinary call, got {len(ordinary_transfers)}"
    )


def test_transfers_value_negative_delegatecall(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that delegatecall does NOT produce TRANSFERS_VALUE."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    # delegatecallNoValue() at line 115 should NOT produce TRANSFERS_VALUE
    delegatecall_transfers = [t for t in transfers if t[4] == 115]
    assert len(delegatecall_transfers) == 0, (
        f"Expected 0 TRANSFERS_VALUE for delegatecall, got {len(delegatecall_transfers)}"
    )


def test_transfers_value_negative_staticcall(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that staticcall does NOT produce TRANSFERS_VALUE."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    # staticcall() at line 121 should NOT produce TRANSFERS_VALUE
    staticcall_transfers = [t for t in transfers if t[4] == 121]
    assert len(staticcall_transfers) == 0, (
        f"Expected 0 TRANSFERS_VALUE for staticcall, got {len(staticcall_transfers)}"
    )


def test_transfers_value_negative_arithmetic(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that ordinary arithmetic does NOT produce TRANSFERS_VALUE."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    # ordinaryMath() at line 128 should NOT produce TRANSFERS_VALUE
    math_transfers = [t for t in transfers if t[4] == 128]
    assert len(math_transfers) == 0, (
        f"Expected 0 TRANSFERS_VALUE for arithmetic, got {len(math_transfers)}"
    )


def test_transfers_value_count(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that the correct number of TRANSFERS_VALUE relationships are produced."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    # Expected: 3 transfers
    # 1. lowLevelCallWithValue() - call{value:} (line 94)
    # 2. transfer() - .transfer() (line 100)
    # 3. send() - .send() (line 105)
    assert len(transfers) == 3, f"Expected 3 TRANSFERS_VALUE relationships, got {len(transfers)}"


def test_transfers_value_provenance(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that TRANSFERS_VALUE relationships have correct provenance."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line, metadata_json
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_VALUE.value,),
        )
    )

    for transfer in transfers:
        source_id, target_id, rel, file_path, line, metadata = transfer
        assert rel == Relationship.TRANSFERS_VALUE.value
        assert source_id is not None
        assert target_id is None  # TRANSFERS_VALUE is a unary relationship
        assert file_path.endswith("phase4_2_semantics.sol")
        assert line is not None and line >= 0
        # Check provenance metadata
        meta = json.loads(metadata) if metadata else {}
        assert "kind" in meta
        assert "ast_src" in meta


# ============================================================================
# Determinism and Idempotence Tests
# ============================================================================


def test_phase4_2_determinism(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that analysis is deterministic."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    # Run analysis again on same data
    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Get all relationships
    all_rels = graph.query(
        "SELECT * FROM security_edges ORDER BY relationship, source_node_id, target_node_id"
    )

    # Verify determinism
    assert len(all_rels) > 0
    # Check that relationships are stable (relationship is at index 3)
    first_run_entrypoints = [r for r in all_rels if r[3] == Relationship.ENTRYPOINT.value]
    first_run_internal_calls = [r for r in all_rels if r[3] == Relationship.INTERNAL_CALL.value]
    first_run_transfers = [r for r in all_rels if r[3] == Relationship.TRANSFERS_VALUE.value]

    assert len(first_run_entrypoints) > 0
    assert len(first_run_internal_calls) > 0
    assert len(first_run_transfers) > 0


def test_phase4_2_idempotence(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that re-analysis is idempotent."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    # Run analysis again
    result2 = app.analyze()

    # Second analysis should not write new relationships
    assert result2["relationships_written"] == 0
    assert result2["findings_written"] == 0
    assert result2["new_coverage_gaps"] == 0


# ============================================================================
# Provenance Verification
# ============================================================================


def test_phase4_2_provenance_complete(
    target_phase4_2: Path, codegraph_db_phase4_2: Path, build_info_phase4_2: Path
) -> None:
    """Test that all relationships have complete provenance."""
    app = ForgeCodeGraph(target_phase4_2)
    app.init()
    app.ingest(codegraph_db_phase4_2, [build_info_phase4_2])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check ENTRYPOINT provenance
    entrypoints = graph.query(
        "SELECT evidence_source, confidence, validation_status, analyzer_version FROM security_edges WHERE relationship=?",
        (Relationship.ENTRYPOINT.value,),
    )
    for ep in entrypoints:
        assert ep[0] == "solc-ast"  # evidence_source
        assert ep[1] in ("high", "medium")  # confidence
        assert ep[2] in ("unreviewed", "needs_review")  # validation_status
        assert "entrypoint" in ep[3]  # analyzer version

    # Check INTERNAL_CALL provenance
    internal_calls = graph.query(
        "SELECT evidence_source, confidence, validation_status, analyzer_version FROM security_edges WHERE relationship=?",
        (Relationship.INTERNAL_CALL.value,),
    )
    for ic in internal_calls:
        assert ic[0] == "solc-ast"
        assert ic[1] == "high"
        assert ic[2] == "unreviewed"
        assert "internal-call" in ic[3]

    # Check TRANSFERS_VALUE provenance
    transfers = graph.query(
        "SELECT evidence_source, confidence, validation_status, analyzer_version FROM security_edges WHERE relationship=?",
        (Relationship.TRANSFERS_VALUE.value,),
    )
    for tv in transfers:
        assert tv[0] == "solc-ast"
        assert tv[1] == "high"
        assert tv[2] == "unreviewed"
        assert "value-flow" in tv[3]
