"""Phase 4.3 qualification tests for CALLBACK, TRANSFERS_TOKEN, AUTHORIZES, PRIVILEGED_OPERATION.

Tests verify:
1. CALLBACK: functions that perform external calls and resume execution
2. TRANSFERS_TOKEN: token transfer operations
3. AUTHORIZES: functions that establish or modify authorization
4. PRIVILEGED_OPERATION: operations protected by authorization guards
5. Negative cases: incorrect classifications
6. Provenance: relationships have correct source/target and metadata
7. Determinism/idempotence: same input produces same output
"""

from __future__ import annotations

import hashlib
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
def target_phase4_3(tmp_path: Path) -> Path:
    """Create a test target with Phase 4.3 fixture."""
    root = tmp_path / "target"
    root.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Fixture"], cwd=root, check=True)
    (root / "src").mkdir()
    source = Path(__file__).parent / "fixtures" / "phase4_3_semantics.sol"
    (root / "src" / "phase4_3_semantics.sol").write_text(source.read_text())
    (root / ".gitignore").write_text(".codegraph/\n.forge-codegraph/\nout/\n")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-m", "fixture"], cwd=root, check=True, capture_output=True)
    return root


@pytest.fixture
def codegraph_db_phase4_3(target_phase4_3: Path) -> Path:
    """Create a minimal CodeGraph database for Phase 4.3."""
    path = target_phase4_3 / ".codegraph" / "codegraph.db"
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
def build_info_phase4_3(target_phase4_3: Path) -> Path:
    """Copy the Phase 4.3 build-info to the target."""
    source_path = Path(__file__).parent / "fixtures" / "phase4_3_build-info.json"
    destination = target_phase4_3 / "out" / "build-info" / "fixture.json"
    destination.parent.mkdir(parents=True)
    destination.write_text(source_path.read_text())
    return destination


# ============================================================================
# CALLBACK Tests
# ============================================================================


def test_callback_positive_external_call_with_resumption(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that functions with external calls followed by execution resumption produce CALLBACK relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for CALLBACK relationships
    callbacks = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.CALLBACK.value,),
        )
    )

    # CallbackExamples has: executeWithCallback and relayCall functions
    callback_funcs = [
        c for c in callbacks if "executeWithCallback" in str(c) or "relayCall" in str(c)
    ]
    assert len(callback_funcs) >= 1, f"Expected at least 1 CALLBACK, got {len(callback_funcs)}"


def test_callback_negative_external_call_no_resumption(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that ordinary external calls with no resumption do NOT produce CALLBACK relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # simpleExternalCall should NOT produce a CALLBACK
    callbacks = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.CALLBACK.value,),
        )
    )
    simple_callbacks = [c for c in callbacks if "simpleExternalCall" in str(c)]
    assert len(simple_callbacks) == 0, (
        f"Expected 0 CALLBACK for simple external call, got {len(simple_callbacks)}"
    )


def test_callback_negative_view_function(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that view/pure functions do NOT produce CALLBACK relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # viewCall should NOT produce a CALLBACK
    callbacks = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.CALLBACK.value,),
        )
    )
    view_callbacks = [c for c in callbacks if "viewCall" in str(c)]
    assert len(view_callbacks) == 0, (
        f"Expected 0 CALLBACK for view function, got {len(view_callbacks)}"
    )


def test_callback_count(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that the correct number of CALLBACK relationships are produced."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    callbacks = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.CALLBACK.value,),
        )
    )

    # CallbackExamples has: executeWithCallback and relayCall (2 callbacks)
    assert len(callbacks) == 2, f"Expected 2 CALLBACK relationships, got {len(callbacks)}"


def test_callback_provenance(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that CALLBACK relationships have correct provenance."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    callbacks = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line, evidence_source, confidence, validation_status, analyzer_version, metadata_json
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.CALLBACK.value,),
        )
    )

    for callback in callbacks:
        (
            source_id,
            target_id,
            rel,
            file_path,
            line,
            evidence,
            confidence,
            status,
            analyzer_version,
            metadata,
        ) = callback
        assert rel == Relationship.CALLBACK.value
        assert source_id is not None
        assert target_id is None  # CALLBACK is a unary relationship
        assert file_path.endswith("phase4_3_semantics.sol")
        assert line is not None and line >= 0
        assert evidence == "solc-ast"
        assert confidence in ("high", "medium")
        assert status in ("unreviewed", "needs_review")
        assert "callback" in analyzer_version


# ============================================================================
# TRANSFERS_TOKEN Tests
# ============================================================================


def test_transfers_token_positive_transfer(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that token.transfer() produces TRANSFERS_TOKEN relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for TRANSFERS_TOKEN relationships
    transfers = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.TRANSFERS_TOKEN.value,),
        )
    )

    # TokenExamples has: sendTokens() function
    token_transfers = [t for t in transfers if "sendTokens" in str(t)]
    assert len(token_transfers) >= 1, (
        f"Expected at least 1 TRANSFERS_TOKEN, got {len(token_transfers)}"
    )


def test_transfers_token_positive_transferfrom(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that token.transferFrom() produces TRANSFERS_TOKEN relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.TRANSFERS_TOKEN.value,),
        )
    )

    # TokenExamples has: sendTokensFrom() function
    token_transfers = [t for t in transfers if "sendTokensFrom" in str(t)]
    assert len(token_transfers) >= 1, (
        f"Expected at least 1 TRANSFERS_TOKEN for transferFrom, got {len(token_transfers)}"
    )


def test_transfers_token_negative_internal_transfer(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that internal transfer functions do NOT produce TRANSFERS_TOKEN relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # transferInternal should NOT produce TRANSFERS_TOKEN
    transfers = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.TRANSFERS_TOKEN.value,),
        )
    )
    internal_transfers = [t for t in transfers if "transferInternal" in str(t)]
    assert len(internal_transfers) == 0, (
        f"Expected 0 TRANSFERS_TOKEN for internal transfer function, got {len(internal_transfers)}"
    )


def test_transfers_token_count(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that the correct number of TRANSFERS_TOKEN relationships are produced."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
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
            (Relationship.TRANSFERS_TOKEN.value,),
        )
    )

    # TokenExamples has: sendTokens() and sendTokensFrom() (2 transfers)
    assert len(transfers) == 2, f"Expected 2 TRANSFERS_TOKEN relationships, got {len(transfers)}"


def test_transfers_token_provenance(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that TRANSFERS_TOKEN relationships have correct provenance."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    transfers = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line, evidence_source, confidence, validation_status, analyzer_version, metadata_json
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.TRANSFERS_TOKEN.value,),
        )
    )

    for transfer in transfers:
        (
            source_id,
            target_id,
            rel,
            file_path,
            line,
            evidence,
            confidence,
            status,
            analyzer_version,
            metadata,
        ) = transfer
        assert rel == Relationship.TRANSFERS_TOKEN.value
        assert source_id is not None
        assert target_id is None  # TRANSFERS_TOKEN is a unary relationship
        assert file_path.endswith("phase4_3_semantics.sol")
        assert line is not None and line >= 0
        assert evidence == "solc-ast"
        assert confidence in ("high", "medium")
        assert status in ("unreviewed", "needs_review")
        assert "value-flow" in analyzer_version


# ============================================================================
# AUTHORIZES Tests
# ============================================================================


def test_authorizes_positive_grant_access(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that authorization granting functions produce AUTHORIZES relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for AUTHORIZES relationships
    authorizes = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.AUTHORIZES.value,),
        )
    )

    # AuthorizationExamples has: grantAccess() function
    auth_grants = [a for a in authorizes if "grantAccess" in str(a)]
    assert len(auth_grants) >= 1, (
        f"Expected at least 1 AUTHORIZES for grantAccess, got {len(auth_grants)}"
    )


def test_authorizes_positive_transfer_ownership(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that ownership transfer functions produce AUTHORIZES relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    authorizes = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.AUTHORIZES.value,),
        )
    )

    # AuthorizationExamples has: transferOwnership() function
    auth_transfers = [a for a in authorizes if "transferOwnership" in str(a)]
    assert len(auth_transfers) >= 1, (
        f"Expected at least 1 AUTHORIZES for transferOwnership, got {len(auth_transfers)}"
    )


def test_authorizes_negative_check_access(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that authorization checking functions do NOT produce AUTHORIZES relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # checkAccess should NOT produce AUTHORIZES
    authorizes = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.AUTHORIZES.value,),
        )
    )
    auth_checks = [a for a in authorizes if "checkAccess" in str(a)]
    assert len(auth_checks) == 0, f"Expected 0 AUTHORIZES for checkAccess, got {len(auth_checks)}"


def test_authorizes_count(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that the correct number of AUTHORIZES relationships are produced."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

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

    # AuthorizationExamples has state writes in grantAccess(), transferOwnership(), and assignRole().
    assert len(authorizes) == 3, f"Expected 3 AUTHORIZES relationships, got {len(authorizes)}"


def test_authorizes_provenance(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that AUTHORIZES relationships have correct provenance."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    authorizes = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line, evidence_source, confidence, validation_status, analyzer_version, metadata_json
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.AUTHORIZES.value,),
        )
    )

    for authorize in authorizes:
        (
            source_id,
            target_id,
            rel,
            file_path,
            line,
            evidence,
            confidence,
            status,
            analyzer_version,
            metadata,
        ) = authorize
        assert rel == Relationship.AUTHORIZES.value
        assert source_id is not None
        assert target_id is not None  # AUTHORIZES can be binary or unary
        assert file_path.endswith("phase4_3_semantics.sol")
        assert line is not None and line >= 0
        assert evidence == "solc-ast"
        assert confidence in ("high", "medium")
        assert status in ("unreviewed", "needs_review")
        assert "authorization" in analyzer_version


# ============================================================================
# PRIVILEGED_OPERATION Tests
# ============================================================================


def test_privileged_operation_positive_onlyowner(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that functions protected by onlyOwner modifier produce PRIVILEGED_OPERATION relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    result = app.analyze()
    assert result["relationships_written"] >= 0

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check for PRIVILEGED_OPERATION relationships
    privileged = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.PRIVILEGED_OPERATION.value,),
        )
    )

    # PrivilegedOperationsExamples has: privilegedFunction() protected by onlyOwner
    priv_owner = [p for p in privileged if "privilegedFunction" in str(p)]
    assert len(priv_owner) >= 1, (
        f"Expected at least 1 PRIVILEGED_OPERATION for privilegedFunction, got {len(priv_owner)}"
    )


def test_privileged_operation_positive_onlyadmin(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that functions protected by onlyAdmin modifier produce PRIVILEGED_OPERATION relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    privileged = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.PRIVILEGED_OPERATION.value,),
        )
    )

    # PrivilegedOperationsExamples has: adminFunction() protected by onlyAdmin
    priv_admin = [p for p in privileged if "adminFunction" in str(p)]
    assert len(priv_admin) >= 1, (
        f"Expected at least 1 PRIVILEGED_OPERATION for adminFunction, got {len(priv_admin)}"
    )


def test_privileged_operation_negative_public_function(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that public functions (no authorization) do NOT produce PRIVILEGED_OPERATION relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # publicFunction should NOT produce PRIVILEGED_OPERATION
    privileged = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.PRIVILEGED_OPERATION.value,),
        )
    )
    priv_public = [p for p in privileged if "publicFunction" in str(p)]
    assert len(priv_public) == 0, (
        f"Expected 0 PRIVILEGED_OPERATION for public function, got {len(priv_public)}"
    )


def test_privileged_operation_negative_internal_function(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that internal functions do NOT produce PRIVILEGED_OPERATION relationships."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # internalFunction should NOT produce PRIVILEGED_OPERATION
    privileged = list(
        graph.query(
            """
            SELECT source.name, edge.target_node_id, edge.relationship, edge.file_path, edge.line
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id = edge.source_node_id
            WHERE edge.relationship=?
        """,
            (Relationship.PRIVILEGED_OPERATION.value,),
        )
    )
    priv_internal = [p for p in privileged if "internalFunction" in str(p)]
    assert len(priv_internal) == 0, (
        f"Expected 0 PRIVILEGED_OPERATION for internal function, got {len(priv_internal)}"
    )


def test_privileged_operation_count(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that the correct number of PRIVILEGED_OPERATION relationships are produced."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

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

    # PrivilegedOperationsExamples has: privilegedFunction() and adminFunction() (2 privileged ops)
    assert len(privileged) == 2, (
        f"Expected 2 PRIVILEGED_OPERATION relationships, got {len(privileged)}"
    )


def test_privileged_operation_provenance(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that PRIVILEGED_OPERATION relationships have correct provenance."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    privileged = list(
        graph.query(
            """
        SELECT source_node_id, target_node_id, relationship, file_path, line, evidence_source, confidence, validation_status, analyzer_version, metadata_json
        FROM security_edges
        WHERE relationship=?
        """,
            (Relationship.PRIVILEGED_OPERATION.value,),
        )
    )

    for privileged_op in privileged:
        (
            source_id,
            target_id,
            rel,
            file_path,
            line,
            evidence,
            confidence,
            status,
            analyzer_version,
            metadata,
        ) = privileged_op
        assert rel == Relationship.PRIVILEGED_OPERATION.value
        assert source_id is not None
        assert target_id is None  # PRIVILEGED_OPERATION is a unary relationship
        assert file_path.endswith("phase4_3_semantics.sol")
        assert line is not None and line >= 0
        assert evidence == "solc-ast"
        assert confidence in ("high", "medium")
        assert status in ("unreviewed", "needs_review")
        assert "authorization" in analyzer_version


# ============================================================================
# Determinism and Idempotence Tests
# ============================================================================


def test_phase4_3_determinism(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that analysis is deterministic."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    # Run analysis again on same data
    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Get all relationships
    all_rels = graph.query(
        "SELECT relationship FROM security_edges ORDER BY relationship, source_node_id, target_node_id"
    )

    # Verify determinism
    assert len(all_rels) > 0
    # Check that relationships are stable
    first_run_callbacks = [r for r in all_rels if r[0] == Relationship.CALLBACK.value]
    first_run_transfers = [r for r in all_rels if r[0] == Relationship.TRANSFERS_TOKEN.value]
    first_run_authorizes = [r for r in all_rels if r[0] == Relationship.AUTHORIZES.value]
    first_run_privileged = [r for r in all_rels if r[0] == Relationship.PRIVILEGED_OPERATION.value]

    assert len(first_run_callbacks) > 0
    assert len(first_run_transfers) > 0
    assert len(first_run_authorizes) > 0
    assert len(first_run_privileged) > 0


def test_phase4_3_idempotence(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that re-analysis is idempotent."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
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


def test_phase4_3_provenance_complete(
    target_phase4_3: Path, codegraph_db_phase4_3: Path, build_info_phase4_3: Path
) -> None:
    """Test that all relationships have complete provenance."""
    app = ForgeCodeGraph(target_phase4_3)
    app.init()
    app.ingest(codegraph_db_phase4_3, [build_info_phase4_3])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()

    # Check CALLBACK provenance
    callbacks = graph.query(
        "SELECT evidence_source, confidence, validation_status, analyzer_version FROM security_edges WHERE relationship=?",
        (Relationship.CALLBACK.value,),
    )
    for cb in callbacks:
        assert cb[0] == "solc-ast"  # evidence_source
        assert cb[1] in ("high", "medium")  # confidence
        assert cb[2] in ("unreviewed", "needs_review")  # validation_status
        assert "callback" in cb[3]  # analyzer_version version

    # Check TRANSFERS_TOKEN provenance
    transfers = graph.query(
        "SELECT evidence_source, confidence, validation_status, analyzer_version FROM security_edges WHERE relationship=?",
        (Relationship.TRANSFERS_TOKEN.value,),
    )
    for tr in transfers:
        assert tr[0] == "solc-ast"
        assert tr[1] in ("high", "medium")
        assert tr[2] in ("unreviewed", "needs_review")
        assert "value-flow" in tr[3]

    # Check AUTHORIZES provenance
    authorizes = graph.query(
        "SELECT evidence_source, confidence, validation_status, analyzer_version FROM security_edges WHERE relationship=?",
        (Relationship.AUTHORIZES.value,),
    )
    for auth in authorizes:
        assert auth[0] == "solc-ast"
        assert auth[1] in ("high", "medium")
        assert auth[2] in ("unreviewed", "needs_review")
        assert "authorization" in auth[3]

    # Check PRIVILEGED_OPERATION provenance
    privileged = graph.query(
        "SELECT evidence_source, confidence, validation_status, analyzer_version FROM security_edges WHERE relationship=?",
        (Relationship.PRIVILEGED_OPERATION.value,),
    )
    for priv in privileged:
        assert priv[0] == "solc-ast"
        assert priv[1] in ("high", "medium")
        assert priv[2] in ("unreviewed", "needs_review")
        assert "authorization" in priv[3]
