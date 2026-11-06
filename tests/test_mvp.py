from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from forge_codegraph.adapters.codegraph import CodeGraphAdapter, IncompatibleCodeGraphSchema
from forge_codegraph.adapters.compiler import ArtifactError, CompilerArtifactAdapter
from forge_codegraph.analyzers.external_call import analyze_external_calls
from forge_codegraph.db import SecurityGraph
from forge_codegraph.domain import (
    ContractFact,
    FunctionFact,
    SourceLocation,
    StateVariableFact,
)
from forge_codegraph.service import ForgeCodeGraph, UnsafeTarget
from forge_codegraph.snapshot import DirtySourceError


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sqlite_boundary_snapshot(path: Path) -> dict[str, str]:
    return {
        candidate.name: digest(candidate)
        for candidate in sorted(path.parent.glob(f"{path.name}*"))
        if candidate.is_file()
    }


def test_schema_creation_and_migration(target: Path) -> None:
    graph = SecurityGraph(target / ".forge-codegraph/graph/security.db")
    graph.migrate()
    assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 11
    expected = {
        "engagements",
        "repositories",
        "codegraph_nodes",
        "security_nodes",
        "security_edges",
        "evidence",
        "coverage_gaps",
        "security_findings",
        "audit_coverage_events",
        "audit_coverage_event_references",
        "analysis_runs",
        "source_snapshots",
        "snapshot_files",
        "scopes",
        "compilation_units",
        "codegraph_files",
        "codegraph_edges",
        "codegraph_unresolved",
        "compiler_codegraph_crosswalk",
        "abi_compiler_crosswalk",
        "analysis_run_security_nodes",
        "analysis_run_security_edges",
        "analysis_run_coverage_gaps",
        "analysis_run_structural_entities",
    }
    actual = {row[0] for row in graph.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert expected <= actual


def test_transaction_defers_bulk_write_commit_until_exit(target: Path) -> None:
    graph = SecurityGraph(target / ".forge-codegraph/graph/security.db")
    graph.migrate()
    observer = sqlite3.connect(graph.path)
    with graph.transaction():
        graph.execute(
            """
            INSERT INTO engagements(id, target_path, metadata_json)
            VALUES('bulk-test', '/bulk-test', '{}')
            """
        )
        assert observer.execute("SELECT COUNT(*) FROM engagements").fetchone()[0] == 0
    assert observer.execute("SELECT COUNT(*) FROM engagements").fetchone()[0] == 1
    observer.close()


def test_codegraph_adapter_is_read_only_and_preserves_fields(codegraph_db: Path) -> None:
    before = digest(codegraph_db)
    with CodeGraphAdapter(codegraph_db) as adapter:
        assert adapter.schema_version == 8
        node = list(adapter.nodes())[0]
        assert (node.id, node.file_path, node.start_line) == ("cg-fixture", "src/Fixture.sol", 5)
        with pytest.raises(sqlite3.OperationalError):
            adapter.connection.execute("DELETE FROM nodes")
    assert digest(codegraph_db) == before


def test_unsupported_codegraph_schema(tmp_path: Path) -> None:
    path = tmp_path / "bad.db"
    sqlite3.connect(path).close()
    with pytest.raises(IncompatibleCodeGraphSchema, match="missing"):
        CodeGraphAdapter(path)


def test_artifact_parsing_and_locations(target: Path, build_info: Path) -> None:
    bundle = CompilerArtifactAdapter(target, [build_info]).load()
    assert bundle.compiler_version == "0.8.24"
    assert bundle.settings["optimizer"]["enabled"] is True
    assert bundle.remappings == ("@lib/=lib/",)
    assert bundle.contracts[0].source_path == "src/Fixture.sol"
    functions = {f.name: f for f in bundle.contracts[0].functions}
    assert functions["setValue"].visibility == "public"
    assert functions["callRemote"].visibility == "external"
    assert functions["deposit"].mutability == "payable"
    assert functions["setValue"].location.line is not None
    assert functions["setValue"].location.line > 0


def test_storage_array_push_is_not_classified_as_external_call() -> None:
    location = SourceLocation("src/ArrayFixture.sol", 10, 4)
    function = FunctionFact(
        ast_id=2,
        name="append",
        kind="function",
        visibility="external",
        mutability="nonpayable",
        location=location,
        modifiers=(),
        ast={
            "nodeType": "FunctionDefinition",
            "body": {
                "nodeType": "Block",
                "statements": [
                    {
                        "nodeType": "ExpressionStatement",
                        "expression": {
                            "nodeType": "FunctionCall",
                            "expression": {
                                "nodeType": "MemberAccess",
                                "memberName": "push",
                                "typeDescriptions": {
                                    "typeIdentifier": "t_function_arraypush_nonpayable"
                                },
                                "expression": {
                                    "nodeType": "Identifier",
                                    "name": "items",
                                    "referencedDeclaration": 1,
                                },
                            },
                            "arguments": [{"nodeType": "Literal", "value": "1"}],
                        },
                    }
                ],
            },
        },
    )
    contract = ContractFact(
        ast_id=3,
        name="ArrayFixture",
        source_path="src/ArrayFixture.sol",
        location=location,
        functions=(function,),
        variables=(StateVariableFact(1, "items", "internal", location),),
        modifiers=(),
        abi=(),
        storage_layout={},
    )
    analysis = analyze_external_calls(contract)
    facts, gaps = analysis.relationships, analysis.gaps
    assert list(facts) == []
    assert list(gaps) == []


def test_internal_library_member_call_is_not_classified_as_external_call() -> None:
    location = SourceLocation("src/SetFixture.sol", 10, 4)
    function = FunctionFact(
        ast_id=2,
        name="has",
        kind="function",
        visibility="external",
        mutability="view",
        location=location,
        modifiers=(),
        ast={
            "nodeType": "FunctionDefinition",
            "body": {
                "nodeType": "Block",
                "statements": [
                    {
                        "nodeType": "Return",
                        "expression": {
                            "nodeType": "FunctionCall",
                            "expression": {
                                "nodeType": "MemberAccess",
                                "memberName": "contains",
                                "referencedDeclaration": 99,
                                "typeDescriptions": {"typeIdentifier": "t_function_internal_view"},
                                "expression": {
                                    "nodeType": "Identifier",
                                    "name": "items",
                                    "referencedDeclaration": 1,
                                },
                            },
                            "arguments": [{"nodeType": "Identifier", "name": "item"}],
                        },
                    }
                ],
            },
        },
    )
    contract = ContractFact(
        ast_id=3,
        name="SetFixture",
        source_path="src/SetFixture.sol",
        location=location,
        functions=(function,),
        variables=(StateVariableFact(1, "items", "internal", location),),
        modifiers=(),
        abi=(),
        storage_layout={},
    )
    analysis = analyze_external_calls(contract)
    facts, gaps = analysis.relationships, analysis.gaps
    assert list(facts) == []
    assert len(gaps) == 1
    assert "transitive effect analysis" in gaps[0]


def test_compiler_external_call_through_storage_struct_is_recorded_unresolved() -> None:
    location = SourceLocation("src/StructFixture.sol", 20, 8)
    function = FunctionFact(
        ast_id=2,
        name="balance",
        kind="function",
        visibility="external",
        mutability="view",
        location=location,
        modifiers=(),
        ast={
            "nodeType": "FunctionDefinition",
            "body": {
                "nodeType": "Block",
                "statements": [
                    {
                        "nodeType": "Return",
                        "expression": {
                            "nodeType": "FunctionCall",
                            "expression": {
                                "nodeType": "MemberAccess",
                                "memberName": "balanceOf",
                                "typeDescriptions": {"typeIdentifier": "t_function_external_view"},
                                "expression": {
                                    "nodeType": "MemberAccess",
                                    "memberName": "USDC",
                                    "expression": {
                                        "nodeType": "Identifier",
                                        "name": "store",
                                    },
                                },
                            },
                            "arguments": [{"nodeType": "Identifier", "name": "account"}],
                        },
                    }
                ],
            },
        },
    )
    contract = ContractFact(
        ast_id=3,
        name="StructFixture",
        source_path="src/StructFixture.sol",
        location=location,
        functions=(function,),
        variables=(),
        modifiers=(),
        abi=(),
        storage_layout={},
    )
    analysis = analyze_external_calls(contract)
    facts, gaps = analysis.relationships, analysis.gaps
    assert len(facts) == 1
    assert facts[0].relationship.value == "external_call"
    assert facts[0].target_key is None
    assert facts[0].unresolved_target == "USDC"
    assert facts[0].confidence.value == "high"
    assert facts[0].validation_status.value == "unresolved"
    assert len(gaps) == 1


def test_malformed_artifact_is_rejected(target: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    with pytest.raises(ArtifactError, match="malformed"):
        CompilerArtifactAdapter(target, [bad]).load()


def test_legacy_ingest_materializes_snapshot_and_compilation_unit_provenance(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    """Legacy compiler facts retain valid snapshot and compilation-unit parents."""
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    snapshot_id = str(ingest["snapshot_id"])
    contract = next(
        item
        for item in CompilerArtifactAdapter(target, [build_info]).load().contracts
        if item.name == "Fixture"
    )

    graph = SecurityGraph(app.db_path)
    assert graph.scalar("SELECT COUNT(*) FROM source_snapshots WHERE id=?", (snapshot_id,)) == 1
    assert (
        graph.scalar("SELECT snapshot_id FROM analysis_runs WHERE id=?", (str(ingest["run_id"]),))
        == snapshot_id
    )
    assert (
        graph.scalar(
            "SELECT snapshot_id FROM compilation_units WHERE id=?",
            (contract.compilation_unit_id,),
        )
        == snapshot_id
    )


def test_legacy_ingest_snapshot_identity_changes_with_provenance_inputs(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    """Distinct compiler and CodeGraph evidence must create distinct snapshots."""
    app = ForgeCodeGraph(target)
    first = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    first_snapshot_id = str(first["snapshot_id"])
    first_unit_ids = [
        unit.id for unit in CompilerArtifactAdapter(target, [build_info]).load().compilation_units
    ]
    first_provenance = graph.query(
        """
        SELECT compiler_artifact_hashes_json, codegraph_boundary_hashes_json
        FROM source_snapshots WHERE id=?
        """,
        (first_snapshot_id,),
    )[0]
    first_run_inputs = graph.scalar(
        "SELECT artifact_hashes_json FROM analysis_runs WHERE id=?", (str(first["run_id"]),)
    )

    build_info.write_bytes(build_info.read_bytes() + b"\n")
    with sqlite3.connect(codegraph_db) as codegraph:
        codegraph.execute("UPDATE nodes SET name='FixtureBoundaryVariant' WHERE id='cg-fixture'")

    second_unit_ids = [
        unit.id for unit in CompilerArtifactAdapter(target, [build_info]).load().compilation_units
    ]
    second = app.ingest(codegraph_db, [build_info])
    second_snapshot_id = str(second["snapshot_id"])
    second_run_inputs = graph.scalar(
        "SELECT artifact_hashes_json FROM analysis_runs WHERE id=?", (str(second["run_id"]),)
    )
    stored_provenance = graph.query(
        """
        SELECT compiler_artifact_hashes_json, codegraph_boundary_hashes_json
        FROM source_snapshots WHERE id=?
        """,
        (second_snapshot_id,),
    )[0]

    first_input_hashes = json.loads(str(first_run_inputs))
    second_input_hashes = json.loads(str(second_run_inputs))
    assert {
        key: value for key, value in first_input_hashes.items() if key.startswith("compiler::")
    } != {key: value for key, value in second_input_hashes.items() if key.startswith("compiler::")}
    assert {
        key: value for key, value in first_input_hashes.items() if key.startswith("codegraph::")
    } != {key: value for key, value in second_input_hashes.items() if key.startswith("codegraph::")}
    assert first_snapshot_id != second_snapshot_id
    assert stored_provenance != first_provenance
    assert json.loads(str(stored_provenance[0])) == {
        key: value for key, value in second_input_hashes.items() if key.startswith("compiler::")
    }
    assert json.loads(str(stored_provenance[1])) == {
        key: value for key, value in second_input_hashes.items() if key.startswith("codegraph::")
    }
    assert (
        graph.scalar("SELECT snapshot_id FROM analysis_runs WHERE id=?", (str(first["run_id"]),))
        == first_snapshot_id
    )
    assert (
        graph.scalar("SELECT snapshot_id FROM analysis_runs WHERE id=?", (str(second["run_id"]),))
        == second_snapshot_id
    )
    assert {
        graph.scalar("SELECT snapshot_id FROM compilation_units WHERE id=?", (unit_id,))
        for unit_id in first_unit_ids
    } == {first_snapshot_id}
    assert {
        graph.scalar("SELECT snapshot_id FROM compilation_units WHERE id=?", (unit_id,))
        for unit_id in second_unit_ids
    } == {second_snapshot_id}


def test_legacy_ingest_snapshot_identity_is_deterministic_for_identical_inputs(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    """Acquisition time must not change a legacy-ingest snapshot identity."""
    app = ForgeCodeGraph(target)
    first = app.ingest(codegraph_db, [build_info])
    second = app.ingest(codegraph_db, [build_info])

    assert first["snapshot_id"] == second["snapshot_id"]
    graph = SecurityGraph(app.db_path)
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM source_snapshots WHERE id=?", (str(first["snapshot_id"]),)
        )
        == 1
    )


def test_full_analysis_analyzers_provenance_gaps_and_idempotence(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.init()
    app.ingest(codegraph_db, [build_info])
    first = app.analyze()
    second = app.analyze()
    assert first["relationships_written"] > 0
    assert first["findings_written"] > 0
    assert second["relationships_written"] == 0
    assert second["findings_written"] == 0

    graph = SecurityGraph(app.db_path)
    assert graph.scalar(
        """
        SELECT COUNT(*) FROM analysis_run_security_edges
        WHERE analysis_run_id=?
        """,
        (str(second["run_id"]),),
    ) == graph.scalar("SELECT COUNT(*) FROM security_edges")
    assert graph.scalar("SELECT COUNT(*) FROM security_findings") > 0
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM analysis_run_security_findings WHERE analysis_run_id=?",
            (str(second["run_id"]),),
        )
        > 0
    )
    findings = {row[0] for row in graph.query("SELECT DISTINCT bucket FROM security_findings")}
    assert {"access", "value"} <= findings

    relationships = {
        row[0] for row in graph.query("SELECT DISTINCT relationship FROM security_edges")
    }
    assert {
        "reads_state",
        "writes_state",
        "guarded_by",
        "requires_role",
        "external_call",
        "delegatecalls_to",
    } <= relationships
    assert graph.scalar("SELECT COUNT(*) FROM evidence WHERE source='solc-ast'") > 0
    statuses = {
        row[0] for row in graph.query("SELECT DISTINCT validation_status FROM security_edges")
    }
    assert statuses <= {"unreviewed", "needs-review", "unresolved"}
    assert graph.scalar("SELECT COUNT(*) FROM coverage_gaps") > 0
    assert (
        graph.scalar(
            """
        SELECT COUNT(*) FROM analysis_run_coverage_gaps
        WHERE analysis_run_id=?
        """,
            (str(second["run_id"]),),
        )
        > 0
    )
    entrypoints = {
        row[0]: json.loads(row[1])
        for row in graph.query(
            """
            SELECT name, metadata_json FROM security_nodes
            WHERE category='function'
            """
        )
    }
    assert entrypoints["setValue"]["visibility"] == "public"
    assert entrypoints["callRemote"]["visibility"] == "external"
    assert entrypoints["deposit"]["payable"] is True
    assert entrypoints["constructor"]["entrypoint"] is True
    assert entrypoints["receive"]["entrypoint"] is True
    assert entrypoints["fallback"]["entrypoint"] is True
    calls = [
        json.loads(row[0])
        for row in graph.query(
            "SELECT metadata_json FROM security_edges WHERE relationship='external_call'"
        )
    ]
    assert any(call["native_value"] is True for call in calls)
    assert any(call["call_kind"] == "interface" for call in calls)


def test_codegraph_unchanged_after_enrichment(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    keeper = sqlite3.connect(codegraph_db)
    keeper.execute("PRAGMA journal_mode=WAL")
    keeper.execute("PRAGMA wal_autocheckpoint=0")
    keeper.execute(
        """
        INSERT INTO edges(source, target, kind, metadata, line, col, provenance)
        VALUES('cg-fixture','cg-fixture','self-test','{}',5,0,'fixture')
        """
    )
    keeper.commit()
    try:
        before = sqlite_boundary_snapshot(codegraph_db)
        assert {codegraph_db.name, f"{codegraph_db.name}-wal", f"{codegraph_db.name}-shm"} <= set(
            before
        )
        app = ForgeCodeGraph(target)
        app.init()
        app.ingest(codegraph_db, [build_info])
        app.analyze()
        assert sqlite_boundary_snapshot(codegraph_db) == before
    finally:
        keeper.close()


def test_failed_ingest_rolls_back_partial_bulk_import(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    upstream = sqlite3.connect(codegraph_db)
    upstream.execute(
        """
        INSERT INTO nodes VALUES(
          'cg-second','function','second','Fixture.second','src/Fixture.sol',
          'solidity',8,10,0,1,NULL,'second()','public',1,0,0,0,
          NULL,NULL,NULL,0
        )
        """
    )
    upstream.commit()
    upstream.close()
    app = ForgeCodeGraph(target)
    app.init()
    graph = SecurityGraph(app.db_path)
    graph.execute(
        """
        CREATE TRIGGER fail_second_import
        BEFORE INSERT ON codegraph_nodes
        WHEN NEW.codegraph_node_id = 'cg-second'
        BEGIN
          SELECT RAISE(ABORT, 'forced bulk import failure');
        END
        """
    )
    with pytest.raises(sqlite3.IntegrityError, match="forced bulk import failure"):
        app.ingest(codegraph_db, [build_info])
    assert graph.scalar("SELECT COUNT(*) FROM codegraph_nodes") == 0


def test_failed_analysis_rolls_back_partial_relationship_batch(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.init()
    app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    graph.execute(
        """
        CREATE TRIGGER fail_authorization_edge
        BEFORE INSERT ON security_edges
        WHEN NEW.relationship = 'guarded_by'
        BEGIN
          SELECT RAISE(ABORT, 'forced analysis failure');
        END
        """
    )
    with pytest.raises(sqlite3.IntegrityError, match="forced analysis failure"):
        app.analyze()
    assert graph.scalar("SELECT COUNT(*) FROM security_edges") == 0
    assert graph.scalar("SELECT COUNT(*) FROM evidence") == 0


def test_fresh_ingest_then_analyze_succeeds_and_is_idempotent(
    target: Path, build_info: Path
) -> None:
    """Fresh ingestion followed by analyze must succeed and be idempotent."""
    app = ForgeCodeGraph(target, allow_dirty=True)
    app.init()
    # Ingest fresh (compiles the repository)
    fresh_result = app.ingest_fresh()
    assert fresh_result["fresh_ingestion"] is True
    assert fresh_result["contracts"] > 0  # from the fixture

    # First analyze should succeed and write relationships
    first_analyze = app.analyze()
    assert first_analyze["relationships_written"] > 0
    assert first_analyze["findings_written"] > 0

    # Second analyze should be idempotent (no new writes)
    second_analyze = app.analyze()
    assert second_analyze["relationships_written"] == 0
    assert second_analyze["findings_written"] == 0
    assert second_analyze["new_coverage_gaps"] == 0

    # Snapshot identity should be stable between the two analyzes
    assert first_analyze["snapshot_id"] == second_analyze["snapshot_id"]
    assert first_analyze["scope_id"] == second_analyze["scope_id"]

    # Now make a change to the source and ensure analyze rejects stale input
    (target / "dirty.txt").write_text("dirty")
    with pytest.raises(
        RuntimeError, match="source, scope, compiler, or CodeGraph identity changed since ingest"
    ):
        app.analyze()


def test_dirty_worktree_is_rejected_unless_explicitly_allowed(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    (target / "dirty.txt").write_text("dirty")
    app = ForgeCodeGraph(target)
    app.init()
    with pytest.raises(DirtySourceError, match="--allow-dirty"):
        app.ingest(codegraph_db, [build_info])

    app = ForgeCodeGraph(target, allow_dirty=True)
    result = app.ingest(codegraph_db, [build_info])
    assert result["dirty"] is True
    assert result["dirty_digest"]
    status = app.status()
    assert status["dirty"] is True
    assert status["reproducible"] is False


def test_clean_worktree_stays_reproducible_after_sidecar_creation(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.init()
    result = app.ingest(codegraph_db, [build_info])
    assert result["dirty"] is False
    assert result["reproducible"] is True


def test_changed_artifact_requires_reingest_and_marks_status_stale(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.init()
    app.ingest(codegraph_db, [build_info])
    build_info.write_text(build_info.read_text() + "\n")
    with pytest.raises(RuntimeError, match="inputs changed"):
        app.analyze()
    assert app.status()["artifacts_fresh"] is False
    assert app.status()["fresh"] is False


def test_new_codegraph_side_file_invalidates_ingested_boundary(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.init()
    app.ingest(codegraph_db, [build_info])
    Path(f"{codegraph_db}-wal").write_bytes(b"new boundary member")
    with pytest.raises(RuntimeError, match="inputs changed"):
        app.analyze()
    assert app.status()["artifacts_fresh"] is False


def test_cross_surface_schema_can_store_future_path(target: Path) -> None:
    graph = SecurityGraph(target / ".forge-codegraph/graph/security.db")
    graph.migrate()
    graph.execute(
        """
        INSERT INTO engagements(id, target_path, metadata_json)
        VALUES('fixture-engagement', '/fixture', '{}')
        """
    )
    graph.execute(
        """
        INSERT INTO repositories(
          id, engagement_id, path, commit_hash, dirty
        ) VALUES('fixture', 'fixture-engagement', '/fixture', 'deadbeef', 0)
        """
    )
    categories = [
        "frontend_action",
        "wallet_method",
        "ABI_function",
        "function",
        "modifier",
        "role",
        "state_variable",
        "external_contract",
        "asset",
    ]
    for category in categories:
        graph.upsert_security_node(
            stable_key=f"fixture:{category}",
            category=category,
            name=category,
            repository_id="fixture",
            commit_hash="deadbeef",
        )
    assert graph.scalar("SELECT COUNT(*) FROM security_nodes") == len(categories)
    with pytest.raises(ValueError):
        graph.upsert_security_node(
            stable_key="fixture:invalid",
            category="not-a-controlled-category",
            name="invalid",
            repository_id="fixture",
            commit_hash="deadbeef",
        )


def test_init_accepts_non_git_directory_source(tmp_path: Path) -> None:
    target = tmp_path / "not-a-repository"
    target.mkdir()
    app = ForgeCodeGraph(target)
    result = app.init()

    assert result["source"] == str(target)
    assert Path(str(result["database"])).is_file()


def test_non_git_ingest_requires_compiler_artifacts(tmp_path: Path) -> None:
    target = tmp_path / "not-a-repository"
    target.mkdir()
    app = ForgeCodeGraph(target)

    with pytest.raises(ArtifactError, match="missing Foundry build-info artifacts"):
        app.ingest(target / "unused-codegraph.db", [])


def test_init_rejects_root_workspace() -> None:
    with pytest.raises(UnsafeTarget, match="specific"):
        ForgeCodeGraph(source=Path("/tmp"), workspace=Path("/"))
