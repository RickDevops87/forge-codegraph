from __future__ import annotations

import sqlite3
from pathlib import Path

from forge_codegraph.db import SecurityGraph


def test_v9_migration_preserves_m4_m5_rows_and_adds_m6_tables(tmp_path: Path) -> None:
    path = tmp_path / "security.db"
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE schema_versions(version INTEGER PRIMARY KEY, description TEXT);
        INSERT INTO schema_versions VALUES(9, 'local semantic retrieval');
        CREATE TABLE audit_coverage_events(
          id TEXT PRIMARY KEY, marker TEXT NOT NULL, snapshot_id TEXT, scope_id TEXT,
          subject_node_id TEXT, sequence INTEGER
        );
        INSERT INTO audit_coverage_events VALUES(
          'coverage-1', 'm4-preserved', 'snapshot-1', 'scope-1', 'node-1', 1
        );
        CREATE TABLE semantic_indexes(
          id TEXT PRIMARY KEY, marker TEXT NOT NULL, snapshot_id TEXT, scope_id TEXT,
          model_fingerprint TEXT, state TEXT
        );
        INSERT INTO semantic_indexes VALUES(
          'index-1', 'm5-preserved', 'snapshot-1', 'scope-1', 'model-1', 'ready'
        );
        """
    )
    db.commit()
    db.close()

    graph = SecurityGraph(path)
    graph.migrate()

    assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 11
    assert graph.query("SELECT id, marker FROM audit_coverage_events") == [
        ("coverage-1", "m4-preserved")
    ]
    assert graph.query("SELECT id, marker FROM semantic_indexes") == [("index-1", "m5-preserved")]
    assert {
        "investigations",
        "investigation_context_items",
        "investigation_invocations",
        "investigation_proposals",
        "investigation_encrypted_bodies",
        "investigation_operator_actions",
        "investigation_claims",
        "investigation_claim_references",
        "investigation_reencryption_events",
    } <= {row[0] for row in graph.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert graph.query("PRAGMA foreign_key_check") == []


def test_m6_value_enums_expose_only_human_persistable_claim_kinds() -> None:
    from forge_codegraph.investigation import (  # noqa: PLC0415
        EncryptedBodyType,
        OperatorActionKind,
        ProposalKind,
    )

    assert {kind.value for kind in ProposalKind} == {"observation", "hypothesis"}
    assert {kind.value for kind in OperatorActionKind} == {"accept", "dismiss", "reject"}
    assert {kind.value for kind in EncryptedBodyType} == {
        "rendered_prompt",
        "tool_turn_prompt",
        "raw_response",
        "accepted_claim_text",
        "operator_rationale",
    }
