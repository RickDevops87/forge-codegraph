from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from forge_codegraph.db import SecurityGraph


def test_v1_migration_preserves_rows_and_adds_snapshot_ownership(tmp_path: Path) -> None:
    path = tmp_path / "security.db"
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE schema_versions(version INTEGER PRIMARY KEY, description TEXT);
        INSERT INTO schema_versions VALUES(1, 'legacy');
        CREATE TABLE engagements(
          id TEXT PRIMARY KEY, target_path TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          metadata_json TEXT
        );
        INSERT INTO engagements VALUES('eng', '/target', CURRENT_TIMESTAMP, '{}');
        CREATE TABLE repositories(
          id TEXT PRIMARY KEY, engagement_id TEXT, path TEXT, remote TEXT,
          commit_hash TEXT, dirty INTEGER, observed_at TEXT
        );
        INSERT INTO repositories VALUES(
          'repo', 'eng', '/target', NULL, 'abc123', 0, CURRENT_TIMESTAMP
        );
        CREATE TABLE analysis_runs(
          id TEXT PRIMARY KEY, engagement_id TEXT, repository_id TEXT, run_kind TEXT,
          target_path TEXT, commit_hash TEXT, dirty INTEGER, codegraph_path TEXT,
          codegraph_schema TEXT, compiler_version TEXT, foundry_version TEXT,
          analyzer_version TEXT, artifact_hashes_json TEXT, started_at TEXT,
          completed_at TEXT, status TEXT
        );
        INSERT INTO analysis_runs VALUES(
          'run', 'eng', 'repo', 'ingest', '/target', 'abc123', 0, NULL, NULL,
          '0.8.24', NULL, '0.1.1', '{}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'completed'
        );
        CREATE TABLE codegraph_nodes(
          id TEXT PRIMARY KEY, repository_id TEXT, codegraph_node_id TEXT, kind TEXT,
          name TEXT, qualified_name TEXT, file_path TEXT, language TEXT,
          start_line INTEGER, end_line INTEGER, start_column INTEGER, end_column INTEGER,
          signature TEXT, provenance TEXT
        );
        CREATE TABLE security_nodes(
          id TEXT PRIMARY KEY, stable_key TEXT, category TEXT, name TEXT,
          repository_id TEXT, commit_hash TEXT, codegraph_node_id TEXT, file_path TEXT,
          line INTEGER, column_no INTEGER, metadata_json TEXT, created_at TEXT
        );
        INSERT INTO security_nodes VALUES(
          'node', 'legacy:key', 'contract', 'Legacy', 'repo', 'abc123', NULL,
          'src/Legacy.sol', 1, 0, '{}', CURRENT_TIMESTAMP
        );
        CREATE TABLE security_edges(
          id TEXT PRIMARY KEY, source_node_id TEXT, target_node_id TEXT,
          relationship TEXT, repository_id TEXT, commit_hash TEXT, file_path TEXT,
          line INTEGER, column_no INTEGER, evidence_source TEXT, confidence TEXT,
          validation_status TEXT, analyzer_version TEXT, analysis_run_id TEXT,
          metadata_json TEXT, created_at TEXT
        );
        CREATE TABLE evidence(
          id TEXT PRIMARY KEY, edge_id TEXT, source TEXT, file_path TEXT,
          line INTEGER, column_no INTEGER, artifact_hash TEXT, detail_json TEXT,
          created_at TEXT
        );
        CREATE TABLE coverage_gaps(
          id TEXT PRIMARY KEY, repository_id TEXT, commit_hash TEXT,
          analysis_run_id TEXT, category TEXT, file_path TEXT, line INTEGER,
          detail TEXT, analyzer TEXT, created_at TEXT
        );
        """
    )
    db.commit()
    db.close()

    graph = SecurityGraph(path)
    graph.migrate()

    assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 11
    assert graph.scalar("SELECT COUNT(*) FROM source_snapshots") == 1
    assert graph.scalar("SELECT COUNT(*) FROM scopes") == 1
    assert graph.scalar("SELECT COUNT(*) FROM security_nodes") == 1
    snapshot_id = graph.scalar("SELECT snapshot_id FROM security_nodes WHERE id='node'")
    assert snapshot_id
    assert graph.scalar("SELECT snapshot_id FROM analysis_runs WHERE id='run'") == snapshot_id
    assert graph.scalar("SELECT COUNT(*) FROM analysis_run_security_nodes") == 1
    assert "superseded_by_run_id" in {
        row[1] for row in graph.query("PRAGMA table_info(analysis_runs)")
    }
    assert {"derivation_kind", "evidence_node_ids_json"} <= {
        row[1] for row in graph.query("PRAGMA table_info(security_edges)")
    }
    assert {"audit_coverage_events", "audit_coverage_event_references"} <= {
        row[0] for row in graph.query("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert graph.query("PRAGMA foreign_key_check") == []


def test_v6_migration_preserves_existing_rows_and_adds_audit_coverage_tables(
    tmp_path: Path,
) -> None:
    path = tmp_path / "security.db"
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE schema_versions(version INTEGER PRIMARY KEY, description TEXT);
        INSERT INTO schema_versions VALUES(6, 'semantic-edge derivation evidence');
        CREATE TABLE repositories(id TEXT PRIMARY KEY);
        CREATE TABLE source_snapshots(id TEXT PRIMARY KEY);
        CREATE TABLE scopes(id TEXT PRIMARY KEY);
        CREATE TABLE security_nodes(
          id TEXT PRIMARY KEY, stable_key TEXT, category TEXT, name TEXT,
          repository_id TEXT, snapshot_id TEXT, scope_id TEXT
        );
        INSERT INTO security_nodes VALUES(
          'node-1', 'function:Vault.withdraw()', 'function', 'withdraw',
          'repository-1', 'snapshot-1', 'scope-1'
        );
        """
    )
    db.commit()
    db.close()

    graph = SecurityGraph(path)
    graph.migrate()

    assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 11
    assert graph.scalar("SELECT COUNT(*) FROM security_nodes") == 1
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 0
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_event_references") == 0


def test_v7_migration_rebuilds_audit_events_with_non_null_review_reason_constraint(
    tmp_path: Path,
) -> None:
    path = tmp_path / "security.db"
    db = sqlite3.connect(path)
    db.executescript(
        """
        PRAGMA foreign_keys=ON;
        CREATE TABLE schema_versions(version INTEGER PRIMARY KEY, description TEXT);
        INSERT INTO schema_versions VALUES(7, 'append-only audit coverage ledger');
        CREATE TABLE repositories(id TEXT PRIMARY KEY);
        CREATE TABLE source_snapshots(id TEXT PRIMARY KEY);
        CREATE TABLE scopes(id TEXT PRIMARY KEY);
        CREATE TABLE security_nodes(id TEXT PRIMARY KEY);
        CREATE TABLE coverage_gaps(id TEXT PRIMARY KEY, category TEXT NOT NULL);
        INSERT INTO repositories VALUES('repository-1');
        INSERT INTO source_snapshots VALUES('snapshot-1');
        INSERT INTO scopes VALUES('scope-1');
        INSERT INTO security_nodes VALUES('node-1');
        INSERT INTO coverage_gaps VALUES('gap-1', 'analysis');
        CREATE TABLE audit_coverage_events(
          id TEXT PRIMARY KEY, repository_id TEXT NOT NULL REFERENCES repositories(id),
          snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id),
          scope_id TEXT NOT NULL REFERENCES scopes(id),
          subject_node_id TEXT NOT NULL REFERENCES security_nodes(id), sequence INTEGER NOT NULL,
          coverage_state TEXT NOT NULL, assessment_outcome TEXT NOT NULL,
          review_state TEXT NOT NULL, work_summary TEXT NOT NULL, review_reason TEXT,
          actor TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          CHECK(review_state != 'requires_review' OR length(trim(review_reason)) > 0),
          UNIQUE(subject_node_id, sequence)
        );
        CREATE TABLE audit_coverage_event_references(
          id TEXT PRIMARY KEY,
          event_id TEXT NOT NULL REFERENCES audit_coverage_events(id) ON DELETE CASCADE,
          coverage_gap_id TEXT, security_edge_id TEXT, evidence_id TEXT, security_finding_id TEXT,
          created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX idx_audit_coverage_events_boundary
          ON audit_coverage_events(snapshot_id, scope_id, subject_node_id, sequence);
        CREATE UNIQUE INDEX uq_audit_coverage_event_gap
          ON audit_coverage_event_references(event_id, coverage_gap_id)
          WHERE coverage_gap_id IS NOT NULL;
        CREATE UNIQUE INDEX uq_audit_coverage_event_edge
          ON audit_coverage_event_references(event_id, security_edge_id)
          WHERE security_edge_id IS NOT NULL;
        CREATE UNIQUE INDEX uq_audit_coverage_event_evidence
          ON audit_coverage_event_references(event_id, evidence_id)
          WHERE evidence_id IS NOT NULL;
        CREATE UNIQUE INDEX uq_audit_coverage_event_finding
          ON audit_coverage_event_references(event_id, security_finding_id)
          WHERE security_finding_id IS NOT NULL;
        INSERT INTO audit_coverage_events(
          id, repository_id, snapshot_id, scope_id, subject_node_id, sequence,
          coverage_state, assessment_outcome, review_state, work_summary, review_reason, actor
        ) VALUES(
          'event-1', 'repository-1', 'snapshot-1', 'scope-1', 'node-1', 1,
          'investigated', 'unassessed', 'requires_review', 'Reviewed control flow.',
          'Need runtime evidence.', 'auditor-1'
        );
        INSERT INTO audit_coverage_event_references(id, event_id, coverage_gap_id)
        VALUES('reference-1', 'event-1', 'gap-1');
        """
    )
    db.commit()
    db.close()

    graph = SecurityGraph(path)
    graph.migrate()

    assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 11
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 1
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_event_references") == 1
    assert {
        "uq_audit_coverage_event_gap",
        "uq_audit_coverage_event_edge",
        "uq_audit_coverage_event_evidence",
        "uq_audit_coverage_event_finding",
    } <= {row[1] for row in graph.query("PRAGMA index_list(audit_coverage_event_references)")}
    with pytest.raises(sqlite3.IntegrityError):
        graph.execute(
            """
            INSERT INTO audit_coverage_events(
              id, repository_id, snapshot_id, scope_id, subject_node_id, sequence,
              coverage_state, assessment_outcome, review_state, work_summary,
              review_reason, actor
            ) VALUES(
              'invalid-review', 'repository-1', 'snapshot-1', 'scope-1', 'node-1', 2,
              'investigated', 'unassessed', 'requires_review', 'Reviewed control flow.',
              NULL, 'auditor-1'
            )
            """
        )


def test_v7_migration_rejects_preexisting_review_required_row_without_reason(
    tmp_path: Path,
) -> None:
    path = tmp_path / "security.db"
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE schema_versions(version INTEGER PRIMARY KEY, description TEXT);
        INSERT INTO schema_versions VALUES(7, 'append-only audit coverage ledger');
        CREATE TABLE audit_coverage_events(
          id TEXT PRIMARY KEY, review_state TEXT NOT NULL, review_reason TEXT
        );
        INSERT INTO audit_coverage_events VALUES('invalid-review', 'requires_review', NULL);
        """
    )
    db.commit()
    db.close()

    graph = SecurityGraph(path)

    with pytest.raises(RuntimeError, match="without a reason"):
        graph.migrate()

    assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 7


def test_v8_migration_adds_retrieval_tables_without_changing_audit_ledger(tmp_path: Path) -> None:
    path = tmp_path / "security.db"
    db = sqlite3.connect(path)
    db.executescript(
        """
        PRAGMA foreign_keys=ON;
        CREATE TABLE schema_versions(version INTEGER PRIMARY KEY, description TEXT);
        INSERT INTO schema_versions VALUES(8, 'audit coverage ledger correction');
        CREATE TABLE engagements(id TEXT PRIMARY KEY);
        CREATE TABLE repositories(id TEXT PRIMARY KEY, engagement_id TEXT);
        CREATE TABLE source_snapshots(id TEXT PRIMARY KEY, engagement_id TEXT);
        CREATE TABLE scopes(id TEXT PRIMARY KEY, snapshot_id TEXT);
        CREATE TABLE security_nodes(id TEXT PRIMARY KEY);
        CREATE TABLE audit_coverage_events(
          id TEXT PRIMARY KEY, repository_id TEXT, snapshot_id TEXT, scope_id TEXT,
          subject_node_id TEXT, sequence INTEGER, coverage_state TEXT, assessment_outcome TEXT,
          review_state TEXT, work_summary TEXT, review_reason TEXT, actor TEXT
        );
        INSERT INTO audit_coverage_events VALUES(
          'event-1', 'repository-1', 'snapshot-1', 'scope-1', 'node-1', 1,
          'investigated', 'unassessed', 'none', 'Checked source.', NULL, 'auditor'
        );
        """
    )
    db.commit()
    db.close()

    graph = SecurityGraph(path)
    graph.migrate()

    assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 11
    assert {"semantic_indexes", "semantic_chunks", "semantic_embeddings"} <= {
        row[0] for row in graph.query("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 1


def test_fresh_schema_allows_nullable_non_git_commit(tmp_path: Path) -> None:
    graph = SecurityGraph(tmp_path / "security.db")
    graph.migrate()
    columns = {row[1]: row[3] for row in graph.query("PRAGMA table_info(source_snapshots)")}

    assert columns["commit_hash"] == 0
    assert graph.scalar("PRAGMA busy_timeout") == 5000


V11_TABLES = {
    "model_read_worklists",
    "model_read_items",
    "model_read_events",
    "reconciliations",
    "reconciliation_references",
}


def test_v10_migration_preserves_existing_m4_m5_m6_and_finding_rows(
    tmp_path: Path,
) -> None:
    graph = SecurityGraph(tmp_path / "security.db")
    graph.migrate()
    graph.execute(
        "INSERT INTO engagements(id, target_path, metadata_json) VALUES('eng','/target','{}')"
    )
    graph.execute(
        """INSERT INTO source_snapshots(
        id, engagement_id, source_kind, origin, source_root, commit_hash,
        dirty_digest, remote, source_manifest_hash, scope_manifest_hash,
        compiler_artifact_hashes_json, codegraph_boundary_hashes_json, acquired_at
        ) VALUES('snap','eng','directory','/target','/target',NULL,NULL,NULL,
                 'source-hash','scope-hash','{}','{}','2026-09-07T00:00:00Z')"""
    )
    graph.execute(
        "INSERT INTO scopes(id, snapshot_id, manifest_hash, paths_json, files_json, metadata_json) "
        "VALUES('scope','snap','scope-hash','[]','[]','{}')"
    )
    graph.execute(
        "INSERT INTO repositories(id, engagement_id, snapshot_id, path, dirty) "
        "VALUES('repo','eng','snap','/target',0)"
    )
    graph.execute(
        """INSERT INTO analysis_runs(
        id, engagement_id, repository_id, snapshot_id, scope_id, run_kind,
        target_path, dirty, analyzer_version, artifact_hashes_json, status
        ) VALUES('run','eng','repo','snap','scope','analyze','/target',0,
                 'test','{}','completed')"""
    )
    graph.execute(
        """INSERT INTO security_nodes(
        id, stable_key, category, name, repository_id, snapshot_id, scope_id,
        in_scope, file_path, metadata_json
        ) VALUES('node','contract:Fixture','contract','Fixture','repo','snap',
                 'scope',1,'src/Fixture.sol','{}')"""
    )
    graph.execute(
        """INSERT INTO audit_coverage_events(
        id, repository_id, snapshot_id, scope_id, subject_node_id, sequence,
        coverage_state, assessment_outcome, review_state, work_summary, actor
        ) VALUES('coverage','repo','snap','scope','node',1,'inspected',
                 'unassessed','none','Reviewed source.','auditor')"""
    )
    graph.execute(
        """INSERT INTO security_findings(
        id, repository_id, snapshot_id, scope_id, analysis_run_id, contract_name,
        bucket, title, severity, confidence, validation_status, analyzer, what,
        why, version_note
        ) VALUES('finding','repo','snap','scope','run','Fixture','access-control',
                 'Fixture finding','low','medium','unreviewed','test','what','why',
                 'version')"""
    )
    graph.execute(
        """INSERT INTO semantic_indexes(
        id, snapshot_id, scope_id, corpus_kinds_json, corpus_fingerprint,
        chunk_config_json, chunk_config_fingerprint, model_identity_json,
        model_fingerprint, source_manifest_hash, state
        ) VALUES('semantic','snap','scope','[\"source\"]','corpus','{}','chunk',
                 '{}','model','source-hash','ready')"""
    )
    graph.execute(
        "INSERT INTO investigations(id, repository_id, snapshot_id, scope_id, operator, purpose) "
        "VALUES('investigation','repo','snap','scope','operator','migration preservation')"
    )
    preserved_tables = (
        "audit_coverage_events",
        "semantic_indexes",
        "investigations",
        "security_findings",
    )
    before = {table: graph.query(f"SELECT * FROM {table}") for table in preserved_tables}
    graph.execute("DELETE FROM schema_versions")
    graph.execute(
        "INSERT INTO schema_versions(version, description) VALUES(10, 'provider-neutral M6')"
    )
    for table in (
        "reconciliation_references",
        "reconciliations",
        "model_read_events",
        "model_read_items",
        "model_read_worklists",
    ):
        graph.execute(f"DROP TABLE IF EXISTS {table}")

    graph.migrate()

    assert graph.scalar("SELECT MAX(version) FROM schema_versions") == 11
    assert {
        row[0] for row in graph.query("SELECT name FROM sqlite_master WHERE type='table'")
    } >= V11_TABLES
    for table, rows in before.items():
        assert graph.query(f"SELECT * FROM {table}") == rows
    assert graph.query("PRAGMA foreign_key_check") == []
