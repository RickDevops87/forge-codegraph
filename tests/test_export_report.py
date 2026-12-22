from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from forge_codegraph.export import export_codegraph_report


def _create_minimal_v11_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE analysis_runs(
          id TEXT PRIMARY KEY, snapshot_id TEXT, scope_id TEXT, run_kind TEXT,
          commit_hash TEXT, dirty INTEGER, compiler_version TEXT, foundry_version TEXT,
          analyzer_version TEXT, status TEXT, completed_at TEXT
        );
        CREATE TABLE security_findings(
          id TEXT PRIMARY KEY, snapshot_id TEXT, contract_name TEXT, bucket TEXT,
          title TEXT, severity TEXT, confidence TEXT, validation_status TEXT,
          file_path TEXT, line INTEGER, column_no INTEGER, analyzer TEXT,
          what TEXT, why TEXT, version_note TEXT, references_json TEXT, metadata_json TEXT
        );
        CREATE TABLE coverage_gaps(
          id TEXT PRIMARY KEY, snapshot_id TEXT, category TEXT, file_path TEXT,
          line INTEGER, column_no INTEGER, detail TEXT, analyzer TEXT
        );
        CREATE TABLE security_nodes(
          id TEXT PRIMARY KEY, snapshot_id TEXT, category TEXT
        );
        CREATE TABLE security_edges(
          id TEXT PRIMARY KEY, snapshot_id TEXT, relationship TEXT
        );
        INSERT INTO analysis_runs VALUES(
          'run_1', 'snap_1', 'scope_1', 'analyze', 'abc123', 0, '0.8.20', 'forge 0.2.0',
          '0.2.0', 'completed', '2026-12-22T12:00:00Z'
        );
        INSERT INTO security_findings VALUES(
          'f_1', 'snap_1', 'Vault', 'value', 'Missing min shares', 'high', 'medium',
          'needs-review', 'src/Vault.sol', 42, 4, 'share-manipulation',
          'First depositor inflation risk', 'No minimum shares burn', '0.8.20',
          '["edge_1"]', '{"detector":"share-manipulation"}'
        );
        INSERT INTO coverage_gaps VALUES(
          'g_1', 'snap_1', 'external-call', 'src/Vault.sol', 88, 8,
          'Unresolved oracle target', 'external-call'
        );
        INSERT INTO security_nodes VALUES('n_1', 'snap_1', 'Contract');
        INSERT INTO security_edges VALUES('e_1', 'snap_1', 'CALLS');
        """
    )
    conn.commit()
    conn.close()


def test_export_codegraph_report_readonly_json_and_markdown(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _create_minimal_v11_db(ws / ".forge-codegraph" / "graph" / "security.db")

    preflight_path = ws / ".forge-codegraph" / "preflight" / "latest.json"
    preflight_path.parent.mkdir(parents=True, exist_ok=True)
    preflight_path.write_text(
        json.dumps({"status": "passed", "toolchain": "foundry", "commit_hash": "abc123"}),
        encoding="utf-8",
    )

    summary = export_codegraph_report(ws)
    assert summary["finding_count"] == 1
    assert summary["coverage_gap_count"] == 1
    assert summary["snapshot_id"] == "snap_1"

    data = json.loads(Path(str(summary["json_path"])).read_text(encoding="utf-8"))
    assert data["findings"][0]["title"] == "Missing min shares"
    assert data["findings"][0]["references"] == ["edge_1"]
    assert data["coverage_gaps"][0]["detail"] == "Unresolved oracle target"
    assert data["summary"]["security_nodes_by_category"] == {"Contract": 1}
    assert data["summary"]["security_edges_by_relationship"] == {"CALLS": 1}
    assert data["preflight"]["toolchain"] == "foundry"

    md = Path(str(summary["markdown_path"])).read_text(encoding="utf-8")
    assert "Missing min shares" in md
    assert "Unresolved oracle target" in md
    assert "Stage 1 Pre-Audit Baseline" in md


def test_export_codegraph_report_missing_db_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="security.db"):
        export_codegraph_report(tmp_path / "missing")
