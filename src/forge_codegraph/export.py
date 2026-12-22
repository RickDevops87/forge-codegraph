"""Stage 2 read-only findings and coverage-gaps exporter (JSON + Markdown)."""

from __future__ import annotations

import datetime
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def _connect_readonly(db_path: Path) -> sqlite3.Connection:
    if not db_path.is_file():
        raise FileNotFoundError(f"CodeGraph database not found: {db_path}")
    uri = f"file:{db_path.resolve()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def _load_preflight_summary(workspace: Path) -> dict[str, Any] | None:
    path = workspace.resolve() / ".forge-codegraph" / "preflight" / "latest.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _render_markdown(report: dict[str, Any]) -> str:
    run = report.get("analysis_run") or {}
    summary = report["summary"]
    lines = [
        "# Forge CodeGraph — Stage 2 Findings & Coverage Gaps Report",
        "",
        f"- **Exported (UTC):** {report['exported_at_utc']}",
        f"- **Run ID:** `{run.get('id', 'none')}` (`{run.get('run_kind', 'n/a')}`)",
        f"- **Snapshot ID:** `{run.get('snapshot_id', 'n/a')}`",
        f"- **Scope ID:** `{run.get('scope_id', 'n/a')}`",
        f"- **Commit:** `{run.get('commit_hash', 'n/a')}`",
        f"- **Compiler:** `{run.get('compiler_version', 'n/a')}`",
        f"- **Findings:** {summary['finding_count']}",
        f"- **Coverage Gaps:** {summary['coverage_gap_count']}",
        "",
    ]
    preflight = report.get("preflight")
    if isinstance(preflight, dict):
        lines.extend(
            [
                "## Stage 1 Pre-Audit Baseline",
                "",
                f"- **Status:** `{preflight.get('status')}`",
                f"- **Toolchain:** `{preflight.get('toolchain')}` "
                f"({preflight.get('toolchain_version', 'unknown')})",
                f"- **Commit:** `{preflight.get('commit_hash', 'n/a')}`",
                "",
            ]
        )

    lines.extend(["## Candidate Findings (All Severities)", ""])
    findings = report["findings"]
    if not findings:
        lines.append("_No deterministic static findings recorded. Review coverage gaps below._")
    else:
        for idx, item in enumerate(findings, 1):
            loc = f"{item.get('file_path') or 'unknown'}:{item.get('line') or '?'}"
            lines.extend(
                [
                    f"### {idx}. [{item['severity'].upper()}] {item['title']}",
                    f"- **Contract:** `{item['contract_name']}` · **Bucket:** `{item['bucket']}` · "
                    f"**Analyzer:** `{item['analyzer']}`",
                    f"- **Location:** `{loc}` · **Confidence:** `{item['confidence']}` · "
                    f"**Status:** `{item['validation_status']}`",
                    f"- **What:** {item['what']}",
                    f"- **Why:** {item['why']}",
                    "",
                ]
            )

    lines.extend(["", "## Explicit Coverage Gaps", ""])
    gaps = report["coverage_gaps"]
    if not gaps:
        lines.append("_No explicit coverage gaps recorded._")
    else:
        lines.append("| Category | Location | Analyzer | Detail |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for gap in gaps:
            loc = f"{gap.get('file_path') or '-'}:{gap.get('line') or '-'}"
            detail = str(gap["detail"]).replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{gap['category']}` | `{loc}` | `{gap.get('analyzer') or '-'}` | {detail} |"
            )
    lines.append("")
    return "\n".join(lines)


def export_codegraph_report(
    workspace: Path,
    output_dir: Path | None = None,
) -> dict[str, object]:
    """Export findings, coverage gaps, and graph counts from security.db read-only."""
    ws = workspace.resolve()
    db_path = ws / ".forge-codegraph" / "graph" / "security.db"
    target_dir = (output_dir or (ws / ".forge-codegraph" / "reports")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    conn = _connect_readonly(db_path)
    try:
        run_row = conn.execute(
            """
            SELECT id, snapshot_id, scope_id, run_kind, commit_hash, dirty,
                   compiler_version, foundry_version, analyzer_version, status, completed_at
            FROM analysis_runs
            WHERE status = 'completed'
            ORDER BY CASE WHEN run_kind = 'analyze' THEN 0 ELSE 1 END,
                     completed_at DESC, rowid DESC
            LIMIT 1
            """
        ).fetchone()
        run_info = dict(run_row) if run_row is not None else None
        snapshot_id = run_info["snapshot_id"] if run_info else None

        if snapshot_id:
            finding_rows = conn.execute(
                """
                SELECT id, contract_name, bucket, title, severity, confidence, validation_status,
                       file_path, line, column_no, analyzer, what, why, version_note,
                       references_json, metadata_json
                FROM security_findings
                WHERE snapshot_id = ?
                ORDER BY severity, contract_name, file_path, line
                """,
                (snapshot_id,),
            ).fetchall()
            gap_rows = conn.execute(
                """
                SELECT id, category, file_path, line, column_no, detail, analyzer
                FROM coverage_gaps
                WHERE snapshot_id = ?
                ORDER BY category, file_path, line
                """,
                (snapshot_id,),
            ).fetchall()
            node_counts = {
                row["category"]: row["cnt"]
                for row in conn.execute(
                    "SELECT category, COUNT(*) AS cnt FROM security_nodes "
                    "WHERE snapshot_id = ? GROUP BY category ORDER BY category",
                    (snapshot_id,),
                ).fetchall()
            }
            edge_counts = {
                row["relationship"]: row["cnt"]
                for row in conn.execute(
                    "SELECT relationship, COUNT(*) AS cnt FROM security_edges "
                    "WHERE snapshot_id = ? GROUP BY relationship ORDER BY relationship",
                    (snapshot_id,),
                ).fetchall()
            }
        else:
            finding_rows = []
            gap_rows = []
            node_counts = {}
            edge_counts = {}
    finally:
        conn.close()

    findings: list[dict[str, Any]] = []
    for row in finding_rows:
        item = dict(row)
        item["references"] = json.loads(item.pop("references_json") or "[]")
        item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
        findings.append(item)
    gaps = [dict(row) for row in gap_rows]

    report: dict[str, Any] = {
        "schema_version": 1,
        "exported_at_utc": _utc_now(),
        "workspace": str(ws),
        "analysis_run": run_info,
        "preflight": _load_preflight_summary(ws),
        "summary": {
            "finding_count": len(findings),
            "coverage_gap_count": len(gaps),
            "security_nodes_by_category": node_counts,
            "security_edges_by_relationship": edge_counts,
        },
        "findings": findings,
        "coverage_gaps": gaps,
    }

    json_path = target_dir / "codegraph-findings-and-gaps.json"
    md_path = target_dir / "codegraph-report.md"
    json_bytes = json.dumps(report, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    json_path.write_bytes(json_bytes)
    md_path.write_text(_render_markdown(report), encoding="utf-8")
    return {
        "json_path": str(json_path),
        "markdown_path": str(md_path),
        "report_sha256": hashlib.sha256(json_bytes).hexdigest(),
        "finding_count": len(findings),
        "coverage_gap_count": len(gaps),
        "snapshot_id": snapshot_id,
    }
