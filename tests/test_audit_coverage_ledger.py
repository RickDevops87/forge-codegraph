from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from forge_codegraph.cli import main
from forge_codegraph.db import SecurityGraph
from forge_codegraph.domain import (
    AssessmentOutcome,
    AuditCoverageEventRequest,
    AuditCoverageReference,
    AuditCoverageReferenceKind,
    CoverageState,
    ReviewState,
)
from forge_codegraph.service import ForgeCodeGraph


def _request(**overrides: object) -> AuditCoverageEventRequest:
    values: dict[str, object] = {
        "subject_stable_key": "function:Vault.withdraw()",
        "snapshot_id": "snapshot-1",
        "scope_id": "scope-1",
        "coverage_state": CoverageState.INVESTIGATED,
        "assessment_outcome": AssessmentOutcome.UNASSESSED,
        "review_state": ReviewState.NONE,
        "review_reason": None,
        "work_summary": "Reviewed authorization and external-call ordering.",
        "actor": "auditor-1",
        "references": (),
    }
    values.update(overrides)
    return AuditCoverageEventRequest(**values)


def test_audit_coverage_request_accepts_valid_investigation() -> None:
    request = _request(
        assessment_outcome=AssessmentOutcome.NO_ISSUE_IDENTIFIED,
        references=(
            AuditCoverageReference(
                kind=AuditCoverageReferenceKind.SECURITY_EDGE,
                identifier="edge-1",
            ),
        ),
    )

    request.validate()


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        (
            {
                "coverage_state": CoverageState.INSPECTED,
                "assessment_outcome": AssessmentOutcome.NO_ISSUE_IDENTIFIED,
            },
            "NO_ISSUE_IDENTIFIED requires INVESTIGATED",
        ),
        (
            {
                "review_state": ReviewState.REQUIRES_REVIEW,
                "review_reason": " ",
            },
            "review_reason is required",
        ),
        ({"actor": "\t"}, "actor must be non-blank"),
        ({"work_summary": "\n"}, "work_summary must be non-blank"),
        ({"snapshot_id": ""}, "snapshot_id must be non-blank"),
        ({"scope_id": " "}, "scope_id must be non-blank"),
    ],
)
def test_audit_coverage_request_rejects_invalid_combinations(
    overrides: dict[str, object], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        _request(**overrides).validate()


@pytest.mark.parametrize(
    "kind",
    [
        AuditCoverageReferenceKind.COVERAGE_GAP,
        AuditCoverageReferenceKind.SECURITY_EDGE,
        AuditCoverageReferenceKind.EVIDENCE,
        AuditCoverageReferenceKind.SECURITY_FINDING,
    ],
)
def test_audit_coverage_reference_requires_typed_non_blank_identifier(
    kind: AuditCoverageReferenceKind,
) -> None:
    reference = AuditCoverageReference(kind=kind, identifier="reference-1")

    reference.validate()

    with pytest.raises(ValueError, match="identifier must be non-blank"):
        AuditCoverageReference(kind=kind, identifier=" ").validate()


def _seed_graph(path: Path) -> SecurityGraph:
    graph = SecurityGraph(path)
    graph.migrate()
    graph.execute(
        "INSERT INTO engagements(id, target_path) VALUES('engagement-1', '/audit-target')"
    )
    graph.execute(
        """
        INSERT INTO source_snapshots(
          id, engagement_id, source_kind, origin, source_root, source_manifest_hash,
          scope_manifest_hash, compiler_artifact_hashes_json, codegraph_boundary_hashes_json,
          acquired_at
        ) VALUES(
          'snapshot-1', 'engagement-1', 'directory', '/audit-target', '/audit-target',
          'source-manifest', 'scope-manifest', '[]', '[]', CURRENT_TIMESTAMP
        )
        """
    )
    graph.execute(
        """
        INSERT INTO scopes(id, snapshot_id, manifest_hash, paths_json, files_json)
        VALUES('scope-1', 'snapshot-1', 'scope-manifest', '["src"]', '[]')
        """
    )
    graph.execute(
        """
        INSERT INTO repositories(
          id, engagement_id, snapshot_id, path, dirty
        ) VALUES('repository-1', 'engagement-1', 'snapshot-1', '/audit-target', 0)
        """
    )
    graph.execute(
        """
        INSERT INTO security_nodes(
          id, stable_key, category, name, repository_id, snapshot_id, scope_id
        ) VALUES(
          'node-1', 'function:Vault.withdraw()', 'function', 'withdraw', 'repository-1',
          'snapshot-1', 'scope-1'
        )
        """
    )
    return graph


def _seed_completed_run(graph: SecurityGraph) -> None:
    graph.execute(
        """
        INSERT INTO analysis_runs(
          id, engagement_id, repository_id, snapshot_id, scope_id, run_kind, target_path,
          dirty, analyzer_version, artifact_hashes_json, status, completed_at
        ) VALUES(
          'run-1', 'engagement-1', 'repository-1', 'snapshot-1', 'scope-1', 'analyze',
          '/audit-target', 0, 'test', '[]', 'completed', CURRENT_TIMESTAMP
        )
        """
    )


def _seed_reference_records(graph: SecurityGraph) -> None:
    _seed_completed_run(graph)
    graph.execute(
        """
        INSERT INTO security_edges(
          id, source_node_id, relationship, repository_id, snapshot_id, scope_id, file_path,
          line, column_no, evidence_source, confidence, validation_status, derivation_kind,
          analyzer_version, analysis_run_id
        ) VALUES(
          'edge-1', 'node-1', 'calls', 'repository-1', 'snapshot-1', 'scope-1',
          'src/Vault.sol', 1, 0, 'solc-ast', 'confirmed', 'unreviewed',
          'compiler_direct', 'test', 'run-1'
        )
        """
    )
    graph.execute(
        """
        INSERT INTO evidence(id, edge_id, source, file_path, detail_json)
        VALUES('evidence-1', 'edge-1', 'solc-ast', 'src/Vault.sol', '{}')
        """
    )
    graph.execute(
        """
        INSERT INTO coverage_gaps(
          id, repository_id, snapshot_id, scope_id, analysis_run_id, category, detail
        ) VALUES(
          'gap-1', 'repository-1', 'snapshot-1', 'scope-1', 'run-1', 'analysis',
          'requires manual review'
        )
        """
    )
    graph.execute(
        """
        INSERT INTO security_findings(
          id, repository_id, snapshot_id, scope_id, analysis_run_id, contract_name, bucket,
          title, severity, confidence, validation_status, analyzer, what, why, version_note
        ) VALUES(
          'finding-1', 'repository-1', 'snapshot-1', 'scope-1', 'run-1', 'Vault',
          'authorization', 'Candidate', 'medium', 'medium', 'unreviewed', 'test',
          'what', 'why', 'version'
        )
        """
    )


def _seed_other_snapshot_scope(graph: SecurityGraph) -> None:
    graph.execute(
        """
        INSERT INTO source_snapshots(
          id, engagement_id, source_kind, origin, source_root, source_manifest_hash,
          scope_manifest_hash, compiler_artifact_hashes_json, codegraph_boundary_hashes_json,
          acquired_at
        ) VALUES(
          'snapshot-2', 'engagement-1', 'directory', '/audit-target', '/audit-target',
          'source-manifest-2', 'scope-manifest-2', '[]', '[]', CURRENT_TIMESTAMP
        )
        """
    )
    graph.execute(
        """
        INSERT INTO scopes(id, snapshot_id, manifest_hash, paths_json, files_json)
        VALUES('scope-other', 'snapshot-2', 'scope-manifest-2', '[\"src\"]', '[]')
        """
    )


def test_record_audit_coverage_event_derives_repository_and_orders_history(
    tmp_path: Path,
) -> None:
    graph = _seed_graph(tmp_path / "security.db")

    first_result = graph.record_audit_coverage_event(
        _request(coverage_state=CoverageState.INSPECTED)
    )
    second_result = graph.record_audit_coverage_event(
        _request(
            review_state=ReviewState.REQUIRES_REVIEW,
            review_reason="Dynamic target requires runtime confirmation.",
        )
    )

    assert first_result["event"]["repository_id"] == "repository-1"
    assert first_result["event"]["sequence"] == 1
    assert first_result["current_position"] == {
        "coverage_state": "inspected",
        "assessment_outcome": "unassessed",
        "review_state": "none",
    }
    assert second_result["event"]["sequence"] == 2
    assert second_result["current_position"] == {
        "coverage_state": "investigated",
        "assessment_outcome": "unassessed",
        "review_state": "requires_review",
    }
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 2


def test_sqlite_rejects_requires_review_without_a_reason(tmp_path: Path) -> None:
    graph = _seed_graph(tmp_path / "security.db")

    with pytest.raises(sqlite3.IntegrityError):
        graph.execute(
            """
            INSERT INTO audit_coverage_events(
              id, repository_id, snapshot_id, scope_id, subject_node_id, sequence,
              coverage_state, assessment_outcome, review_state, work_summary,
              review_reason, actor
            ) VALUES(
              'invalid-review', 'repository-1', 'snapshot-1', 'scope-1', 'node-1', 1,
              'investigated', 'unassessed', 'requires_review', 'Reviewed the function.',
              NULL, 'auditor-1'
            )
            """
        )

    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 0


def test_record_audit_coverage_event_rejects_cross_boundary_without_partial_write(
    tmp_path: Path,
) -> None:
    graph = _seed_graph(tmp_path / "security.db")

    with pytest.raises(ValueError, match="subject.*snapshot.*scope"):
        graph.record_audit_coverage_event(_request(scope_id="scope-other"))

    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 0


def test_record_audit_coverage_event_rejects_an_incoherent_subject_boundary(
    tmp_path: Path,
) -> None:
    graph = _seed_graph(tmp_path / "security.db")
    _seed_other_snapshot_scope(graph)
    graph.execute(
        """
        INSERT INTO security_nodes(
          id, stable_key, category, name, repository_id, snapshot_id, scope_id
        ) VALUES(
          'node-incoherent', 'function:Vault.incoherent()', 'function', 'incoherent',
          'repository-1', 'snapshot-1', 'scope-other'
        )
        """
    )

    with pytest.raises(ValueError, match="subject does not match the supplied snapshot and scope"):
        graph.record_audit_coverage_event(
            _request(subject_stable_key="function:Vault.incoherent()", scope_id="scope-other")
        )

    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 0


@pytest.mark.parametrize(
    ("kind", "identifier", "insert"),
    [
        (
            AuditCoverageReferenceKind.COVERAGE_GAP,
            "gap-incoherent",
            """
            INSERT INTO coverage_gaps(
              id, repository_id, snapshot_id, scope_id, analysis_run_id, category, detail
            ) VALUES(
              'gap-incoherent', 'repository-1', 'snapshot-1', 'scope-other', 'run-1',
              'analysis', 'incoherent scope'
            )
            """,
        ),
        (
            AuditCoverageReferenceKind.SECURITY_EDGE,
            "edge-incoherent",
            """
            INSERT INTO security_edges(
              id, source_node_id, relationship, repository_id, snapshot_id, scope_id, file_path,
              line, column_no, evidence_source, confidence, validation_status, derivation_kind,
              analyzer_version, analysis_run_id
            ) VALUES(
              'edge-incoherent', 'node-1', 'calls', 'repository-1', 'snapshot-1', 'scope-other',
              'src/Vault.sol', 1, 0, 'solc-ast', 'confirmed', 'unreviewed', 'compiler_direct',
              'test', 'run-1'
            )
            """,
        ),
        (
            AuditCoverageReferenceKind.EVIDENCE,
            "evidence-incoherent",
            """
            INSERT INTO evidence(id, edge_id, source, file_path, detail_json)
            VALUES('evidence-incoherent', 'edge-incoherent', 'solc-ast', 'src/Vault.sol', '{}')
            """,
        ),
        (
            AuditCoverageReferenceKind.SECURITY_FINDING,
            "finding-incoherent",
            """
            INSERT INTO security_findings(
              id, repository_id, snapshot_id, scope_id, analysis_run_id, contract_name, bucket,
              title, severity, confidence, validation_status, analyzer, what, why, version_note
            ) VALUES(
              'finding-incoherent', 'repository-1', 'snapshot-1', 'scope-other', 'run-1', 'Vault',
              'authorization', 'Incoherent', 'medium', 'medium', 'unreviewed', 'test', 'what',
              'why', 'version'
            )
            """,
        ),
    ],
)
def test_audit_coverage_reference_rejects_an_incoherent_stored_boundary(
    tmp_path: Path,
    kind: AuditCoverageReferenceKind,
    identifier: str,
    insert: str,
) -> None:
    graph = _seed_graph(tmp_path / "security.db")
    _seed_completed_run(graph)
    _seed_other_snapshot_scope(graph)
    if kind is AuditCoverageReferenceKind.EVIDENCE:
        graph.execute(
            """
            INSERT INTO security_edges(
              id, source_node_id, relationship, repository_id, snapshot_id, scope_id, file_path,
              line, column_no, evidence_source, confidence, validation_status, derivation_kind,
              analyzer_version, analysis_run_id
            ) VALUES(
              'edge-incoherent', 'node-1', 'calls', 'repository-1', 'snapshot-1', 'scope-other',
              'src/Vault.sol', 1, 0, 'solc-ast', 'confirmed', 'unreviewed', 'compiler_direct',
              'test', 'run-1'
            )
            """
        )
    graph.execute(insert)

    with pytest.raises(ValueError, match="outside the subject boundary"):
        graph._validate_audit_coverage_reference_boundary(
            kind=kind,
            identifier=identifier,
            repository_id="repository-1",
            snapshot_id="snapshot-1",
            scope_id="scope-other",
        )


def test_record_audit_coverage_event_rejects_noncanonical_subjects_and_null_references(
    tmp_path: Path,
) -> None:
    graph = _seed_graph(tmp_path / "security.db")
    _seed_completed_run(graph)
    graph.execute(
        """
        INSERT INTO security_nodes(
          id, stable_key, category, name, repository_id, snapshot_id, scope_id
        ) VALUES(
          'node-2', 'modifier:Vault.onlyOwner', 'modifier', 'onlyOwner', 'repository-1',
          'snapshot-1', 'scope-1'
        )
        """
    )
    graph.execute(
        """
        INSERT INTO coverage_gaps(
          id, repository_id, snapshot_id, scope_id, analysis_run_id, category, detail
        ) VALUES(
          'legacy-gap', 'repository-1', 'snapshot-1', NULL, 'run-1', 'analysis',
          'legacy boundary is incomplete'
        )
        """
    )

    with pytest.raises(ValueError, match="outside the audit coverage universe"):
        graph.record_audit_coverage_event(_request(subject_stable_key="modifier:Vault.onlyOwner"))
    with pytest.raises(ValueError, match="outside the subject boundary"):
        graph.record_audit_coverage_event(
            _request(
                references=(
                    AuditCoverageReference(
                        kind=AuditCoverageReferenceKind.COVERAGE_GAP,
                        identifier="legacy-gap",
                    ),
                )
            )
        )

    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 0


def test_record_audit_coverage_event_keeps_typed_references_atomic_and_unique(
    tmp_path: Path,
) -> None:
    graph = _seed_graph(tmp_path / "security.db")
    _seed_reference_records(graph)
    references = tuple(
        AuditCoverageReference(kind=kind, identifier=identifier)
        for kind, identifier in (
            (AuditCoverageReferenceKind.COVERAGE_GAP, "gap-1"),
            (AuditCoverageReferenceKind.SECURITY_EDGE, "edge-1"),
            (AuditCoverageReferenceKind.EVIDENCE, "evidence-1"),
            (AuditCoverageReferenceKind.SECURITY_FINDING, "finding-1"),
        )
    )

    result = graph.record_audit_coverage_event(_request(references=references))
    event = result["event"]

    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_event_references") == 4
    with pytest.raises(ValueError, match="duplicate audit coverage reference"):
        graph.record_audit_coverage_event(
            _request(
                references=(
                    AuditCoverageReference(
                        kind=AuditCoverageReferenceKind.SECURITY_EDGE,
                        identifier="edge-1",
                    ),
                    AuditCoverageReference(
                        kind=AuditCoverageReferenceKind.SECURITY_EDGE,
                        identifier="edge-1",
                    ),
                )
            )
        )
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 1
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM audit_coverage_event_references WHERE event_id=?", (event["id"],)
        )
        == 4
    )


def test_competing_audit_coverage_writes_allocate_distinct_sequences(tmp_path: Path) -> None:
    path = tmp_path / "security.db"
    graph = _seed_graph(path)
    barrier = Barrier(2)

    def record(actor: str) -> int:
        writer = SecurityGraph(path)
        barrier.wait()
        result = writer.record_audit_coverage_event(_request(actor=actor))
        return int(result["event"]["sequence"])

    with ThreadPoolExecutor(max_workers=2) as executor:
        sequences = sorted(executor.map(record, ("auditor-1", "auditor-2")))

    assert sequences == [1, 2]
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 2


def test_service_records_only_an_explicit_provenance_bound_request(tmp_path: Path) -> None:
    app = ForgeCodeGraph(source=tmp_path, workspace=tmp_path)
    graph = _seed_graph(app.db_path)

    result = app.record_coverage_event(_request())

    assert result["event"]["repository_id"] == "repository-1"
    assert result["event"]["subject_node_id"] == "node-1"
    assert result["current_position"]["coverage_state"] == "investigated"
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 1


def test_coverage_report_separates_graph_limitations_from_derived_audit_coverage(
    tmp_path: Path,
) -> None:
    app = ForgeCodeGraph(source=tmp_path, workspace=tmp_path)
    graph = _seed_graph(app.db_path)
    _seed_completed_run(graph)

    report = app.coverage()

    assert report["snapshot_id"] == "snapshot-1"
    assert report["scope_id"] == "scope-1"
    assert report["graph_limitations"]["unresolved_security_edges"] == 0
    function_totals = report["audit_coverage"]["subjects"]["function"]
    assert function_totals["coverage_states"]["unseen"] == 1
    assert function_totals["assessment_outcomes"]["unassessed"] == 1
    assert function_totals["review_states"]["none"] == 1


def test_coverage_report_derives_unseen_for_every_canonical_subject_category(
    tmp_path: Path,
) -> None:
    app = ForgeCodeGraph(source=tmp_path, workspace=tmp_path)
    graph = _seed_graph(app.db_path)
    _seed_completed_run(graph)
    graph.execute(
        """
        INSERT INTO security_nodes(
          id, stable_key, category, name, repository_id, snapshot_id, scope_id
        ) VALUES
          ('node-contract', 'contract:Vault', 'contract', 'Vault', 'repository-1',
           'snapshot-1', 'scope-1'),
          ('node-state', 'state:Vault.balance', 'state_variable', 'balance', 'repository-1',
           'snapshot-1', 'scope-1')
        """
    )

    subjects = app.coverage()["audit_coverage"]["subjects"]

    for category in ("contract", "function", "state_variable"):
        assert subjects[category]["total"] == 1
        assert subjects[category]["coverage_states"]["unseen"] == 1
        assert subjects[category]["assessment_outcomes"]["unassessed"] == 1
        assert subjects[category]["review_states"]["none"] == 1


def test_no_issue_identified_retains_work_summary_without_a_safety_claim(tmp_path: Path) -> None:
    app = ForgeCodeGraph(source=tmp_path, workspace=tmp_path)
    graph = _seed_graph(app.db_path)
    _seed_completed_run(graph)
    work_summary = "Reviewed authorization, accounting, and external-call ordering."

    result = app.record_coverage_event(
        _request(
            assessment_outcome=AssessmentOutcome.NO_ISSUE_IDENTIFIED,
            work_summary=work_summary,
        )
    )
    report = app.coverage(subject_stable_key="function:Vault.withdraw()")

    assert result["event"]["work_summary"] == work_summary
    assert result["current_position"]["assessment_outcome"] == "no_issue_identified"
    assert report["audit_coverage"]["subject"]["current_position"] == {
        "coverage_state": "investigated",
        "assessment_outcome": "no_issue_identified",
        "review_state": "none",
    }
    assert "safe" not in report["audit_coverage"]["subject"]["current_position"]


def test_subject_coverage_read_returns_ordered_history_and_typed_references(
    tmp_path: Path,
) -> None:
    app = ForgeCodeGraph(source=tmp_path, workspace=tmp_path)
    graph = _seed_graph(app.db_path)
    _seed_reference_records(graph)
    references = (
        AuditCoverageReference(
            kind=AuditCoverageReferenceKind.EVIDENCE,
            identifier="evidence-1",
        ),
    )
    app.record_coverage_event(
        _request(coverage_state=CoverageState.INSPECTED, references=references)
    )
    app.record_coverage_event(
        _request(
            review_state=ReviewState.REQUIRES_REVIEW,
            review_reason="Need runtime evidence.",
        )
    )

    report = app.coverage(subject_stable_key="function:Vault.withdraw()")

    subject = report["audit_coverage"]["subject"]
    assert subject["current_position"]["coverage_state"] == "investigated"
    assert [event["sequence"] for event in subject["events"]] == [1, 2]
    assert subject["events"][0]["references"] == [{"kind": "evidence", "identifier": "evidence-1"}]


def test_ingest_and_analysis_do_not_create_audit_coverage_events(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)

    app.ingest(codegraph_db, [build_info])
    app.analyze()

    graph = SecurityGraph(app.db_path)
    graph.migrate()
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 0


def test_coverage_cli_preserves_bare_report_and_records_explicit_event(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = ForgeCodeGraph(source=tmp_path, workspace=tmp_path)
    graph = _seed_graph(app.db_path)
    _seed_completed_run(graph)
    base_args = ["--source", str(tmp_path), "--workspace", str(tmp_path), "--json"]

    assert main([*base_args, "coverage"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["audit_coverage"]["subjects"]["function"]["coverage_states"]["unseen"] == 1
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 0

    assert (
        main(
            [
                *base_args,
                "coverage",
                "record",
                "--subject",
                "function:Vault.withdraw()",
                "--snapshot-id",
                "snapshot-1",
                "--scope-id",
                "scope-1",
                "--state",
                "investigated",
                "--assessment",
                "unassessed",
                "--review",
                "none",
                "--work-summary",
                "Reviewed authorization and external-call ordering.",
                "--actor",
                "auditor-1",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["event"]["sequence"] == 1
    assert result["current_position"]["coverage_state"] == "investigated"
    assert graph.scalar("SELECT COUNT(*) FROM audit_coverage_events") == 1
