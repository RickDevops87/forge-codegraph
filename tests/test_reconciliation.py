from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from forge_codegraph.db import SecurityGraph
from forge_codegraph.queries import GraphQueryService, QueryLimits
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.source_access import SourceManifestService, SourceReadService


@pytest.fixture
def reconciliation_boundary(target: Path, codegraph_db: Path, build_info: Path):
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    app.analyze()
    graph = SecurityGraph(app.db_path)
    snapshot_id = str(ingest["snapshot_id"])
    scope_id = str(ingest["scope_id"])
    repository_id = str(
        graph.scalar(
            "SELECT repository_id FROM analysis_runs WHERE snapshot_id=? LIMIT 1",
            (snapshot_id,),
        )
    )
    investigation_id = "investigation-reconcile"
    graph.execute(
        "INSERT INTO investigations(id, repository_id, snapshot_id, scope_id, operator, purpose) "
        "VALUES(?,?,?,?,?,?)",
        (investigation_id, repository_id, snapshot_id, scope_id, "operator", "reconcile"),
    )
    invocation_id = "invocation-reconcile"
    graph.execute(
        """INSERT INTO investigation_invocations(
        id, investigation_id, profile_name, profile_snapshot_json, profile_fingerprint,
        adapter_id, adapter_version, provider_family, endpoint_identity, requested_model,
        model_identity_state, generation_parameters_json, context_hash, status
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            invocation_id,
            investigation_id,
            "offline-test",
            "{}",
            "profile-hash",
            "fake-adapter",
            "1",
            "offline",
            "local",
            "fake-model",
            "identity_unresolved",
            "{}",
            "context-hash",
            "succeeded",
        ),
    )
    proposal_id = "proposal-reconcile"
    graph.execute(
        """INSERT INTO investigation_proposals(
        id, invocation_id, proposal_hash, response_hash, parser_id, parser_version,
        ordinal, suggested_kind
        ) VALUES(?,?,?,?,?,?,?,?)""",
        (
            proposal_id,
            invocation_id,
            "proposal-hash",
            "response-hash",
            "fixture-parser",
            "1",
            0,
            "hypothesis",
        ),
    )
    call_row = graph.query(
        """SELECT source.stable_key, target.stable_key, source.file_path
        FROM security_edges edge
        JOIN security_nodes source ON source.id=edge.source_node_id
        JOIN security_nodes target ON target.id=edge.target_node_id
        WHERE edge.snapshot_id=? AND edge.scope_id=?
          AND edge.relationship IN ('calls','internal_call')
        ORDER BY edge.id LIMIT 1""",
        (snapshot_id, scope_id),
    )
    assert call_row, "fixture must expose at least one deterministic call edge"
    subject_key, matched_target_key, subject_file = (str(value) for value in call_row[0])
    callees = GraphQueryService(graph, snapshot_id, scope_id).callees(
        subject_key, QueryLimits(max_depth=1, max_results=100)
    )
    callee_keys = {item.stable_key for item in callees.items}
    unsupported_target_key = next(
        str(row[0])
        for row in graph.query(
            "SELECT stable_key FROM security_nodes "
            "WHERE snapshot_id=? AND scope_id=? ORDER BY stable_key",
            (snapshot_id, scope_id),
        )
        if str(row[0]) not in callee_keys
    )
    manifest = SourceManifestService(graph, snapshot_id, scope_id).manifest(max_items=500)
    source_entry = next(
        entry
        for entry in manifest.entries
        if entry.start_offset is not None and entry.end_offset is not None
    )
    source_read = SourceReadService(graph, snapshot_id, scope_id).read_range(
        source_entry.file_path,
        source_entry.start_offset,
        source_entry.end_offset,
        ast_id=source_entry.ast_id,
    )
    analysis_run_id = str(
        graph.scalar(
            "SELECT id FROM analysis_runs WHERE snapshot_id=? ORDER BY started_at DESC LIMIT 1",
            (snapshot_id,),
        )
    )
    return {
        "app": app,
        "graph": graph,
        "snapshot_id": snapshot_id,
        "scope_id": scope_id,
        "repository_id": repository_id,
        "investigation_id": investigation_id,
        "proposal_id": proposal_id,
        "subject_key": subject_key,
        "matched_target_key": matched_target_key,
        "unsupported_target_key": unsupported_target_key,
        "subject_file": subject_file,
        "analysis_run_id": analysis_run_id,
        "source": source_read,
    }


def _counts(graph: SecurityGraph) -> dict[str, int]:
    return {
        table: int(graph.scalar(f"SELECT COUNT(*) FROM {table}"))
        for table in (
            "security_edges",
            "coverage_gaps",
            "audit_coverage_events",
            "security_findings",
        )
    }


def _source_reference(boundary):
    from forge_codegraph.reconciliation import ReconciliationSourceReference

    source = boundary["source"]
    return ReconciliationSourceReference(
        file_path=source.file_path,
        file_hash=source.file_hash,
        start_offset=source.start_offset,
        end_offset=source.end_offset,
        content_hash=hashlib.sha256(source.text.encode("utf-8")).hexdigest(),
    )


def _request(boundary, *, target_key: str, coverage_gap_ids: tuple[str, ...] = ()):
    from forge_codegraph.reconciliation import ReconciliationRequest

    return ReconciliationRequest(
        investigation_id=boundary["investigation_id"],
        relationship="callees",
        subject_key=boundary["subject_key"],
        target_key=target_key,
        proposal_id=boundary["proposal_id"],
        source_references=(_source_reference(boundary),),
        **({"coverage_gap_ids": coverage_gap_ids} if coverage_gap_ids else {}),
    )


def test_reconciliation_matched_persists_exact_graph_and_source_provenance(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import ReconciliationOutcome, ReconciliationService

    boundary = reconciliation_boundary
    graph = boundary["graph"]
    service = ReconciliationService(graph, boundary["snapshot_id"], boundary["scope_id"])
    before = _counts(graph)
    result = service.reconcile(_request(boundary, target_key=boundary["matched_target_key"]))

    assert result.outcome is ReconciliationOutcome.MATCHED
    assert result.reason_code == "exact-target-supported"
    assert result.request_hash and result.query_hash and result.result_hash
    assert _counts(graph) == before
    kinds = {
        str(row[0])
        for row in graph.query(
            "SELECT reference_kind FROM reconciliation_references WHERE reconciliation_id=?",
            (result.id,),
        )
    }
    assert {"security_node", "security_edge", "investigation_proposal", "source"} <= kinds
    row = graph.query(
        "SELECT proposal_id, outcome, reason_code, source_hashes_json "
        "FROM reconciliations WHERE id=?",
        (result.id,),
    )
    assert row and row[0][0] == boundary["proposal_id"]
    assert row[0][1:3] == ("matched", "exact-target-supported")
    assert boundary["source"].file_hash in str(row[0][3])

    repeated = service.reconcile(_request(boundary, target_key=boundary["matched_target_key"]))
    assert repeated.id == result.id
    assert graph.scalar("SELECT COUNT(*) FROM reconciliations WHERE id=?", (result.id,)) == 1


def test_reconciliation_model_unsupported_preserves_origin_without_graph_mutation(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import ReconciliationOutcome, ReconciliationService

    boundary = reconciliation_boundary
    graph = boundary["graph"]
    service = ReconciliationService(graph, boundary["snapshot_id"], boundary["scope_id"])
    before = _counts(graph)

    result = service.reconcile(_request(boundary, target_key=boundary["unsupported_target_key"]))

    assert result.outcome is ReconciliationOutcome.MODEL_UNSUPPORTED
    assert result.reason_code == "target-not-supported"
    assert _counts(graph) == before
    assert (
        graph.scalar("SELECT proposal_id FROM reconciliations WHERE id=?", (result.id,))
        == boundary["proposal_id"]
    )
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM reconciliation_references "
            "WHERE reconciliation_id=? AND reference_kind='investigation_proposal'",
            (result.id,),
        )
        == 1
    )


def _insert_gap(boundary, category: str, detail: str) -> str:
    graph = boundary["graph"]
    before_ids = {
        str(row[0])
        for row in graph.query(
            "SELECT id FROM coverage_gaps WHERE snapshot_id=? AND scope_id=?",
            (boundary["snapshot_id"], boundary["scope_id"]),
        )
    }
    graph.insert_gap(
        repository_id=boundary["repository_id"],
        commit_hash=None,
        analysis_run_id=boundary["analysis_run_id"],
        category=category,
        detail=detail,
        file_path=boundary["subject_file"],
        analyzer="reconciliation-test",
        snapshot_id=boundary["snapshot_id"],
        scope_id=boundary["scope_id"],
    )
    after_ids = {
        str(row[0])
        for row in graph.query(
            "SELECT id FROM coverage_gaps WHERE snapshot_id=? AND scope_id=?",
            (boundary["snapshot_id"], boundary["scope_id"]),
        )
    }
    created = after_ids - before_ids
    assert len(created) == 1
    return created.pop()


def test_reconciliation_graph_gap_records_review_target_without_inventing_edge(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import ReconciliationOutcome, ReconciliationService

    boundary = reconciliation_boundary
    graph = boundary["graph"]
    gap_id = _insert_gap(
        boundary,
        "unresolved-security-edge",
        "calls target: MissingTarget.doThing",
    )
    before = _counts(graph)
    result = ReconciliationService(graph, boundary["snapshot_id"], boundary["scope_id"]).reconcile(
        _request(
            boundary,
            target_key=boundary["unsupported_target_key"],
            coverage_gap_ids=(gap_id,),
        )
    )

    assert result.outcome is ReconciliationOutcome.GRAPH_GAP
    assert result.reason_code == "supported-unresolved-gap"
    assert _counts(graph) == before
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM reconciliation_references "
            "WHERE reconciliation_id=? AND reference_kind='coverage_gap' AND reference_id=?",
            (result.id, gap_id),
        )
        == 1
    )


def test_reconciliation_ambiguous_uses_supported_ambiguity_gap_without_mutation(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import ReconciliationOutcome, ReconciliationService

    boundary = reconciliation_boundary
    graph = boundary["graph"]
    gap_id = _insert_gap(
        boundary,
        "ambiguous-compiler-codegraph-crosswalk",
        "function symbol has multiple CodeGraph crosswalk candidates",
    )
    before = _counts(graph)

    result = ReconciliationService(graph, boundary["snapshot_id"], boundary["scope_id"]).reconcile(
        _request(
            boundary,
            target_key=boundary["unsupported_target_key"],
            coverage_gap_ids=(gap_id,),
        )
    )

    assert result.outcome is ReconciliationOutcome.AMBIGUOUS
    assert result.reason_code == "supported-ambiguity-gap"
    assert _counts(graph) == before
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM reconciliation_references "
            "WHERE reconciliation_id=? AND reference_kind='coverage_gap' AND reference_id=?",
            (result.id, gap_id),
        )
        == 1
    )


def test_reconciliation_rejects_unsupported_relationship_and_foreign_provenance(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import (
        ReconciliationError,
        ReconciliationRequest,
        ReconciliationService,
    )

    boundary = reconciliation_boundary
    service = ReconciliationService(
        boundary["graph"], boundary["snapshot_id"], boundary["scope_id"]
    )
    with pytest.raises(ReconciliationError, match="unsupported relationship"):
        service.reconcile(
            ReconciliationRequest(
                investigation_id=boundary["investigation_id"],
                relationship="unsupported_relation",
                subject_key=boundary["subject_key"],
                target_key=boundary["matched_target_key"],
                proposal_id=boundary["proposal_id"],
            )
        )
    with pytest.raises(ReconciliationError, match="proposal.*investigation boundary"):
        service.reconcile(
            ReconciliationRequest(
                investigation_id=boundary["investigation_id"],
                relationship="callees",
                subject_key=boundary["subject_key"],
                target_key=boundary["matched_target_key"],
                proposal_id="foreign-proposal",
            )
        )


def test_forge_reconcile_facade_uses_the_investigation_snapshot_boundary(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import ReconciliationOutcome

    boundary = reconciliation_boundary
    result = boundary["app"].reconcile(
        _request(boundary, target_key=boundary["matched_target_key"])
    )

    assert result.outcome is ReconciliationOutcome.MATCHED
    assert result.reason_code == "exact-target-supported"


def test_reconciliation_ignores_uncited_same_file_ambiguity_gap(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import ReconciliationOutcome, ReconciliationService

    boundary = reconciliation_boundary
    graph = boundary["graph"]
    _insert_gap(
        boundary,
        "ambiguous-compiler-codegraph-crosswalk",
        "function symbol has multiple CodeGraph crosswalk candidates",
    )

    result = ReconciliationService(graph, boundary["snapshot_id"], boundary["scope_id"]).reconcile(
        _request(boundary, target_key=boundary["unsupported_target_key"])
    )

    assert result.outcome is ReconciliationOutcome.MODEL_UNSUPPORTED
    assert result.reason_code == "target-not-supported"


def test_reconciliation_graph_gap_requires_explicit_real_gap_reference(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import (
        ReconciliationOutcome,
        ReconciliationRequest,
        ReconciliationService,
    )

    boundary = reconciliation_boundary
    graph = boundary["graph"]
    gap_id = _insert_gap(
        boundary,
        "unresolved-security-edge",
        "calls target: MissingTarget.doThing",
    )
    request = ReconciliationRequest(
        investigation_id=boundary["investigation_id"],
        relationship="callees",
        subject_key=boundary["subject_key"],
        target_key=boundary["unsupported_target_key"],
        proposal_id=boundary["proposal_id"],
        source_references=(_source_reference(boundary),),
        coverage_gap_ids=(gap_id,),
    )

    result = ReconciliationService(graph, boundary["snapshot_id"], boundary["scope_id"]).reconcile(
        request
    )
    assert result.outcome is ReconciliationOutcome.GRAPH_GAP
    assert result.reason_code == "supported-unresolved-gap"


def test_reconciliation_rejects_cited_gap_for_wrong_relationship(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import (
        ReconciliationError,
        ReconciliationRequest,
        ReconciliationService,
    )

    boundary = reconciliation_boundary
    gap_id = _insert_gap(
        boundary,
        "unresolved-security-edge",
        "reads_state target: value",
    )
    request = ReconciliationRequest(
        investigation_id=boundary["investigation_id"],
        relationship="callees",
        subject_key=boundary["subject_key"],
        target_key=boundary["unsupported_target_key"],
        proposal_id=boundary["proposal_id"],
        coverage_gap_ids=(gap_id,),
    )

    with pytest.raises(ReconciliationError, match="coverage gap.*relationship"):
        ReconciliationService(
            boundary["graph"], boundary["snapshot_id"], boundary["scope_id"]
        ).reconcile(request)


def test_reconciliation_exact_match_survives_bounded_query_truncation(
    reconciliation_boundary,
) -> None:
    from forge_codegraph.reconciliation import ReconciliationOutcome, ReconciliationService

    boundary = reconciliation_boundary
    graph = boundary["graph"]
    subject_id = str(
        graph.scalar(
            "SELECT id FROM security_nodes WHERE stable_key=? AND snapshot_id=? AND scope_id=?",
            (boundary["subject_key"], boundary["snapshot_id"], boundary["scope_id"]),
        )
    )
    matched_target_id = str(
        graph.scalar(
            "SELECT id FROM security_nodes WHERE stable_key=? AND snapshot_id=? AND scope_id=?",
            (boundary["matched_target_key"], boundary["snapshot_id"], boundary["scope_id"]),
        )
    )

    matched_edge_id = str(
        graph.scalar(
            "SELECT id FROM security_edges "
            "WHERE source_node_id=? AND target_node_id=? AND snapshot_id=? AND scope_id=? "
            "AND relationship IN ('calls','internal_call') ORDER BY id LIMIT 1",
            (subject_id, matched_target_id, boundary["snapshot_id"], boundary["scope_id"]),
        )
    )
    for index in range(101):
        dummy_id = graph.upsert_security_node(
            stable_key=f"000-reconcile-dummy-{index:03d}",
            category="function",
            name=f"dummy{index}",
            repository_id=boundary["repository_id"],
            commit_hash=None,
            snapshot_id=boundary["snapshot_id"],
            scope_id=boundary["scope_id"],
            analysis_run_id=boundary["analysis_run_id"],
            file_path=boundary["subject_file"],
            metadata={},
        )
        graph.execute(
            """INSERT INTO security_edges(
            id, source_node_id, target_node_id, relationship, repository_id,
            snapshot_id, scope_id, compilation_unit_id, commit_hash, in_scope,
            file_path, line, column_no, evidence_source, confidence,
            validation_status, derivation_kind, evidence_node_ids_json,
            analyzer_version, analysis_run_id, metadata_json
            ) SELECT ?, source_node_id, ?, relationship, repository_id,

            snapshot_id, scope_id, compilation_unit_id, commit_hash, in_scope,
            file_path, line, column_no, evidence_source, confidence,
            validation_status, derivation_kind, evidence_node_ids_json,
            analyzer_version, analysis_run_id, metadata_json
            FROM security_edges WHERE id=?""",
            (f"edge-reconcile-dummy-{index:03d}", dummy_id, matched_edge_id),
        )

    bounded = GraphQueryService(graph, boundary["snapshot_id"], boundary["scope_id"]).callees(
        boundary["subject_key"], QueryLimits(max_depth=1, max_results=100)
    )
    assert bounded.truncated is True
    assert boundary["matched_target_key"] not in {item.stable_key for item in bounded.items}

    before = _counts(graph)
    result = ReconciliationService(graph, boundary["snapshot_id"], boundary["scope_id"]).reconcile(
        _request(boundary, target_key=boundary["matched_target_key"])
    )

    assert result.outcome is ReconciliationOutcome.MATCHED
    assert result.reason_code == "exact-target-supported"
    assert _counts(graph) == before
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM reconciliation_references "
            "WHERE reconciliation_id=? AND reference_kind='security_edge' AND reference_id=?",
            (result.id, matched_edge_id),
        )
        == 1
    )
