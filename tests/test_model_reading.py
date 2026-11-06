from __future__ import annotations

from pathlib import Path

import pytest

from forge_codegraph.db import SecurityGraph
from forge_codegraph.model_reading import (
    ModelReadError,
    ModelReadEventKind,
    ModelReadItemState,
    ModelReadWorklistService,
)
from forge_codegraph.service import ForgeCodeGraph


@pytest.fixture
def model_read_boundary(target: Path, codegraph_db: Path, build_info: Path):
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    snapshot_id = str(ingest["snapshot_id"])
    scope_id = str(ingest["scope_id"])
    repository_id = str(
        graph.scalar(
            "SELECT repository_id FROM analysis_runs WHERE snapshot_id=? LIMIT 1", (snapshot_id,)
        )
    )
    investigation_id = "investigation-model-read"
    graph.execute(
        "INSERT INTO investigations(id, repository_id, snapshot_id, scope_id, operator, purpose) "
        "VALUES(?,?,?,?,?,?)",
        (investigation_id, repository_id, snapshot_id, scope_id, "operator", "model reading"),
    )
    invocation_id = "invocation-model-read"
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
    return graph, snapshot_id, scope_id, investigation_id, invocation_id


def test_worklist_order_is_dependency_aware_and_deterministic(model_read_boundary) -> None:
    graph, snapshot_id, scope_id, investigation_id, _invocation_id = model_read_boundary
    service = ModelReadWorklistService(graph, snapshot_id=snapshot_id, scope_id=scope_id)
    first_worklist = service.create(investigation_id=investigation_id, created_by="operator")
    second_worklist = service.create(investigation_id=investigation_id, created_by="operator")
    assert second_worklist == first_worklist

    items = service.next_items(first_worklist, max_items=100)
    assert items
    assert all(item.state is ModelReadItemState.PENDING for item in items)
    assert [(item.effective_priority, item.ordinal, item.stable_key) for item in items] == sorted(
        (item.effective_priority, item.ordinal, item.stable_key) for item in items
    )

    positions = {item.name: index for index, item in enumerate(items)}
    assert positions["Fixture"] < positions["onlyOwner"]
    assert positions["onlyOwner"] < positions["setValue"]
    assert positions["setValue"] < positions["_touch"]
    assert positions["_touch"] < positions["value"]

    set_value = next(item for item in items if item.name == "setValue")
    assert set_value.file_path == "src/Fixture.sol"
    assert set_value.file_hash
    assert set_value.ast_id is not None
    assert set_value.dependency_reason == "entrypoint"


def test_events_derive_state_and_priority_without_mutating_authoritative_tables(
    model_read_boundary,
) -> None:
    graph, snapshot_id, scope_id, investigation_id, invocation_id = model_read_boundary
    service = ModelReadWorklistService(graph, snapshot_id=snapshot_id, scope_id=scope_id)
    worklist_id = service.create(investigation_id=investigation_id, created_by="operator")
    item = next(item for item in service.next_items(worklist_id, 100) if item.name == "setValue")
    before = {
        table: int(graph.scalar(f"SELECT COUNT(*) FROM {table}"))
        for table in ("security_edges", "audit_coverage_events", "security_findings")
    }

    with pytest.raises(ModelReadError, match="source hash"):
        service.record_event(
            worklist_id,
            item.id,
            ModelReadEventKind.PRESENTED,
            actor="operator",
            invocation_id=invocation_id,
            source_hash="wrong-hash",
        )

    read_item = service.record_event(
        worklist_id,
        item.id,
        ModelReadEventKind.PRESENTED,
        actor="operator",
        invocation_id=invocation_id,
        source_hash=item.file_hash,
    )
    assert read_item.state is ModelReadItemState.READ

    reprioritized = service.record_event(
        worklist_id,
        item.id,
        ModelReadEventKind.REPRIORITIZED,
        actor="operator",
        priority=1,
    )
    assert reprioritized.state is ModelReadItemState.READ
    assert reprioritized.effective_priority == 1
    completed = service.record_event(
        worklist_id,
        item.id,
        ModelReadEventKind.COMPLETE,
        actor="operator",
        invocation_id=invocation_id,
        source_hash=item.file_hash,
    )
    assert completed.state is ModelReadItemState.COMPLETE
    assert item.id not in {candidate.id for candidate in service.next_items(worklist_id, 100)}

    after = {
        table: int(graph.scalar(f"SELECT COUNT(*) FROM {table}"))
        for table in ("security_edges", "audit_coverage_events", "security_findings")
    }
    assert after == before
    assert graph.scalar("SELECT COUNT(*) FROM model_read_events") == 3
    item_columns = {row[1] for row in graph.query("PRAGMA table_info(model_read_items)")}
    assert "state" not in item_columns
    assert "effective_priority" not in item_columns


def test_worklist_rejects_investigation_outside_boundary(model_read_boundary) -> None:
    graph, snapshot_id, scope_id, _investigation_id, _invocation_id = model_read_boundary
    service = ModelReadWorklistService(graph, snapshot_id=snapshot_id, scope_id=scope_id)

    with pytest.raises(ModelReadError, match="investigation boundary"):
        service.create(investigation_id="other-investigation", created_by="operator")
