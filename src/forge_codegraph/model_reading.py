from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any

from forge_codegraph.db import SecurityGraph, stable_id
from forge_codegraph.source_access import SourceManifest, SourceManifestEntry, SourceManifestService


class ModelReadError(ValueError):
    """Model-reading provenance violates its fixed investigation boundary."""


class ModelReadItemState(StrEnum):
    PENDING = "pending"
    READ = "read"
    NEEDS_CONTEXT = "needs_context"
    COMPLETE = "complete"
    BLOCKED = "blocked"


class ModelReadEventKind(StrEnum):
    PRESENTED = "presented"
    NEEDS_CONTEXT = "needs_context"
    COMPLETE = "complete"
    BLOCKED = "blocked"
    REPRIORITIZED = "reprioritized"


@dataclass(frozen=True)
class ModelReadItem:
    id: str
    worklist_id: str
    stable_key: str
    name: str
    subject_kind: str
    category: str
    dependency_reason: str
    initial_priority: int
    effective_priority: int
    ordinal: int
    state: ModelReadItemState
    file_path: str | None
    file_hash: str | None
    compilation_unit_id: str | None
    ast_id: int | None
    start_offset: int | None
    end_offset: int | None
    reference_hash: str


@dataclass(frozen=True)
class _Candidate:
    stable_key: str
    name: str
    subject_kind: str
    category: str
    dependency_reason: str
    priority: int
    file_path: str | None
    file_hash: str | None
    compilation_unit_id: str | None
    ast_id: int | None
    start_offset: int | None
    end_offset: int | None
    reference_json: str


_STATE_BY_EVENT = {
    ModelReadEventKind.PRESENTED: ModelReadItemState.READ,
    ModelReadEventKind.NEEDS_CONTEXT: ModelReadItemState.NEEDS_CONTEXT,
    ModelReadEventKind.COMPLETE: ModelReadItemState.COMPLETE,
    ModelReadEventKind.BLOCKED: ModelReadItemState.BLOCKED,
}
_TERMINAL_STATES = {ModelReadItemState.COMPLETE, ModelReadItemState.BLOCKED}
_EXTERNAL_RELATIONSHIPS = {
    "external_call",
    "delegatecalls_to",
    "callback",
    "trust_boundary",
    "transfers_native",
    "transfers_token",
}


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash_json(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


class ModelReadWorklistService:
    """Persist deterministic, non-authoritative source-reading progress."""

    def __init__(self, graph: SecurityGraph, snapshot_id: str, scope_id: str) -> None:
        if not snapshot_id or not scope_id:
            raise ModelReadError("snapshot and scope are required")
        self._graph = graph
        self._snapshot_id = snapshot_id
        self._scope_id = scope_id

    def create(self, investigation_id: str, *, created_by: str) -> str:
        if not created_by.strip():
            raise ModelReadError("created_by is required")
        row = self._graph.query(
            """SELECT repository_id FROM investigations
            WHERE id=? AND snapshot_id=? AND scope_id=?""",
            (investigation_id, self._snapshot_id, self._scope_id),
        )
        if not row:
            raise ModelReadError("investigation boundary does not match snapshot and scope")
        repository_id = str(row[0][0])
        manifest = SourceManifestService(
            self._graph,
            snapshot_id=self._snapshot_id,
            scope_id=self._scope_id,
        ).manifest(max_items=5000)
        manifest_hash = _hash_json(asdict(manifest))
        worklist_id = stable_id(
            "model-read-worklist",
            investigation_id,
            self._snapshot_id,
            self._scope_id,
            manifest_hash,
        )
        self._graph.execute(
            """INSERT OR IGNORE INTO model_read_worklists(
            id, investigation_id, repository_id, snapshot_id, scope_id, manifest_hash, created_by
            ) VALUES(?,?,?,?,?,?,?)""",
            (
                worklist_id,
                investigation_id,
                repository_id,
                self._snapshot_id,
                self._scope_id,
                manifest_hash,
                created_by,
            ),
        )
        candidates = self._candidates(manifest)
        for ordinal, candidate in enumerate(candidates):
            item_id = stable_id("model-read-item", worklist_id, candidate.stable_key)
            self._graph.execute(
                """INSERT OR IGNORE INTO model_read_items(
                id, worklist_id, stable_key, name, subject_kind, category, dependency_reason,
                initial_priority, ordinal, file_path, file_hash, compilation_unit_id, ast_id,
                start_offset, end_offset, reference_json
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    item_id,
                    worklist_id,
                    candidate.stable_key,
                    candidate.name,
                    candidate.subject_kind,
                    candidate.category,
                    candidate.dependency_reason,
                    candidate.priority,
                    ordinal,
                    candidate.file_path,
                    candidate.file_hash,
                    candidate.compilation_unit_id,
                    candidate.ast_id,
                    candidate.start_offset,
                    candidate.end_offset,
                    candidate.reference_json,
                ),
            )
        return worklist_id

    def next_items(self, worklist_id: str, max_items: int = 20) -> tuple[ModelReadItem, ...]:
        if not 1 <= max_items <= 100:
            raise ModelReadError("max_items must be between 1 and 100")
        self._require_worklist(worklist_id)
        rows = self._graph.query(
            """SELECT id FROM model_read_items
            WHERE worklist_id=? ORDER BY initial_priority, ordinal, stable_key""",
            (worklist_id,),
        )
        items = [self._item_view(str(row[0])) for row in rows]
        active = [item for item in items if item.state not in _TERMINAL_STATES]
        active.sort(key=lambda item: (item.effective_priority, item.ordinal, item.stable_key))
        return tuple(active[:max_items])

    def record_event(
        self,
        worklist_id: str,
        item_id: str,
        event_kind: ModelReadEventKind,
        *,
        actor: str,
        invocation_id: str | None = None,
        source_hash: str | None = None,
        priority: int | None = None,
        detail: dict[str, Any] | None = None,
    ) -> ModelReadItem:
        if not actor.strip():
            raise ModelReadError("actor is required")
        self._require_worklist(worklist_id)
        item = self._item_view(item_id)
        if item.worklist_id != worklist_id:
            raise ModelReadError("model-read item is outside worklist boundary")
        if event_kind is ModelReadEventKind.REPRIORITIZED:
            if priority is None or priority < 0:
                raise ModelReadError("reprioritized event requires a non-negative priority")
            if invocation_id is not None:
                raise ModelReadError("reprioritized event is an operator action")
        else:
            if priority is not None:
                raise ModelReadError("priority is only valid for reprioritized events")
            self._require_invocation(worklist_id, invocation_id)
            if item.file_hash is not None and source_hash != item.file_hash:
                raise ModelReadError("source hash does not match the worklist item")

        with self._graph.immediate_transaction():
            sequence = int(
                self._graph.scalar(
                    "SELECT COALESCE(MAX(sequence), 0) + 1 FROM model_read_events WHERE item_id=?",
                    (item_id,),
                )
            )
            event_id = stable_id("model-read-event", item_id, sequence, event_kind.value)
            self._graph.execute(
                """INSERT INTO model_read_events(
                id, worklist_id, item_id, sequence, event_kind, invocation_id,
                actor, source_hash, priority, detail_json
                ) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (
                    event_id,
                    worklist_id,
                    item_id,
                    sequence,
                    event_kind.value,
                    invocation_id,
                    actor,
                    source_hash,
                    priority,
                    _canonical_json(detail or {}),
                ),
            )
        return self._item_view(item_id)

    def _require_worklist(self, worklist_id: str) -> tuple[str, str]:
        rows = self._graph.query(
            """SELECT investigation_id, repository_id FROM model_read_worklists
            WHERE id=? AND snapshot_id=? AND scope_id=?""",
            (worklist_id, self._snapshot_id, self._scope_id),
        )
        if not rows:
            raise ModelReadError("worklist is outside the fixed snapshot and scope")
        return str(rows[0][0]), str(rows[0][1])

    def _require_invocation(self, worklist_id: str, invocation_id: str | None) -> None:
        if invocation_id is None:
            raise ModelReadError("model-read state event requires an invocation")
        investigation_id, _repository_id = self._require_worklist(worklist_id)
        rows = self._graph.query(
            "SELECT id FROM investigation_invocations WHERE id=? AND investigation_id=?",
            (invocation_id, investigation_id),
        )
        if not rows:
            raise ModelReadError("invocation is outside the worklist investigation boundary")

    def _item_view(self, item_id: str) -> ModelReadItem:
        rows = self._graph.query(
            """SELECT id, worklist_id, stable_key, name, subject_kind, category,
            dependency_reason, initial_priority, ordinal, file_path, file_hash,
            compilation_unit_id, ast_id, start_offset, end_offset, reference_json
            FROM model_read_items WHERE id=?""",
            (item_id,),
        )
        if not rows:
            raise ModelReadError("unknown model-read item")
        row = rows[0]
        events = self._graph.query(
            """SELECT event_kind, priority FROM model_read_events
            WHERE item_id=? ORDER BY sequence""",
            (item_id,),
        )
        state = ModelReadItemState.PENDING
        effective_priority = int(row[7])
        for raw_kind, raw_priority in events:
            kind = ModelReadEventKind(str(raw_kind))
            if kind is ModelReadEventKind.REPRIORITIZED:
                effective_priority = int(raw_priority)
            else:
                state = _STATE_BY_EVENT[kind]
        reference_json = str(row[15])
        return ModelReadItem(
            id=str(row[0]),
            worklist_id=str(row[1]),
            stable_key=str(row[2]),
            name=str(row[3]),
            subject_kind=str(row[4]),
            category=str(row[5]),
            dependency_reason=str(row[6]),
            initial_priority=int(row[7]),
            effective_priority=effective_priority,
            ordinal=int(row[8]),
            state=state,
            file_path=str(row[9]) if row[9] is not None else None,
            file_hash=str(row[10]) if row[10] is not None else None,
            compilation_unit_id=str(row[11]) if row[11] is not None else None,
            ast_id=int(row[12]) if row[12] is not None else None,
            start_offset=int(row[13]) if row[13] is not None else None,
            end_offset=int(row[14]) if row[14] is not None else None,
            reference_hash=hashlib.sha256(reference_json.encode("utf-8")).hexdigest(),
        )

    def _candidates(self, manifest: SourceManifest) -> tuple[_Candidate, ...]:
        base_targets = {
            relation.target_key
            for relation in manifest.relationships
            if relation.relationship == "inherits" and relation.target_key is not None
        }
        file_hashes = self._file_hashes()
        candidates = [self._entry_candidate(entry, base_targets) for entry in manifest.entries]
        for relation in manifest.relationships:
            if (
                relation.target_key is not None
                and relation.relationship not in _EXTERNAL_RELATIONSHIPS
            ):
                continue
            reference = asdict(relation)
            stable_key = stable_id(
                "model-read-relationship",
                relation.source_key,
                relation.relationship,
                relation.target_key or "unresolved",
                relation.file_path,
                relation.line,
                relation.column,
            )
            candidates.append(
                _Candidate(
                    stable_key=stable_key,
                    name=relation.relationship,
                    subject_kind="relationship",
                    category="relationship",
                    dependency_reason="external_or_unresolved_relationship",
                    priority=70,
                    file_path=relation.file_path,
                    file_hash=file_hashes.get(relation.file_path),
                    compilation_unit_id=None,
                    ast_id=None,
                    start_offset=None,
                    end_offset=None,
                    reference_json=_canonical_json(reference),
                )
            )
        for gap in manifest.gaps:
            candidates.append(
                _Candidate(
                    stable_key=stable_id("model-read-gap", self._snapshot_id, self._scope_id, gap),
                    name=gap,
                    subject_kind="gap",
                    category="gap",
                    dependency_reason="unresolved_relationship",
                    priority=70,
                    file_path=None,
                    file_hash=None,
                    compilation_unit_id=None,
                    ast_id=None,
                    start_offset=None,
                    end_offset=None,
                    reference_json=_canonical_json({"gap": gap}),
                )
            )
        candidates.sort(key=lambda candidate: (candidate.priority, candidate.stable_key))
        return tuple(candidates)

    def _entry_candidate(
        self,
        entry: SourceManifestEntry,
        base_targets: set[str],
    ) -> _Candidate:
        priority, reason = self._entry_priority(entry, base_targets)
        return _Candidate(
            stable_key=entry.stable_key,
            name=entry.name,
            subject_kind="source",
            category=entry.category,
            dependency_reason=reason,
            priority=priority,
            file_path=entry.file_path,
            file_hash=entry.file_hash,
            compilation_unit_id=entry.compilation_unit_id,
            ast_id=entry.ast_id,
            start_offset=entry.start_offset,
            end_offset=entry.end_offset,
            reference_json=_canonical_json(asdict(entry)),
        )

    @staticmethod
    def _entry_priority(entry: SourceManifestEntry, base_targets: set[str]) -> tuple[int, str]:
        if entry.stable_key in base_targets:
            return 20, "base_contract"
        if entry.category in {"contract", "interface"}:
            return 10, "contract"
        if entry.category == "library" or entry.compiler_kind == "library":
            return 50, "library_dependency"
        if entry.category == "modifier":
            return 30, "authorization_context"
        if entry.category == "function":
            if entry.visibility in {"public", "external"} or entry.compiler_kind in {
                "constructor",
                "receive",
                "fallback",
            }:
                return 40, "entrypoint"
            return 50, "internal_callee"
        if entry.category == "state_variable":
            return 60, "relevant_state"
        return 55, "dependency_context"

    def _file_hashes(self) -> dict[str, str]:
        rows = self._graph.query(
            """SELECT file_path, content_hash FROM snapshot_files
            WHERE snapshot_id=? AND in_scope=1 ORDER BY file_path""",
            (self._snapshot_id,),
        )
        return {str(path): str(digest) for path, digest in rows}
