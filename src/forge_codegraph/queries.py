from __future__ import annotations

import json
from dataclasses import dataclass

from forge_codegraph.db import SecurityGraph
from forge_codegraph.domain import (
    Confidence,
    DerivationKind,
    EvidenceSource,
    GraphEdgeRef,
    GraphNodeRef,
    GraphPath,
    QueryResult,
    Relationship,
    SecurityNodeCategory,
    ValidationStatus,
)


class QueryLimitError(ValueError):
    """A request exceeded the public query resource limits."""


@dataclass(frozen=True)
class QueryLimits:
    max_depth: int = 4
    max_results: int = 100

    def validate(self) -> None:
        if not 1 <= self.max_depth <= 8:
            raise QueryLimitError("max_depth must be between 1 and 8")
        if not 1 <= self.max_results <= 1000:
            raise QueryLimitError("max_results must be between 1 and 1000")


DEFAULT_QUERY_LIMITS = QueryLimits()
QUERY_OPERATIONS = (
    "callers",
    "callees",
    "state-readers",
    "state-writers",
    "external-calls",
    "privileged-functions",
    "dependencies",
    "upgrade-paths",
    "paths",
)


class GraphQueryService:
    """Bounded, read-only graph questions for one snapshot and scope."""

    def __init__(self, graph: SecurityGraph, snapshot_id: str, scope_id: str | None) -> None:
        if not snapshot_id:
            raise ValueError("snapshot_id is required")
        self._graph = graph
        self._snapshot_id = snapshot_id
        self._scope_id = scope_id

    def callers(
        self, function_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphNodeRef]:
        return self._related_nodes(
            function_key,
            relationships=(Relationship.CALLS, Relationship.INTERNAL_CALL),
            inbound=True,
            limits=limits,
        )

    def callees(
        self, function_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphNodeRef]:
        return self._related_nodes(
            function_key,
            relationships=(Relationship.CALLS, Relationship.INTERNAL_CALL),
            inbound=False,
            limits=limits,
        )

    def state_readers(
        self, state_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphNodeRef]:
        return self._related_nodes(
            state_key,
            relationships=(Relationship.READS_STATE,),
            inbound=True,
            limits=limits,
        )

    def state_writers(
        self, state_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphNodeRef]:
        return self._related_nodes(
            state_key,
            relationships=(Relationship.WRITES_STATE, Relationship.MODIFIES_STATE),
            inbound=True,
            limits=limits,
        )

    def external_calls(
        self, function_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphNodeRef]:
        return self._related_nodes(
            function_key,
            relationships=(Relationship.EXTERNAL_CALL, Relationship.DELEGATECALLS_TO),
            inbound=False,
            limits=limits,
        )

    def privileged_functions(
        self, subject_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphNodeRef]:
        return self._related_nodes(
            subject_key,
            relationships=(Relationship.PRIVILEGED_OPERATION,),
            inbound=False,
            limits=limits,
        )

    def dependencies(
        self, subject_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphNodeRef]:
        return self._related_nodes(
            subject_key,
            relationships=(Relationship.IMPORTS, Relationship.INHERITS, Relationship.USES),
            inbound=False,
            limits=limits,
        )

    def upgrade_paths(
        self, subject_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphNodeRef]:
        return self._related_nodes(
            subject_key,
            relationships=(
                Relationship.UPGRADES_TO,
                Relationship.IMPLEMENTATION,
                Relationship.PROXY,
                Relationship.ADMIN,
            ),
            inbound=False,
            limits=limits,
        )

    def paths(
        self, source_key: str, target_key: str, limits: QueryLimits = DEFAULT_QUERY_LIMITS
    ) -> QueryResult[GraphPath]:
        limits.validate()
        source = self._node_for_key(source_key)
        target = self._node_for_key(target_key)
        if source is None or target is None:
            return QueryResult(items=(), nodes=(), edges=())

        paths: list[GraphPath] = []
        queue: list[GraphPath] = [GraphPath(nodes=(source,), edges=())]
        while queue and len(paths) < limits.max_results:
            current = queue.pop(0)
            tail = current.nodes[-1]
            if tail.id == target.id and current.edges:
                paths.append(current)
                continue
            if len(current.edges) == limits.max_depth:
                continue
            for edge in self._outgoing_edges(tail.id):
                if edge.target is None or any(node.id == edge.target.id for node in current.nodes):
                    continue
                queue.append(
                    GraphPath(
                        nodes=(*current.nodes, edge.target),
                        edges=(*current.edges, edge),
                    )
                )

        truncated = bool(queue) and len(paths) == limits.max_results
        edges = tuple(edge for path in paths for edge in path.edges)
        nodes = tuple(node for path in paths for node in path.nodes)
        return QueryResult(items=tuple(paths), nodes=nodes, edges=edges, truncated=truncated)

    def _related_nodes(
        self,
        subject_key: str,
        *,
        relationships: tuple[Relationship, ...],
        inbound: bool,
        limits: QueryLimits,
    ) -> QueryResult[GraphNodeRef]:
        limits.validate()
        subject = self._node_for_key(subject_key)
        if subject is None:
            return QueryResult(items=(), nodes=(), edges=())
        edges = self._edges_for_subject(subject.id, relationships, inbound)
        truncated = len(edges) > limits.max_results
        edges = edges[: limits.max_results]
        nodes: list[GraphNodeRef] = []
        for edge in edges:
            node = edge.source if inbound else edge.target
            if node is not None:
                nodes.append(node)
        node_refs = tuple(nodes)
        return QueryResult(items=node_refs, nodes=node_refs, edges=edges, truncated=truncated)

    def _node_for_key(self, stable_key: str) -> GraphNodeRef | None:
        rows = self._graph.query(
            """
            SELECT id, stable_key, category, name, file_path, line, column_no
            FROM security_nodes
            WHERE stable_key=? AND snapshot_id=? AND scope_id IS ?
            ORDER BY id LIMIT 1
            """,
            (stable_key, self._snapshot_id, self._scope_id),
        )
        return self._node_from_row(rows[0]) if rows else None

    def _edges_for_subject(
        self,
        subject_id: str,
        relationships: tuple[Relationship, ...],
        inbound: bool,
    ) -> tuple[GraphEdgeRef, ...]:
        direction = "target_node_id" if inbound else "source_node_id"
        placeholders = ", ".join("?" for _ in relationships)
        rows = self._graph.query(
            f"""
            SELECT e.id, e.relationship, e.evidence_source, e.confidence,
                   e.validation_status, e.derivation_kind, e.evidence_node_ids_json,
                   e.file_path, e.line, e.column_no, e.analyzer_version,
                   source.id, source.stable_key, source.category, source.name,
                   source.file_path, source.line, source.column_no,
                   target.id, target.stable_key, target.category, target.name,
                   target.file_path, target.line, target.column_no
            FROM security_edges e
            JOIN security_nodes source ON source.id=e.source_node_id
            LEFT JOIN security_nodes target ON target.id=e.target_node_id
            WHERE e.{direction}=? AND e.snapshot_id=? AND e.scope_id IS ?
              AND e.relationship IN ({placeholders})
            ORDER BY e.relationship, source.stable_key, target.stable_key, e.id
            """,
            (
                subject_id,
                self._snapshot_id,
                self._scope_id,
                *(item.value for item in relationships),
            ),
        )
        return tuple(self._edge_from_row(row) for row in rows)

    def _outgoing_edges(self, source_id: str) -> tuple[GraphEdgeRef, ...]:
        rows = self._graph.query(
            """
            SELECT e.id, e.relationship, e.evidence_source, e.confidence,
                   e.validation_status, e.derivation_kind, e.evidence_node_ids_json,
                   e.file_path, e.line, e.column_no, e.analyzer_version,
                   source.id, source.stable_key, source.category, source.name,
                   source.file_path, source.line, source.column_no,
                   target.id, target.stable_key, target.category, target.name,
                   target.file_path, target.line, target.column_no
            FROM security_edges e
            JOIN security_nodes source ON source.id=e.source_node_id
            LEFT JOIN security_nodes target ON target.id=e.target_node_id
            WHERE e.source_node_id=? AND e.snapshot_id=? AND e.scope_id IS ?
            ORDER BY e.relationship, source.stable_key, target.stable_key, e.id
            """,
            (source_id, self._snapshot_id, self._scope_id),
        )
        return tuple(self._edge_from_row(row) for row in rows)

    @staticmethod
    def _node_from_row(row: tuple[object, ...]) -> GraphNodeRef:
        node_id, stable_key, category, name, file_path, line, column = row
        return GraphNodeRef(
            id=str(node_id),
            stable_key=str(stable_key),
            category=SecurityNodeCategory(str(category)),
            name=str(name),
            file_path=str(file_path) if file_path is not None else None,
            line=_optional_int(line),
            column=_optional_int(column),
        )

    @classmethod
    def _edge_from_row(cls, row: tuple[object, ...]) -> GraphEdgeRef:
        values = row
        source = cls._node_from_row(values[11:18])
        target = cls._node_from_row(values[18:25]) if values[18] is not None else None
        return GraphEdgeRef(
            id=str(values[0]),
            relationship=Relationship(str(values[1])),
            evidence_source=EvidenceSource(str(values[2])),
            confidence=Confidence(str(values[3])),
            validation_status=ValidationStatus(str(values[4])),
            derivation_kind=DerivationKind(str(values[5])),
            evidence_node_ids=tuple(json.loads(str(values[6]))),
            file_path=str(values[7]),
            line=_optional_int(values[8]),
            column=_optional_int(values[9]),
            analyzer_version=str(values[10]),
            source=source,
            target=target,
        )


def _optional_int(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value)
    raise TypeError(f"expected an integer database value, got {type(value).__name__}")
