from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from enum import StrEnum

from forge_codegraph.db import SecurityGraph, stable_id
from forge_codegraph.domain import GraphNodeRef, QueryResult
from forge_codegraph.queries import GraphQueryService, QueryLimits
from forge_codegraph.source_access import SourceAccessError, SourceReadService


class ReconciliationError(ValueError):
    """A reconciliation request violates its fixed evidence boundary."""


class ReconciliationOutcome(StrEnum):
    MATCHED = "matched"
    GRAPH_GAP = "graph_gap"
    MODEL_UNSUPPORTED = "model_unsupported"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True)
class ReconciliationSourceReference:
    file_path: str
    file_hash: str
    start_offset: int
    end_offset: int
    content_hash: str

    def validate(self) -> None:
        if (
            not self.file_path.strip()
            or not self.file_hash.strip()
            or not self.content_hash.strip()
        ):
            raise ReconciliationError("source reference fields must be non-blank")
        if self.start_offset < 0 or self.end_offset <= self.start_offset:
            raise ReconciliationError("source reference range is invalid")


@dataclass(frozen=True)
class ReconciliationRequest:
    investigation_id: str
    relationship: str
    subject_key: str
    target_key: str
    claim_id: str | None = None
    proposal_id: str | None = None
    source_references: tuple[ReconciliationSourceReference, ...] = ()
    coverage_gap_ids: tuple[str, ...] = ()

    def validate(self) -> None:
        for name, value in (
            ("investigation_id", self.investigation_id),
            ("relationship", self.relationship),
            ("subject_key", self.subject_key),
            ("target_key", self.target_key),
        ):
            if not value.strip():
                raise ReconciliationError(f"{name} must be non-blank")
        if (self.claim_id is None) == (self.proposal_id is None):
            raise ReconciliationError("supply exactly one claim_id or proposal_id")
        for reference in self.source_references:
            reference.validate()
        if any(not gap_id.strip() for gap_id in self.coverage_gap_ids):
            raise ReconciliationError("coverage gap ids must be non-blank")
        if len(set(self.coverage_gap_ids)) != len(self.coverage_gap_ids):
            raise ReconciliationError("coverage gap ids must be unique")


@dataclass(frozen=True)
class ReconciliationResult:
    id: str
    outcome: ReconciliationOutcome
    reason_code: str
    request_hash: str
    query_hash: str
    result_hash: str


@dataclass(frozen=True)
class _RelationshipRule:
    method_name: str
    unresolved_relationships: frozenset[str]
    ambiguous_gap_categories: frozenset[str]
    inbound: bool


_RELATIONSHIPS = {
    "callees": _RelationshipRule(
        "callees",
        frozenset({"calls", "internal_call"}),
        frozenset({"ambiguous-compiler-codegraph-crosswalk", "ambiguous-abi-compiler-crosswalk"}),
        False,
    ),
    "state-readers": _RelationshipRule(
        "state_readers",
        frozenset({"reads_state"}),
        frozenset({"ambiguous-compiler-codegraph-crosswalk"}),
        True,
    ),
    "state-writers": _RelationshipRule(
        "state_writers",
        frozenset({"writes_state", "modifies_state"}),
        frozenset({"ambiguous-compiler-codegraph-crosswalk"}),
        True,
    ),
    "external-calls": _RelationshipRule(
        "external_calls",
        frozenset({"external_call", "delegatecalls_to"}),
        frozenset({"ambiguous-compiler-codegraph-crosswalk", "ambiguous-abi-compiler-crosswalk"}),
        False,
    ),
    "dependencies": _RelationshipRule(
        "dependencies",
        frozenset({"imports", "inherits", "uses"}),
        frozenset({"ambiguous-compiler-codegraph-crosswalk"}),
        False,
    ),
}


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash_json(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


class ReconciliationService:
    """Compare model provenance to deterministic graph/compiler evidence without mutation."""

    def __init__(self, graph: SecurityGraph, snapshot_id: str, scope_id: str) -> None:
        if not snapshot_id.strip() or not scope_id.strip():
            raise ReconciliationError("snapshot and scope are required")
        self._graph = graph
        self._snapshot_id = snapshot_id
        self._scope_id = scope_id

    def reconcile(self, request: ReconciliationRequest) -> ReconciliationResult:
        request.validate()
        rule = _RELATIONSHIPS.get(request.relationship)
        if rule is None:
            raise ReconciliationError("unsupported relationship")
        repository_id = self._repository_for_investigation(request.investigation_id)
        self._validate_origin(request)
        subject = self._node_for_key(request.subject_key)
        if subject is None:
            raise ReconciliationError("subject is outside reconciliation boundary")
        target = self._node_for_key(request.target_key)
        source_hashes = self._validate_sources(request.source_references)
        query_service = GraphQueryService(self._graph, self._snapshot_id, self._scope_id)
        method = getattr(query_service, rule.method_name)
        query_result = method(request.subject_key, QueryLimits(max_depth=1, max_results=100))
        exact_edge_id = self._exact_edge_id(subject, target, rule) if target is not None else None
        query_payload = {
            "relationship": request.relationship,
            "subject_key": request.subject_key,
            "target_key": request.target_key,
            "bounded_result": asdict(query_result),
            "exact_edge_id": exact_edge_id,
        }
        query_hash = _hash_json(query_payload)
        ambiguity_gaps, unresolved_gaps = self._referenced_gaps(request.coverage_gap_ids, rule)
        if exact_edge_id is not None:
            outcome = ReconciliationOutcome.MATCHED
            reason_code = "exact-target-supported"
            selected_gaps: tuple[tuple[object, ...], ...] = ()
        elif ambiguity_gaps:
            outcome = ReconciliationOutcome.AMBIGUOUS
            reason_code = "supported-ambiguity-gap"
            selected_gaps = ambiguity_gaps
        elif unresolved_gaps:
            outcome = ReconciliationOutcome.GRAPH_GAP
            reason_code = "supported-unresolved-gap"
            selected_gaps = unresolved_gaps
        else:
            outcome = ReconciliationOutcome.MODEL_UNSUPPORTED
            reason_code = "target-not-supported"
            selected_gaps = ()

        references, evidence_hashes = self._references(
            request=request,
            subject=subject,
            target=target,
            query_result=query_result,
            exact_edge_id=exact_edge_id,
            selected_gaps=selected_gaps,
        )
        request_payload = asdict(request)
        request_payload["coverage_gap_ids"] = sorted(request.coverage_gap_ids)
        request_hash = _hash_json(request_payload)
        result_payload = {
            "outcome": outcome.value,
            "reason_code": reason_code,
            "query_hash": query_hash,
            "source_hashes": source_hashes,
            "evidence_hashes": evidence_hashes,
            "references": references,
        }
        result_hash = _hash_json(result_payload)
        reconciliation_id = stable_id(
            "reconciliation",
            request.investigation_id,
            self._snapshot_id,
            self._scope_id,
            request_hash,
            result_hash,
        )
        self._persist(
            reconciliation_id=reconciliation_id,
            request=request,
            repository_id=repository_id,
            request_hash=request_hash,
            query_hash=query_hash,
            result_hash=result_hash,
            outcome=outcome,
            reason_code=reason_code,
            source_hashes=source_hashes,
            evidence_hashes=evidence_hashes,
            references=references,
        )
        return ReconciliationResult(
            id=reconciliation_id,
            outcome=outcome,
            reason_code=reason_code,
            request_hash=request_hash,
            query_hash=query_hash,
            result_hash=result_hash,
        )

    def _repository_for_investigation(self, investigation_id: str) -> str:
        rows = self._graph.query(
            """SELECT repository_id FROM investigations
            WHERE id=? AND snapshot_id=? AND scope_id=?""",
            (investigation_id, self._snapshot_id, self._scope_id),
        )
        if len(rows) != 1:
            raise ReconciliationError("investigation boundary does not match snapshot and scope")
        return str(rows[0][0])

    def _validate_origin(self, request: ReconciliationRequest) -> None:
        if request.claim_id is not None:
            found = self._graph.scalar(
                "SELECT id FROM investigation_claims WHERE id=? AND investigation_id=?",
                (request.claim_id, request.investigation_id),
            )
            if found is None:
                raise ReconciliationError("claim is outside investigation boundary")
            return
        found = self._graph.scalar(
            """SELECT proposal.id FROM investigation_proposals proposal
            JOIN investigation_invocations invocation ON invocation.id=proposal.invocation_id
            WHERE proposal.id=? AND invocation.investigation_id=?""",
            (request.proposal_id, request.investigation_id),
        )
        if found is None:
            raise ReconciliationError("proposal is outside investigation boundary")

    def _node_for_key(self, stable_key: str) -> _NodeEvidence | None:
        rows = self._graph.query(
            """SELECT id, stable_key, file_path FROM security_nodes
            WHERE stable_key=? AND snapshot_id=? AND scope_id=?""",
            (stable_key, self._snapshot_id, self._scope_id),
        )
        if not rows:
            return None
        if len(rows) != 1:
            raise ReconciliationError("stable key is ambiguous inside reconciliation boundary")
        return _NodeEvidence(
            id=str(rows[0][0]),
            stable_key=str(rows[0][1]),
            file_path=str(rows[0][2]) if rows[0][2] is not None else None,
        )

    def _exact_edge_id(
        self,
        subject: _NodeEvidence,
        target: _NodeEvidence,
        rule: _RelationshipRule,
    ) -> str | None:
        source_id, target_id = (target.id, subject.id) if rule.inbound else (subject.id, target.id)
        placeholders = ",".join("?" for _ in rule.unresolved_relationships)
        rows = self._graph.query(
            f"""SELECT id FROM security_edges
            WHERE source_node_id=? AND target_node_id=? AND snapshot_id=? AND scope_id=?
              AND relationship IN ({placeholders})
            ORDER BY id LIMIT 1""",
            (
                source_id,
                target_id,
                self._snapshot_id,
                self._scope_id,
                *sorted(rule.unresolved_relationships),
            ),
        )
        return str(rows[0][0]) if rows else None

    def _validate_sources(
        self, references: tuple[ReconciliationSourceReference, ...]
    ) -> tuple[str, ...]:
        hashes: set[str] = set()
        reader = SourceReadService(self._graph, self._snapshot_id, self._scope_id)
        for reference in references:
            try:
                read = reader.read_range(
                    reference.file_path,
                    reference.start_offset,
                    reference.end_offset,
                )
            except SourceAccessError as error:
                raise ReconciliationError(str(error)) from error
            content_hash = hashlib.sha256(read.text.encode("utf-8")).hexdigest()
            if read.file_hash != reference.file_hash or content_hash != reference.content_hash:
                raise ReconciliationError("source reconciliation hash does not match snapshot")
            hashes.update((reference.file_hash, reference.content_hash))
        return tuple(sorted(hashes))

    def _referenced_gaps(
        self, gap_ids: tuple[str, ...], rule: _RelationshipRule
    ) -> tuple[tuple[tuple[object, ...], ...], tuple[tuple[object, ...], ...]]:
        if not gap_ids:
            return (), ()
        placeholders = ",".join("?" for _ in gap_ids)
        rows = self._graph.query(
            f"""SELECT id, category, file_path, line, detail, analyzer FROM coverage_gaps
            WHERE id IN ({placeholders}) AND snapshot_id=? AND scope_id=?
            ORDER BY id""",
            (*gap_ids, self._snapshot_id, self._scope_id),
        )
        if len(rows) != len(gap_ids):
            raise ReconciliationError("coverage gap is outside reconciliation boundary")
        ambiguous: list[tuple[object, ...]] = []
        unresolved: list[tuple[object, ...]] = []
        for row in rows:
            category = str(row[1])
            detail = str(row[4])
            if category == "unresolved-security-edge":
                relationship = detail.split(" target:", 1)[0] if " target:" in detail else ""
                if relationship not in rule.unresolved_relationships:
                    raise ReconciliationError(
                        "coverage gap does not support reconciliation relationship"
                    )
                unresolved.append(row)
                continue
            if category in rule.ambiguous_gap_categories:
                ambiguous.append(row)
                continue
            raise ReconciliationError("coverage gap does not support reconciliation relationship")
        return tuple(ambiguous), tuple(unresolved)

    def _references(
        self,
        *,
        request: ReconciliationRequest,
        subject: _NodeEvidence,
        target: _NodeEvidence | None,
        query_result: QueryResult[GraphNodeRef],
        exact_edge_id: str | None,
        selected_gaps: tuple[tuple[object, ...], ...],
    ) -> tuple[tuple[dict[str, object], ...], tuple[str, ...]]:
        references: list[dict[str, object]] = []
        evidence_hashes: set[str] = set()
        origin_kind = (
            "investigation_claim" if request.claim_id is not None else "investigation_proposal"
        )
        origin_id = request.claim_id or request.proposal_id
        references.append({"reference_kind": origin_kind, "reference_id": origin_id})
        references.append({"reference_kind": "security_node", "reference_id": subject.id})
        if target is not None:
            references.append({"reference_kind": "security_node", "reference_id": target.id})
        for node in query_result.nodes:
            references.append({"reference_kind": "security_node", "reference_id": node.id})
        edge_ids = {edge.id for edge in query_result.edges}
        if exact_edge_id is not None:
            edge_ids.add(exact_edge_id)
        for edge_id in sorted(edge_ids):
            references.append({"reference_kind": "security_edge", "reference_id": edge_id})
            for evidence_id, artifact_hash, detail_json in self._graph.query(
                "SELECT id, artifact_hash, detail_json FROM evidence WHERE edge_id=? ORDER BY id",
                (edge_id,),
            ):
                digest = (
                    str(artifact_hash)
                    if artifact_hash
                    else hashlib.sha256(str(detail_json).encode("utf-8")).hexdigest()
                )
                evidence_hashes.add(digest)
                references.append(
                    {
                        "reference_kind": "evidence",
                        "reference_id": str(evidence_id),
                        "content_hash": digest,
                    }
                )
        for gap in selected_gaps:
            references.append({"reference_kind": "coverage_gap", "reference_id": str(gap[0])})
        for source in request.source_references:
            references.append(
                {
                    "reference_kind": "source",
                    "file_path": source.file_path,
                    "file_hash": source.file_hash,
                    "start_offset": source.start_offset,
                    "end_offset": source.end_offset,
                    "content_hash": source.content_hash,
                }
            )
        unique = {_canonical_json(reference): reference for reference in references}
        ordered = tuple(unique[key] for key in sorted(unique))
        return ordered, tuple(sorted(evidence_hashes))

    def _persist(
        self,
        *,
        reconciliation_id: str,
        request: ReconciliationRequest,
        repository_id: str,
        request_hash: str,
        query_hash: str,
        result_hash: str,
        outcome: ReconciliationOutcome,
        reason_code: str,
        source_hashes: tuple[str, ...],
        evidence_hashes: tuple[str, ...],
        references: tuple[dict[str, object], ...],
    ) -> None:
        with self._graph.immediate_transaction():
            self._graph.execute(
                """INSERT OR IGNORE INTO reconciliations(
                id, investigation_id, repository_id, snapshot_id, scope_id, claim_id,
                proposal_id, request_hash, result_hash, outcome, reason_code, query_hash,
                source_hashes_json, evidence_hashes_json
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    reconciliation_id,
                    request.investigation_id,
                    repository_id,
                    self._snapshot_id,
                    self._scope_id,
                    request.claim_id,
                    request.proposal_id,
                    request_hash,
                    result_hash,
                    outcome.value,
                    reason_code,
                    query_hash,
                    _canonical_json(source_hashes),
                    _canonical_json(evidence_hashes),
                ),
            )
            for reference in references:
                reference_json = _canonical_json(reference)
                self._graph.execute(
                    """INSERT OR IGNORE INTO reconciliation_references(
                    id, reconciliation_id, reference_kind, reference_id, file_path,
                    file_hash, start_offset, end_offset, content_hash
                    ) VALUES(?,?,?,?,?,?,?,?,?)""",
                    (
                        stable_id("reconciliation-reference", reconciliation_id, reference_json),
                        reconciliation_id,
                        reference["reference_kind"],
                        reference.get("reference_id"),
                        reference.get("file_path"),
                        reference.get("file_hash"),
                        reference.get("start_offset"),
                        reference.get("end_offset"),
                        reference.get("content_hash"),
                    ),
                )


@dataclass(frozen=True)
class _NodeEvidence:
    id: str
    stable_key: str
    file_path: str | None
