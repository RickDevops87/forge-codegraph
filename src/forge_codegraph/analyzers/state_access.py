from __future__ import annotations

from forge_codegraph.analyzers.buckets import AnalysisResult
from forge_codegraph.analyzers.common import fact_key, source_location, walk
from forge_codegraph.domain import (
    AstNode,
    Confidence,
    ContractFact,
    EvidenceSource,
    JsonObject,
    Relationship,
    RelationshipFact,
    SourceLocation,
    ValidationStatus,
)

ANALYZER_VERSION = "state-access/1.0.0"


def analyze_state_access(contract: ContractFact) -> AnalysisResult:
    state_ids = {var.ast_id for var in contract.variables}
    relationships: list[RelationshipFact] = []
    for function in contract.functions:
        relationships.extend(
            _analyze_body(
                contract,
                fact_key(contract, "function", function.ast_id),
                function.location,
                function.ast.get("body"),
                state_ids,
            )
        )
    for modifier in contract.modifiers:
        relationships.extend(
            _analyze_body(
                contract,
                fact_key(contract, "modifier", modifier.ast_id),
                modifier.location,
                modifier.ast.get("body"),
                state_ids,
            )
        )
    return AnalysisResult.from_parts(_deduplicate(relationships), [], [])


def _analyze_body(
    contract: ContractFact,
    owner_name: str,
    fallback: SourceLocation,
    body: object,
    state_ids: set[int],
) -> list[RelationshipFact]:
    facts = []
    for node in walk(body):
        kind = node.get("nodeType")
        if kind == "Assignment":
            lhs = node.get("leftHandSide")
            rhs = node.get("rightHandSide")
            for state_id in _referenced_state_ids(lhs, state_ids):
                facts.append(
                    _fact(
                        contract,
                        owner_name,
                        node,
                        state_id,
                        Relationship.WRITES_STATE,
                        fallback,
                        {
                            "access": "write",
                            "operator": str(node.get("operator", "=")),
                            "direct": _direct(lhs, state_ids),
                        },
                    )
                )
                if node.get("operator") != "=":
                    facts.append(
                        _fact(
                            contract,
                            owner_name,
                            node,
                            state_id,
                            Relationship.READS_STATE,
                            fallback,
                            {
                                "access": "read",
                                "reason": "compound-assignment",
                            },
                        )
                    )
            for state_id in _referenced_state_ids(rhs, state_ids):
                facts.append(
                    _fact(
                        contract,
                        owner_name,
                        node,
                        state_id,
                        Relationship.READS_STATE,
                        fallback,
                        {
                            "access": "read",
                            "reason": "assignment-rhs",
                        },
                    )
                )
        elif kind == "UnaryOperation" and node.get("operator") in {"++", "--", "delete"}:
            for state_id in _referenced_state_ids(node.get("subExpression"), state_ids):
                facts.append(
                    _fact(
                        contract,
                        owner_name,
                        node,
                        state_id,
                        Relationship.WRITES_STATE,
                        fallback,
                        {
                            "access": "write",
                            "operator": str(node.get("operator")),
                        },
                    )
                )
                if node.get("operator") in {"++", "--"}:
                    facts.append(
                        _fact(
                            contract,
                            owner_name,
                            node,
                            state_id,
                            Relationship.READS_STATE,
                            fallback,
                            {
                                "access": "read",
                                "reason": "unary-update",
                            },
                        )
                    )
    return facts


def _fact(
    contract: ContractFact,
    owner_name: str,
    node: AstNode,
    state_id: int,
    relationship: Relationship,
    fallback: SourceLocation,
    metadata: JsonObject,
) -> RelationshipFact:
    return RelationshipFact(
        source_key=owner_name,
        target_key=fact_key(contract, "state", state_id),
        relationship=relationship,
        location=source_location(contract, node, fallback),
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.HIGH,
        validation_status=ValidationStatus.UNREVIEWED,
        analyzer=ANALYZER_VERSION,
        metadata={**metadata, "ast_id": state_id, "ast_src": str(node.get("src", ""))},
        evidence_node_ids=tuple(
            sorted({state_id, int(node["id"])} if isinstance(node.get("id"), int) else {state_id})
        ),
    )


def _referenced_state_ids(node: object, state_ids: set[int]) -> set[int]:
    found = set()
    for candidate in walk(node):
        reference = candidate.get("referencedDeclaration")
        if isinstance(reference, int) and reference in state_ids:
            found.add(reference)
    return found


def _direct(node: object, state_ids: set[int]) -> bool:
    return (
        isinstance(node, dict)
        and node.get("nodeType") == "Identifier"
        and node.get("referencedDeclaration") in state_ids
    )


def _deduplicate(facts: list[RelationshipFact]) -> list[RelationshipFact]:
    seen = set()
    result = []
    for fact in facts:
        key = (
            fact.source_key,
            fact.target_key,
            fact.relationship,
            fact.location.offset,
            fact.location.length,
        )
        if key not in seen:
            seen.add(key)
            result.append(fact)
    return result
