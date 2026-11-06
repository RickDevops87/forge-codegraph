"""Callback analyzer: tracks functions that perform external calls and resume execution.

Phase 4 relationship:
- CALLBACK: functions that perform external calls and resume execution afterward
"""

from __future__ import annotations

from forge_codegraph.analyzers.buckets import AnalysisResult
from forge_codegraph.analyzers.common import fact_key, walk
from forge_codegraph.domain import (
    AstNode,
    Confidence,
    ContractFact,
    EvidenceSource,
    FunctionFact,
    Relationship,
    RelationshipFact,
    ValidationStatus,
)

ANALYZER_VERSION = "callback/1.0.0"


def analyze_callbacks(contract: ContractFact) -> AnalysisResult:
    """Analyze callback patterns in a contract.

    Returns CALLBACK relationships for functions that perform external calls
    and resume execution afterward.
    """
    facts: list[RelationshipFact] = []
    gaps: list[str] = []

    for function in contract.functions:
        facts.extend(_analyze_function(contract, function))

    return AnalysisResult.from_parts(_deduplicate(facts), gaps, [])


def _analyze_function(
    contract: ContractFact,
    function: FunctionFact,
) -> list[RelationshipFact]:
    """Analyze a function for callback patterns."""
    facts: list[RelationshipFact] = []
    body = function.ast.get("body")
    if not body:
        return facts

    statements = body.get("statements", [])
    for i, stmt in enumerate(statements):
        # Check if this statement contains an external call
        if _contains_external_call(stmt):
            # Look ahead for any meaningful statement after this one
            for j in range(i + 1, len(statements)):
                if _is_meaningful_statement(statements[j]):
                    facts.append(_callback_fact(contract, function, stmt))
                    break  # Break the inner loop, but continue to check for more external calls
    return facts


def _contains_external_call(stmt: AstNode) -> bool:
    """Check if a statement contains an external call."""
    for node in walk(stmt):
        if node.get("nodeType") == "FunctionCall" and _is_external_call(node):
            return True
    return False


def _is_external_call(call: AstNode) -> bool:
    """Check compiler call semantics for an external interaction."""
    if not isinstance(call, dict):
        return False

    called = call.get("expression")
    if not isinstance(called, dict):
        return False
    if called.get("nodeType") == "FunctionCallOptions":
        called = called.get("expression")
    if not isinstance(called, dict):
        return False

    type_descriptions = called.get("typeDescriptions", {})
    if not isinstance(type_descriptions, dict):
        return False
    type_identifier = type_descriptions.get("typeIdentifier", "")
    type_string = type_descriptions.get("typeString", "")
    if not isinstance(type_identifier, str) or not isinstance(type_string, str):
        return False

    if type_identifier.startswith("t_function_external"):
        return True
    if " external" in type_string:
        return True

    member_name = called.get("memberName", "")
    return member_name in {"call", "staticcall", "delegatecall"} and type_identifier.startswith(
        "t_function_bare"
    )


def _is_meaningful_statement(stmt: object) -> bool:
    """Check if a statement is meaningful (not None and has a nodeType)."""
    return stmt is not None and isinstance(stmt, dict) and stmt.get("nodeType") is not None


def _callback_fact(
    contract: ContractFact,
    function: FunctionFact,
    external_call_node: AstNode,
) -> RelationshipFact:
    """Create a CALLBACK relationship."""
    return RelationshipFact(
        source_key=fact_key(contract, "function", function.ast_id),
        target_key=None,  # CALLBACK is unary - indicates the function has callback capability
        relationship=Relationship.CALLBACK,
        location=function.location,
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.MEDIUM,
        validation_status=ValidationStatus.UNREVIEWED,
        analyzer=ANALYZER_VERSION,
        metadata={
            "kind": "external_call_with_resumption",
            "call_location": str(external_call_node.get("src", "")),
        },
    )


def _deduplicate(facts: list[RelationshipFact]) -> list[RelationshipFact]:
    """Remove duplicate facts based on key fields."""
    seen = set()
    result = []
    for fact in facts:
        key = (
            fact.source_key,
            fact.target_key,
            fact.relationship.value,
            fact.location.offset,
            fact.location.length,
        )
        if key not in seen:
            seen.add(key)
            result.append(fact)
    return result
