"""Internal call analyzer: tracks internal function calls.

Phase 4 relationship:
- INTERNAL_CALL: calls to functions within the same contract (including inherited)
"""

from __future__ import annotations

from forge_codegraph.analyzers.buckets import AnalysisResult
from forge_codegraph.analyzers.common import fact_key, source_location, walk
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

ANALYZER_VERSION = "internal-call/1.0.0"


def analyze_internal_calls(contract: ContractFact) -> AnalysisResult:
    """Analyze internal function calls in a contract.

    Returns INTERNAL_CALL relationships for calls to functions declared in the same contract.
    """
    function_ids = {function.ast_id for function in contract.functions}
    facts: list[RelationshipFact] = []
    gaps: list[str] = []

    for function in contract.functions:
        for node in walk(function.ast.get("body")):
            if node.get("nodeType") != "FunctionCall":
                continue
            expr = node.get("expression")
            if not isinstance(expr, dict):
                continue

            # Check if this is a call to a function (not to a type constructor, etc.)
            referenced = expr.get("referencedDeclaration")
            if isinstance(referenced, int) and referenced in function_ids:
                # Internal call to a function in the same contract
                facts.append(_internal_call_fact(contract, function, node, referenced))
            # Note: We do not handle calls via super or complex expressions here.
            # Those would require more sophisticated resolution and may be left as gaps.

    return AnalysisResult.from_parts(_deduplicate(facts), gaps, [])


def _internal_call_fact(
    contract: ContractFact,
    caller: FunctionFact,
    node: AstNode,
    callee_ast_id: int,
) -> RelationshipFact:
    """Create an INTERNAL_CALL relationship."""
    # Find the callee function to get its name for metadata (optional)
    callee_name = None
    for func in contract.functions:
        if func.ast_id == callee_ast_id:
            callee_name = func.name
            break

    return RelationshipFact(
        source_key=fact_key(contract, "function", caller.ast_id),
        target_key=fact_key(contract, "function", callee_ast_id),
        relationship=Relationship.INTERNAL_CALL,
        location=source_location(contract, node, caller.location),
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.HIGH,
        validation_status=ValidationStatus.UNREVIEWED,
        analyzer=ANALYZER_VERSION,
        metadata={
            "kind": "internal_function_call",
            "callee_name": callee_name or "unknown",
            "ast_src": str(node.get("src", "")),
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
