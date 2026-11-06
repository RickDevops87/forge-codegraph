"""Value flow analyzer: tracks native ETH and token value movements.

Phase 4 relationships:
- RECEIVES_VALUE: payable entrypoints that accept native ETH
- TRANSFERS_VALUE: functions that send native ETH externally
- TRANSFERS_TOKEN: functions that move tokens (token.transfer calls)
- ACCOUNTING_OPERATION: state changes associated with value accounting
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

ANALYZER_VERSION = "value-flow/1.0.0"

# Keywords that indicate value receiving
_PAYABLE_KEYWORDS = frozenset({"payable", "receive", "fallback"})

# Keywords that indicate value transfer
_VALUE_TRANSFER_KEYWORDS = frozenset({"call{value:", "send(", ".transfer(", ".call{"})

# Keywords that indicate token operations
_TOKEN_KEYWORDS = frozenset({"transfer", "transferFrom", "approve", "mint", "burn"})


def analyze_value_flow(contract: ContractFact) -> AnalysisResult:
    """Analyze value flow patterns in a contract.

    Returns relationships for:
    - RECEIVES_VALUE: payable functions accepting ETH
    - TRANSFERS_VALUE: functions sending ETH externally
    - TRANSFERS_TOKEN: functions moving tokens
    - ACCOUNTING_OPERATION: state changes tied to value
    """
    facts: list[RelationshipFact] = []
    gaps: list[str] = []

    for function in contract.functions:
        # Check for value reception
        if _is_payable(function):
            facts.append(_receives_value_fact(contract, function))

        # Check for value transfers
        if _has_value_transfer(function):
            facts.extend(_transfers_value_facts(contract, function))

        # Check for token transfers
        if _has_token_transfer(function):
            facts.extend(_transfers_token_facts(contract, function))

        # Check for accounting operations
        if _has_accounting_operation(function):
            facts.extend(_accounting_operation_facts(contract, function))

    return AnalysisResult.from_parts(_deduplicate(facts), gaps, [])


def _is_payable(function: FunctionFact) -> bool:
    """Check if a function can receive value."""
    # Check mutability
    if function.mutability == "payable":
        return True

    # Check for receive/fallback
    if function.kind in ("receive", "fallback"):
        return True

    # Check modifiers for payable-related names
    for modifier_name, _ in function.modifiers:
        if any(kw in modifier_name.lower() for kw in _PAYABLE_KEYWORDS):
            return True

    return False


def _has_value_transfer(function: FunctionFact) -> bool:
    """Check if function transfers native value."""
    body = function.ast.get("body")
    if not body:
        return False

    for node in walk(body):
        if node.get("nodeType") == "FunctionCall":
            expr = node.get("expression")
            if isinstance(expr, dict):
                # Check for low-level call with value on the FunctionCallOptions node
                if expr.get("nodeType") == "FunctionCallOptions":
                    names = expr.get("names", [])
                    if isinstance(names, list) and "value" in names:
                        return True
                    # Check the src on the FunctionCallOptions node
                    src = str(expr.get("src", ""))
                    if "call{value:" in src or "send(" in src:
                        return True
                    # Check member access for transfer with value on the inner expression
                    inner_expr = expr.get("expression")
                    if isinstance(inner_expr, dict):
                        member = inner_expr.get("memberName", "")
                        if member in ("send", "transfer"):
                            return True

                # Check for low-level call with value on the FunctionCall node itself (fallback)
                src = str(node.get("src", ""))
                if "call{value:" in src or "send(" in src:
                    return True

                # Check member access for transfer with value on the FunctionCall node
                member = expr.get("memberName", "")
                if member in ("send", "transfer"):
                    return True

                # Check for delegatecall (no native value)
                if member == "delegatecall":
                    continue

                # Check for call without value
                if member == "call":
                    continue

    return False


def _has_token_transfer(function: FunctionFact) -> bool:
    """Check if function transfers tokens."""
    body = function.ast.get("body")
    if not body:
        return False

    for node in walk(body):
        if node.get("nodeType") == "FunctionCall":
            expr = node.get("expression")
            if isinstance(expr, dict):
                member = str(expr.get("memberName", ""))
                if member in _TOKEN_KEYWORDS:
                    return True

    return False


def _has_accounting_operation(function: FunctionFact) -> bool:
    """Check for compound assignments on state variables."""
    body = function.ast.get("body")
    if not body:
        return False

    for node in walk(body):
        if node.get("nodeType") == "Assignment":
            # Check for compound assignments (+=, -=, *=, /=)
            operator = str(node.get("operator", ""))
            if operator in ("+=", "-=", "*=", "/="):
                return True

    return False


def _receives_value_fact(
    contract: ContractFact,
    function: FunctionFact,
) -> RelationshipFact:
    """Create a RECEIVES_VALUE relationship."""
    return RelationshipFact(
        source_key=fact_key(contract, "function", function.ast_id),
        target_key=None,
        relationship=Relationship.RECEIVES_VALUE,
        location=function.location,
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.HIGH,
        validation_status=ValidationStatus.UNREVIEWED,
        analyzer=ANALYZER_VERSION,
        metadata={
            "kind": "receives_native_value",
            "function_kind": function.kind,
            "mutability": function.mutability,
        },
    )


def _transfers_value_facts(
    contract: ContractFact,
    function: FunctionFact,
) -> list[RelationshipFact]:
    """Create TRANSFERS_VALUE relationships."""
    facts: list[RelationshipFact] = []
    body = function.ast.get("body")
    if not body:
        return facts

    for node in walk(body):
        if node.get("nodeType") != "FunctionCall":
            continue

        expr = node.get("expression")
        if not isinstance(expr, dict):
            continue

        # Check for FunctionCallOptions with value
        if expr.get("nodeType") == "FunctionCallOptions":
            names = expr.get("names", [])
            if isinstance(names, list) and "value" in names:
                facts.append(
                    _make_transfer_fact(
                        contract,
                        function,
                        node,
                        Relationship.TRANSFERS_VALUE,
                        "low-level-call-with-value",
                    )
                )
                continue  # Skip further checks for this node

        # Check for low-level call with value in src (fallback)
        src = str(node.get("src", ""))
        if "call{value:" in src or "send(" in src:
            facts.append(
                _make_transfer_fact(
                    contract,
                    function,
                    node,
                    Relationship.TRANSFERS_VALUE,
                    "low-level-call-with-value",
                )
            )
            continue

        # Check member access for transfer with value
        member = expr.get("memberName", "")
        if member in ("send", "transfer"):
            facts.append(
                _make_transfer_fact(
                    contract, function, node, Relationship.TRANSFERS_VALUE, "send-call"
                )
            )
            continue

    return facts


def _transfers_token_facts(
    contract: ContractFact,
    function: FunctionFact,
) -> list[RelationshipFact]:
    """Create TRANSFERS_TOKEN relationships."""
    facts: list[RelationshipFact] = []
    body = function.ast.get("body")
    if not body:
        return facts

    for node in walk(body):
        if node.get("nodeType") != "FunctionCall":
            continue

        expr = node.get("expression")
        if not isinstance(expr, dict):
            continue

        member = str(expr.get("memberName", ""))
        if member in ("transfer", "transferFrom", "safeTransfer", "safeTransferFrom"):
            # Check if this is called on an address (indicating token contract)
            called_on = expr.get("expression")
            if _is_address_expression(called_on):
                facts.append(
                    _make_transfer_fact(
                        contract, function, node, Relationship.TRANSFERS_TOKEN, f"token-{member}"
                    )
                )

    return facts


def _is_address_expression(expr: object) -> bool:
    """Check if an expression evaluates to an address type."""
    if not isinstance(expr, dict):
        return False

    # Direct identifier - could be an address variable
    if expr.get("nodeType") == "Identifier":
        # We could check if the variable type is address, but for now
        # assume any identifier could be an address (conservative approach)
        return True

    # Member access can represent an address obtained from a struct or mapping.
    return expr.get("nodeType") == "MemberAccess"


def _accounting_operation_facts(
    contract: ContractFact,
    function: FunctionFact,
) -> list[RelationshipFact]:
    """Create ACCOUNTING_OPERATION relationships."""
    facts: list[RelationshipFact] = []
    body = function.ast.get("body")
    if not body:
        return facts

    for node in walk(body):
        if node.get("nodeType") == "Assignment":
            operator = str(node.get("operator", ""))
            if operator in ("+=", "-="):
                facts.append(
                    _make_transfer_fact(
                        contract,
                        function,
                        node,
                        Relationship.ACCOUNTING_OPERATION,
                        f"compound-{operator}",
                    )
                )

        elif node.get("nodeType") == "FunctionCall":
            expr = node.get("expression")
            if isinstance(expr, dict):
                member = str(expr.get("memberName", ""))
                if member in ("balance", "balanceOf"):
                    facts.append(
                        _make_transfer_fact(
                            contract,
                            function,
                            node,
                            Relationship.ACCOUNTING_OPERATION,
                            "balance-check",
                        )
                    )

    return facts


def _make_transfer_fact(
    contract: ContractFact,
    function: FunctionFact,
    node: AstNode,
    relationship: Relationship,
    kind: str,
) -> RelationshipFact:
    """Helper to create a transfer relationship fact."""
    return RelationshipFact(
        source_key=fact_key(contract, "function", function.ast_id),
        target_key=None,
        relationship=relationship,
        location=source_location(contract, node, function.location),
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.HIGH,
        validation_status=ValidationStatus.UNREVIEWED,
        analyzer=ANALYZER_VERSION,
        metadata={
            "kind": kind,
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
