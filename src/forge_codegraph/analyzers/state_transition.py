"""State transition analyzer: tracks state modifications and transitions.

Phase 4 relationships:
- MODIFIES_STATE: direct state variable modifications
- STATE_TRANSITION: transitions between enum states (assigned enum literals)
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
    ModifierFact,
    Relationship,
    RelationshipFact,
    ValidationStatus,
)

ANALYZER_VERSION = "state-transition/1.0.0"


def analyze_state_transitions(contract: ContractFact) -> AnalysisResult:
    """Analyze state transition patterns in a contract."""
    facts: list[RelationshipFact] = []
    gaps: list[str] = []

    for function in contract.functions:
        facts.extend(_analyze_function(contract, function))

    for modifier in contract.modifiers:
        facts.extend(_analyze_modifier(contract, modifier))

    return AnalysisResult.from_parts(_deduplicate(facts), gaps, [])


def _analyze_function(
    contract: ContractFact,
    function: FunctionFact,
) -> list[RelationshipFact]:
    """Analyze state modifications and transitions in a function."""
    facts: list[RelationshipFact] = []
    body = function.ast.get("body")
    if not body:
        return facts

    # Maps for quick lookup
    state_by_id = {v.ast_id: v for v in contract.variables}
    state_ids = set(state_by_id.keys())
    # Map enum name to set of member names
    enum_name_to_members: dict[str, set[str]] = {}
    for declaration in contract.declarations:
        if declaration.kind == "enum":
            enum_name_to_members[declaration.name] = set(declaration.members)

    for node in walk(body):
        if node.get("nodeType") == "Assignment":
            lhs = node.get("leftHandSide")
            # Check if LHS is an identifier referencing a state variable
            if isinstance(lhs, dict) and lhs.get("nodeType") == "Identifier":
                lhs_ref = lhs.get("referencedDeclaration")
                if isinstance(lhs_ref, int) and lhs_ref in state_ids:
                    # This is a state variable assignment
                    var_fact = state_by_id.get(lhs_ref)
                    if var_fact and var_fact.type_string:
                        enum_name = var_fact.type_string
                        # solc emits either "enum Contract.EnumName" or "EnumName".
                        # Extract the base enum name after the last dot
                        if enum_name.startswith("enum "):
                            enum_name = enum_name[5:].strip()
                        if "." in enum_name:
                            enum_name = enum_name.split(".")[-1]
                        if enum_name in enum_name_to_members:
                            # Check RHS for enum literal (could be Identifier or MemberAccess)
                            rhs = node.get("rightHandSide")
                            rhs_name = None
                            if isinstance(rhs, dict):
                                if rhs.get("nodeType") == "Identifier":
                                    rhs_name = rhs.get("name")
                                elif rhs.get("nodeType") == "MemberAccess":
                                    # Check if it's an enum member access: <EnumName>.<member>
                                    rhs_expr = rhs.get("expression")
                                    if (
                                        isinstance(rhs_expr, dict)
                                        and rhs_expr.get("nodeType") == "Identifier"
                                    ):
                                        enum_type_name = rhs_expr.get("name")
                                        member_name = rhs.get("memberName")
                                        if (
                                            enum_type_name == enum_name
                                            and member_name in enum_name_to_members[enum_name]
                                        ):
                                            rhs_name = member_name
                            if rhs_name is not None:
                                # This is an enum state transition
                                facts.append(
                                    _state_transition_fact(contract, function, node, rhs_name)
                                )
                    # Always record the modification
                    facts.append(_modify_state_fact(contract, function, node, lhs_ref))
                # Function-call state transitions are handled below.

        elif node.get("nodeType") == "FunctionCall":
            # Check for state machine transitions via function calls like setState, etc.
            expr = node.get("expression")
            if isinstance(expr, dict):
                member = str(expr.get("memberName", ""))
                if member in (
                    "setState",
                    "transition",
                    "enable",
                    "disable",
                    "activate",
                    "deactivate",
                ):
                    facts.append(_state_transition_fact(contract, function, node, member))

    return facts


def _analyze_modifier(
    contract: ContractFact,
    modifier: ModifierFact,
) -> list[RelationshipFact]:
    """Analyze state modifications in a modifier."""
    facts: list[RelationshipFact] = []
    body = modifier.ast.get("body")
    if not body:
        return facts

    state_ids = {var.ast_id for var in contract.variables}

    for node in walk(body):
        if node.get("nodeType") == "Assignment":
            lhs = node.get("leftHandSide")
            for state_id in _referenced_state_ids(lhs, state_ids):
                facts.append(_modify_state_fact(contract, modifier, node, state_id))

    return facts


def _find_enum_states(contract: ContractFact) -> dict[str, tuple[set[str], set[int]]]:
    """Find enum declarations and their possible states.

    Note: ContractFact doesn't expose the full AST, so we extract enum
    information from declarations if available.
    Returns a dict mapping enum name to (set of members, set of declaration ast ids).
    """
    enums = {}
    # Extract from declarations if available
    for declaration in contract.declarations:
        if declaration.kind == "enum":
            members = set(declaration.members)
            if not members:
                members = {f"state_{i}" for i in range(len(declaration.members))}
            enums[declaration.name] = (members, {declaration.ast_id})
    return enums


def _referenced_state_ids(node: object, state_ids: set[int]) -> set[int]:
    """Find state variable AST IDs referenced in a node."""
    found = set()
    for candidate in walk(node):
        reference = candidate.get("referencedDeclaration")
        if isinstance(reference, int) and reference in state_ids:
            found.add(reference)
    return found


def _modify_state_fact(
    contract: ContractFact,
    owner: FunctionFact | ModifierFact,
    node: AstNode,
    state_id: int,
) -> RelationshipFact:
    """Create a MODIFIES_STATE relationship."""
    owner_key = _get_owner_key(contract, owner)
    state_key = fact_key(contract, "state", state_id)

    return RelationshipFact(
        source_key=owner_key,
        target_key=state_key,
        relationship=Relationship.MODIFIES_STATE,
        location=source_location(contract, node, owner.location),
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.HIGH,
        validation_status=ValidationStatus.UNREVIEWED,
        analyzer=ANALYZER_VERSION,
        metadata={
            "kind": "state_modification",
            "operator": str(node.get("operator", "=")),
        },
    )


def _state_transition_fact(
    contract: ContractFact,
    function: FunctionFact,
    node: AstNode,
    transition_name: str,
) -> RelationshipFact:
    """Create a STATE_TRANSITION relationship."""
    return RelationshipFact(
        source_key=fact_key(contract, "function", function.ast_id),
        target_key=None,
        relationship=Relationship.STATE_TRANSITION,
        location=source_location(contract, node, function.location),
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.MEDIUM,
        validation_status=ValidationStatus.NEEDS_REVIEW,
        analyzer=ANALYZER_VERSION,
        metadata={
            "kind": "state_transition",
            "transition": transition_name,
        },
    )


def _get_owner_key(contract: ContractFact, owner: FunctionFact | ModifierFact) -> str:
    """Get the stable key for the owner of this state modification."""
    kind = "modifier" if isinstance(owner, ModifierFact) else "function"
    return fact_key(contract, kind, owner.ast_id)


def _deduplicate(facts: list[RelationshipFact]) -> list[RelationshipFact]:
    """Remove duplicate facts."""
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
