"""Upgradeability analyzer: tracks proxy patterns and upgrade mechanisms.

Phase 4 relationships:
- PROXY: proxy contract detection (based on fallback delegatecall)
- IMPLEMENTATION: implementation reference derived from a fallback delegatecall receiver
"""

from __future__ import annotations

from forge_codegraph.analyzers.buckets import AnalysisResult
from forge_codegraph.analyzers.common import fact_key, source_location, walk
from forge_codegraph.domain import (
    Confidence,
    ContractFact,
    EvidenceSource,
    Relationship,
    RelationshipFact,
    ValidationStatus,
)

ANALYZER_VERSION = "upgradeability/1.0.0"

# Keywords indicating admin patterns - these are supported based on variable naming
_ADMIN_KEYWORDS = frozenset({"admin", "owner", "governor", "controller"})


def _delegatecall_state_receiver(
    receiver: object,
    body: object,
    state_ids: set[int],
    function_id: int,
) -> int | None:
    """Resolve a delegatecall receiver to a canonical state-variable AST id.

    Solidity normally records a local receiver's declaration id on the
    ``Identifier``.  Some compiler artifacts instead retain the enclosing
    function id and omit the local declaration id.  In that compatibility
    shape, match only the exact declaration in the same function body whose
    initializer directly references a state variable.
    """
    if not isinstance(receiver, dict):
        return None
    receiver_ref = receiver.get("referencedDeclaration")
    if isinstance(receiver_ref, int) and receiver_ref in state_ids:
        return receiver_ref

    receiver_name = receiver.get("name")
    if not isinstance(receiver_name, str):
        return None
    for statement in walk(body):
        if statement.get("nodeType") != "VariableDeclarationStatement":
            continue
        variables = statement.get("variables")
        initial_value = statement.get("initialValue")
        if not isinstance(variables, list) or len(variables) != 1:
            continue
        declaration = variables[0]
        if not isinstance(declaration, dict) or declaration.get("name") != receiver_name:
            continue
        declaration_id = declaration.get("id")
        matches_declaration = (
            isinstance(declaration_id, int) and receiver_ref == declaration_id
        ) or (declaration_id is None and receiver_ref == function_id)
        if not matches_declaration or not isinstance(initial_value, dict):
            continue
        initial_ref = initial_value.get("referencedDeclaration")
        if isinstance(initial_ref, int) and initial_ref in state_ids:
            return initial_ref
    return None


def analyze_upgradeability(contract: ContractFact) -> AnalysisResult:
    """Analyze upgradeability patterns in a contract."""
    facts: list[RelationshipFact] = []
    gaps: list[str] = []
    seen_keys = set()

    # Check for proxy patterns via delegatecall in fallback
    for function in contract.functions:
        if function.kind == "fallback":
            body = function.ast.get("body")
            if not body:
                continue

            for node in walk(body):
                if node.get("nodeType") == "FunctionCall":
                    expr = node.get("expression")
                    if not isinstance(expr, dict):
                        continue

                    member_name = expr.get("memberName", "")
                    if member_name != "delegatecall":
                        continue

                    state_ids = {var.ast_id for var in contract.variables}
                    receiver = expr.get("expression")
                    variable_ref = _delegatecall_state_receiver(
                        receiver, body, state_ids, function.ast_id
                    )
                    if variable_ref is None:
                        continue
                    variable_name = next(
                        variable.name
                        for variable in contract.variables
                        if variable.ast_id == variable_ref
                    )

                    # PROXY fact: contract -> None (indicating proxy pattern)
                    proxy_fact = RelationshipFact(
                        source_key=fact_key(contract, "contract", contract.ast_id),
                        target_key=None,
                        relationship=Relationship.PROXY,
                        location=source_location(contract, node, function.location),
                        evidence_source=EvidenceSource.SOLC_AST,
                        confidence=Confidence.HIGH,
                        validation_status=ValidationStatus.UNREVIEWED,
                        analyzer=ANALYZER_VERSION,
                        metadata={
                            "kind": "proxy_via_delegatecall",
                            "delegatecall_expr": str(node.get("src", "")),
                        },
                    )
                    proxy_key = (
                        proxy_fact.source_key,
                        proxy_fact.target_key,
                        proxy_fact.relationship.value,
                        proxy_fact.location.offset,
                        proxy_fact.location.length,
                    )
                    if proxy_key not in seen_keys:
                        seen_keys.add(proxy_key)
                        facts.append(proxy_fact)

                    # IMPLEMENTATION fact: contract -> state variable
                    impl_fact = RelationshipFact(
                        source_key=fact_key(contract, "contract", contract.ast_id),
                        target_key=fact_key(contract, "state", variable_ref),
                        relationship=Relationship.IMPLEMENTATION,
                        location=source_location(contract, node, function.location),
                        evidence_source=EvidenceSource.SOLC_AST,
                        confidence=Confidence.HIGH,
                        validation_status=ValidationStatus.UNREVIEWED,
                        analyzer=ANALYZER_VERSION,
                        metadata={
                            "kind": "implementation_via_delegatecall",
                            "variable_name": variable_name,
                            "variable_ref": variable_ref,
                        },
                    )
                    impl_key = (
                        impl_fact.source_key,
                        impl_fact.target_key,
                        impl_fact.relationship.value,
                        impl_fact.location.offset,
                        impl_fact.location.length,
                    )
                    if impl_key not in seen_keys:
                        seen_keys.add(impl_key)
                        facts.append(impl_fact)

            # Also check for delegatecall in inline assembly
            for node in walk(body):
                if node.get("nodeType") != "InlineAssembly":
                    continue
                inner_ast = node.get("AST", {})
                if not inner_ast or inner_ast.get("nodeType") != "YulBlock":
                    continue
                for stmt in inner_ast.get("statements", []):
                    if stmt.get("nodeType") != "YulVariableDeclaration":
                        continue
                    value = stmt.get("value", {})
                    if value.get("nodeType") != "YulFunctionCall":
                        continue
                    func_name = value.get("functionName", {}).get("name", "")
                    if func_name != "delegatecall":
                        continue
                    # Found delegatecall in assembly - check for implementation variable reference
                    for arg in value.get("arguments", []):
                        if arg.get("nodeType") == "YulIdentifier" and arg.get("name") == "impl":
                            # Check if "impl" refers to a state variable
                            state_ids = {var.ast_id for var in contract.variables}
                            # Find the declaration for "impl" - it should reference implementation
                            for impl_var in contract.variables:
                                if impl_var.name == "implementation":
                                    # PROXY fact
                                    proxy_fact = RelationshipFact(
                                        source_key=fact_key(contract, "contract", contract.ast_id),
                                        target_key=None,
                                        relationship=Relationship.PROXY,
                                        location=source_location(contract, node, function.location),
                                        evidence_source=EvidenceSource.SOLC_AST,
                                        confidence=Confidence.HIGH,
                                        validation_status=ValidationStatus.UNREVIEWED,
                                        analyzer=ANALYZER_VERSION,
                                        metadata={
                                            "kind": "proxy_via_assembly_delegatecall",
                                            "ast_src": str(node.get("src", "")),
                                        },
                                    )
                                    proxy_key = (
                                        proxy_fact.source_key,
                                        proxy_fact.target_key,
                                        proxy_fact.relationship.value,
                                        proxy_fact.location.offset,
                                        proxy_fact.location.length,
                                    )
                                    if proxy_key not in seen_keys:
                                        seen_keys.add(proxy_key)
                                        facts.append(proxy_fact)

                                    # IMPLEMENTATION fact
                                    impl_fact = RelationshipFact(
                                        source_key=fact_key(contract, "contract", contract.ast_id),
                                        target_key=fact_key(contract, "state", impl_var.ast_id),
                                        relationship=Relationship.IMPLEMENTATION,
                                        location=source_location(contract, node, function.location),
                                        evidence_source=EvidenceSource.SOLC_AST,
                                        confidence=Confidence.HIGH,
                                        validation_status=ValidationStatus.UNREVIEWED,
                                        analyzer=ANALYZER_VERSION,
                                        metadata={
                                            "kind": "implementation_via_assembly_delegatecall",
                                            "variable_name": impl_var.name,
                                            "variable_ref": impl_var.ast_id,
                                        },
                                    )
                                    impl_key = (
                                        impl_fact.source_key,
                                        impl_fact.target_key,
                                        impl_fact.relationship.value,
                                        impl_fact.location.offset,
                                        impl_fact.location.length,
                                    )
                                    if impl_key not in seen_keys:
                                        seen_keys.add(impl_key)
                                        facts.append(impl_fact)

    # Check for admin variables based on naming patterns
    for variable in contract.variables:
        name_lower = variable.name.lower()
        if any(kw in name_lower for kw in _ADMIN_KEYWORDS):
            # ADMIN fact: contract -> None (indicating admin variable)
            admin_fact = RelationshipFact(
                source_key=fact_key(contract, "contract", contract.ast_id),
                target_key=None,
                relationship=Relationship.ADMIN,
                location=variable.location,
                evidence_source=EvidenceSource.SOLC_AST,
                confidence=Confidence.MEDIUM,
                validation_status=ValidationStatus.NEEDS_REVIEW,
                analyzer=ANALYZER_VERSION,
                metadata={
                    "kind": "admin_variable",
                    "variable_name": variable.name,
                    "variable_type": variable.type_string,
                },
            )
            admin_key = (
                admin_fact.source_key,
                admin_fact.target_key,
                admin_fact.relationship.value,
                admin_fact.location.offset,
                admin_fact.location.length,
            )
            if admin_key not in seen_keys:
                seen_keys.add(admin_key)
                facts.append(admin_fact)

    return AnalysisResult.from_parts(facts, gaps, [])
