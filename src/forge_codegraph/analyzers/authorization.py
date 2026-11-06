from __future__ import annotations

from typing import cast

from forge_codegraph.analyzers.buckets import AnalysisResult
from forge_codegraph.analyzers.common import fact_key, referenced_state_ids, source_location, walk
from forge_codegraph.domain import (
    Confidence,
    ContractFact,
    EvidenceSource,
    JsonObject,
    Relationship,
    RelationshipFact,
    ValidationStatus,
)

ANALYZER_VERSION = "authorization/1.0.0"

_AUTHORIZATION_STATE_TOKENS = ("owner", "admin", "role", "authorized")


def analyze_authorization(contract: ContractFact) -> AnalysisResult:
    modifier_by_id = {modifier.ast_id: modifier for modifier in contract.modifiers}
    variable_by_id = {variable.ast_id: variable for variable in contract.variables}
    auth_state_ids = {
        ast_id
        for ast_id, variable in variable_by_id.items()
        if any(token in variable.name.lower() for token in _AUTHORIZATION_STATE_TOKENS)
    }
    facts: list[RelationshipFact] = []
    gaps: list[str] = []
    for function in contract.functions:
        function_key = fact_key(contract, "function", function.ast_id)
        for name, reference in function.modifiers:
            target = modifier_by_id.get(reference) if reference is not None else None
            if target is None:
                gaps.append(
                    f"{contract.source_path}:{function.display_name}: unresolved modifier {name}"
                )
                continue
            facts.append(
                RelationshipFact(
                    source_key=function_key,
                    target_key=fact_key(contract, "modifier", target.ast_id),
                    relationship=Relationship.GUARDED_BY,
                    location=function.location,
                    evidence_source=EvidenceSource.SOLC_AST,
                    confidence=Confidence.HIGH,
                    validation_status=ValidationStatus.UNREVIEWED,
                    analyzer=ANALYZER_VERSION,
                    metadata={"modifier": name, "referenced_declaration": target.ast_id},
                )
            )
            guarded_state_ids = referenced_state_ids(target.ast.get("body"), auth_state_ids)
            if guarded_state_ids:
                privileged_metadata = cast(
                    JsonObject,
                    {
                        "kind": "authorization_guarded_operation",
                        "modifier": name,
                        "referenced_declaration": target.ast_id,
                        "authorization_state_ids": sorted(guarded_state_ids),
                    },
                )
                facts.append(
                    RelationshipFact(
                        source_key=function_key,
                        target_key=None,
                        relationship=Relationship.PRIVILEGED_OPERATION,
                        location=function.location,
                        evidence_source=EvidenceSource.SOLC_AST,
                        confidence=Confidence.HIGH,
                        validation_status=ValidationStatus.UNREVIEWED,
                        analyzer=ANALYZER_VERSION,
                        metadata=privileged_metadata,
                    )
                )
        for node in walk(function.ast.get("body")):
            if node.get("nodeType") == "Assignment":
                target_state_ids = referenced_state_ids(node.get("leftHandSide"), auth_state_ids)
                for ast_id in sorted(target_state_ids):
                    facts.append(
                        RelationshipFact(
                            source_key=function_key,
                            target_key=fact_key(contract, "state", ast_id),
                            relationship=Relationship.AUTHORIZES,
                            location=source_location(contract, node, function.location),
                            evidence_source=EvidenceSource.SOLC_AST,
                            confidence=Confidence.HIGH,
                            validation_status=ValidationStatus.UNREVIEWED,
                            analyzer=ANALYZER_VERSION,
                            metadata={
                                "kind": "authorization_state_write",
                                "referenced_declaration": ast_id,
                                "ast_src": str(node.get("src", "")),
                            },
                        )
                    )
            if node.get("nodeType") != "FunctionCall":
                continue
            expression = node.get("expression")
            if not isinstance(expression, dict) or expression.get("name") != "require":
                continue
            matches = referenced_state_ids(node.get("arguments"), auth_state_ids)
            for ast_id in sorted(matches):
                role_name = variable_by_id[ast_id].name
                facts.append(
                    RelationshipFact(
                        source_key=function_key,
                        target_key=fact_key(contract, "role", role_name),
                        relationship=Relationship.REQUIRES_ROLE,
                        location=function.location,
                        evidence_source=EvidenceSource.SOLC_AST,
                        confidence=Confidence.MEDIUM,
                        validation_status=ValidationStatus.NEEDS_REVIEW,
                        analyzer=ANALYZER_VERSION,
                        metadata={
                            "role_expression": role_name,
                            "referenced_declaration": ast_id,
                            "ast_src": str(node.get("src", "")),
                        },
                    )
                )
    return AnalysisResult.from_parts(facts, gaps, [])
