from __future__ import annotations

from typing import Any

from forge_codegraph.analyzers.buckets import AnalysisResult, Bucket, Finding, Severity
from forge_codegraph.analyzers.common import fact_key, source_location, walk
from forge_codegraph.analyzers.version import version_flags
from forge_codegraph.domain import (
    Confidence,
    ContractFact,
    EvidenceSource,
    JsonObject,
    Relationship,
    RelationshipFact,
    ValidationStatus,
)
from forge_codegraph.vulnerability_reference import lookup

ANALYZER_VERSION = "external-call/1.1.0"
LOW_LEVEL = {"call", "staticcall", "delegatecall"}
STORAGE_COLLECTION_BUILTINS = {"pop", "push"}


def analyze_external_calls(contract: ContractFact) -> AnalysisResult:
    function_ids = {function.ast_id for function in contract.functions}
    state_by_id = {variable.ast_id: variable for variable in contract.variables}
    state_ids = set(state_by_id)
    facts: list[RelationshipFact] = []
    gaps: list[str] = []
    findings: list[Finding] = []
    version = version_flags(getattr(contract, "compiler_version", "") or "0.0.0")

    for function in contract.functions:
        for call in walk(function.ast.get("body")):
            if call.get("nodeType") != "FunctionCall":
                continue
            expression = call.get("expression")
            if isinstance(expression, dict):
                reference = expression.get("referencedDeclaration")
                if isinstance(reference, int) and reference in function_ids:
                    continue
            member, has_value = _member_call(expression)
            if member is None:
                continue
            method = str(member.get("memberName", ""))
            if method in STORAGE_COLLECTION_BUILTINS:
                continue
            type_identifier = _type_identifier(member)
            if "t_function_internal" in type_identifier or "t_function_array" in type_identifier:
                gaps.append(
                    f"{contract.source_path}:{function.display_name}: "
                    "transitive effect analysis is not yet resolved"
                )
                continue

            base = member.get("expression")
            base_name = "unknown"
            base_reference: int | None = None
            cast_state_reference: int | None = None
            if isinstance(base, dict):
                base_name = str(base.get("name") or base.get("memberName") or "unknown")
                reference = base.get("referencedDeclaration")
                base_reference = reference if isinstance(reference, int) else None
            low_level = method in LOW_LEVEL
            compiler_external = "t_function_external" in type_identifier
            if not low_level and not compiler_external and base_reference not in state_by_id:
                continue

            if isinstance(base, dict) and base.get("nodeType") == "FunctionCall":
                cast_state_reference = _state_receiver_through_casts(base, state_ids)
                if cast_state_reference is not None:
                    base_reference = cast_state_reference
                    base_name = state_by_id[cast_state_reference].name

            relationship = (
                Relationship.DELEGATECALLS_TO
                if method == "delegatecall"
                else Relationship.EXTERNAL_CALL
            )
            metadata: JsonObject = {
                "method": method,
                "call_kind": "low-level" if low_level else "interface",
                "native_value": has_value,
                "ast_src": str(member.get("src", "")),
            }
            if cast_state_reference is not None:
                metadata.update(
                    receiver_resolution="state-variable-through-type-conversion",
                    receiver_state_ast_id=cast_state_reference,
                )
            if base_reference is not None and base_reference in state_by_id:
                target_name = state_by_id[base_reference].name
                target_key = fact_key(contract, "external", target_name)
                unresolved = None
                confidence = Confidence.HIGH
                status = ValidationStatus.UNREVIEWED
            else:
                target_key = None
                unresolved = base_name
                confidence = (
                    Confidence.HIGH
                    if compiler_external
                    else Confidence.MEDIUM
                    if base_name != "unknown"
                    else Confidence.LOW
                )
                status = ValidationStatus.UNRESOLVED
                gaps.append(
                    f"{contract.source_path}:{function.display_name}: "
                    f"unresolved {method} target {base_name}"
                )

            location = source_location(contract, member, function.location)
            facts.append(
                RelationshipFact(
                    source_key=fact_key(contract, "function", function.ast_id),
                    target_key=target_key,
                    relationship=relationship,
                    location=location,
                    evidence_source=EvidenceSource.SOLC_AST,
                    confidence=confidence,
                    validation_status=status,
                    analyzer=ANALYZER_VERSION,
                    metadata=metadata,
                    unresolved_target=unresolved,
                )
            )

            if has_value:
                reference = lookup("VALUE-3")
                findings.append(
                    Finding(
                        bucket=Bucket.HOW_MUCH,
                        title=f"Value-moving external call in {function.display_name}",
                        severity=Severity.HIGH,
                        what=(
                            f"{method} performs an external interaction with value at "
                            f"{member.get('src', '')}"
                        ),
                        why=(
                            "Value leaves the contract boundary; exploitability depends on "
                            "authorization, amount control, and state ordering."
                        ),
                        where=f"{location.file_path}:{location.line}",
                        location=location,
                        confidence=Confidence.MEDIUM,
                        validation_status=ValidationStatus.NEEDS_REVIEW,
                        analyzer=ANALYZER_VERSION,
                        version_note=(
                            f"{version.raw}: compiler semantics must be interpreted with "
                            "the target operation."
                        ),
                        example_bad=reference.unsafe if reference else "",
                        example_good=reference.safe if reference else "",
                        metadata={"method": method, "target": base_name, "native_value": True},
                    )
                )

    return AnalysisResult.from_parts(facts, gaps, findings)


def _state_receiver_through_casts(receiver: dict[str, Any], state_ids: set[int]) -> int | None:
    """Preserve symbolic state identity through address/contract conversions only.

    A resolved state receiver identifies the address-bearing variable, not a
    concrete deployed contract. Calls, numeric conversions, member/index access,
    and local or parameter data flow require separate evidence.
    """
    current = receiver
    while current.get("nodeType") == "FunctionCall":
        if current.get("kind") != "typeConversion" or not _address_or_contract_type(current):
            return None
        arguments = current.get("arguments")
        if not isinstance(arguments, list) or len(arguments) != 1:
            return None
        argument = arguments[0]
        if not isinstance(argument, dict) or not _address_or_contract_type(argument):
            return None
        current = argument
    reference = current.get("referencedDeclaration")
    if (
        current.get("nodeType") == "Identifier"
        and isinstance(reference, int)
        and reference in state_ids
    ):
        return reference
    return None


def _address_or_contract_type(node: dict[str, Any]) -> bool:
    identifier = _type_identifier(node)
    return identifier in {"t_address", "t_address_payable"} or identifier.startswith("t_contract$_")


def _member_call(expression: object) -> tuple[dict[str, Any] | None, bool]:
    has_value = False
    current = expression
    if isinstance(current, dict) and current.get("nodeType") == "FunctionCallOptions":
        names = current.get("names", [])
        has_value = isinstance(names, list) and "value" in names
        current = current.get("expression")
    if isinstance(current, dict) and current.get("nodeType") == "MemberAccess":
        return current, has_value
    return None, has_value


def _type_identifier(member: dict[str, Any]) -> str:
    descriptions = member.get("typeDescriptions")
    return str(descriptions.get("typeIdentifier", "")) if isinstance(descriptions, dict) else ""
