"""Entrypoint analyzer: the externally reachable attack surface.

Produces both findings (for security analysis) and relationship facts
(ENTRYPOINT) for externally reachable functions.
"""

from __future__ import annotations

from forge_codegraph.analyzers.buckets import Bucket, Finding, Severity
from forge_codegraph.analyzers.common import fact_key
from forge_codegraph.analyzers.version import version_flags
from forge_codegraph.domain import (
    Confidence,
    ContractFact,
    EvidenceSource,
    FunctionFact,
    Relationship,
    RelationshipFact,
    ValidationStatus,
)

ANALYZER_VERSION = "entrypoint/1.0.0"


def materialize_entrypoints(contract: ContractFact) -> tuple[FunctionFact, ...]:
    """Returns externally reachable functions."""
    return tuple(
        function
        for function in contract.functions
        if function.visibility in ("public", "external")
        or function.kind in ("constructor", "receive", "fallback")
    )


def analyze_entrypoints(
    contract: ContractFact,
) -> tuple[list[RelationshipFact], list[str], list[Finding]]:
    """Bucket-tag every entrypoint and produce ENTRYPOINT relationships."""
    relationships: list[RelationshipFact] = []
    gaps: list[str] = []
    findings: list[Finding] = []

    ver = version_flags(getattr(contract, "compiler_version", "") or "0.0.0")
    entrypoints = materialize_entrypoints(contract)

    for fn in entrypoints:
        # Produce ENTRYPOINT relationship
        entrypoint_fact = RelationshipFact(
            source_key=fact_key(contract, "function", fn.ast_id),
            target_key=None,
            relationship=Relationship.ENTRYPOINT,
            location=fn.location,
            evidence_source=EvidenceSource.SOLC_AST,
            confidence=Confidence.HIGH,
            validation_status=ValidationStatus.UNREVIEWED,
            analyzer=ANALYZER_VERSION,
            metadata={
                "kind": "entry_point",
                "function_kind": fn.kind,
                "visibility": fn.visibility,
                "mutability": fn.mutability,
            },
        )
        relationships.append(entrypoint_fact)

        # Produce security finding for receive() functions
        if fn.kind == "receive" and ver.at_least(0, 6, 0):
            findings.append(
                Finding(
                    bucket=Bucket.WHO,
                    title=f"{fn.display_name} — receive() entrypoint",
                    severity=Severity.MEDIUM,
                    what="receive() accepts plain Ether transfers",
                    why=(
                        "A contract that receives ETH without a payable function will revert. "
                        "If logic depends on it, users lose funds."
                    ),
                    where=f"{fn.location.file_path}:{fn.location.offset}",
                    location=fn.location,
                    analyzer=ANALYZER_VERSION,
                    version_note=(
                        f"{ver.raw}: receive() exists since 0.6; before that, "
                        "fallback() handled this"
                    ),
                )
            )

    return relationships, gaps, findings
