from __future__ import annotations

import json
from typing import Any

from forge_codegraph.analyzers.buckets import AnalysisResult, Bucket, Finding, Severity
from forge_codegraph.analyzers.common import walk
from forge_codegraph.domain import Confidence, ContractFact, EvidenceSource, ValidationStatus

PORT_VERSION = "audit-copilot-ported/1.0.0"

PORTED_DETECTOR_IDS = frozenset(
    {
        "missing-access-control",
        "external-call-order",
        "share-manipulation",
        "missing-min-shares",
        "reward-insolvency",
    }
)


def analyze_ported_detectors(contract: ContractFact) -> AnalysisResult:
    findings: list[Finding] = []
    for function in contract.functions:
        blob = json.dumps(function.ast, sort_keys=True).lower()
        name = function.name.lower()
        modifiers = {item[0].lower() for item in function.modifiers}
        if not modifiers and _sensitive_control_plane(name):
            findings.append(
                _finding(
                    contract,
                    function,
                    "missing-access-control",
                    Bucket.WHO,
                    Severity.HIGH,
                    "Sensitive control-plane function lacks an observed authorization modifier.",
                )
            )
        events = list(walk(function.ast.get("body")))
        writes = [
            i
            for i, node in enumerate(events)
            if node.get("nodeType") in {"Assignment", "UnaryOperation"}
        ]
        calls = [
            i
            for i, node in enumerate(events)
            if node.get("nodeType") == "FunctionCall"
            and _call_name(node) in {"call", "delegatecall", "transfer", "send"}
        ]
        if calls and writes and min(calls) < max(writes):
            findings.append(
                _finding(
                    contract,
                    function,
                    "external-call-order",
                    Bucket.WHEN,
                    Severity.HIGH,
                    "An external value/control transfer occurs before a later state write.",
                )
            )
        share = any(
            term in blob
            for term in (
                "totalshares",
                "totalassets",
                "converttoassets",
                "converttoshares",
                "shares",
            )
        )
        conversion = name in {"deposit", "withdraw", "mint", "redeem"} or any(
            term in blob for term in ("totalshares", "totalassets", "convertto")
        )
        if share and conversion:
            findings.append(
                _finding(
                    contract,
                    function,
                    "share-manipulation",
                    Bucket.HOW_MUCH,
                    Severity.HIGH,
                    "Share/asset conversion path matches a benchmarked donation, rounding, "
                    "or first-depositor hypothesis.",
                )
            )
            if not any(
                term in blob
                for term in ("minshares", "minout", "amountoutmin", "slippage", "deadline")
            ):
                findings.append(
                    _finding(
                        contract,
                        function,
                        "missing-min-shares",
                        Bucket.HOW_MUCH,
                        Severity.MEDIUM,
                        "Deposit/mint conversion has no observed minimum-output or slippage bound.",
                    )
                )
        reward = (
            any(term in blob for term in ("reward", "rewards", "claim"))
            and share
            and any(term in blob for term in ("transfer", "safetransfer", "transferfrom"))
        )
        if reward:
            findings.append(
                _finding(
                    contract,
                    function,
                    "reward-insolvency",
                    Bucket.HOW_MUCH,
                    Severity.HIGH,
                    "Reward claim path appears to pay from the same asset domain "
                    "as share accounting.",
                )
            )
    return AnalysisResult.from_parts([], [], findings)


def _finding(
    contract: ContractFact,
    function: Any,
    detector_id: str,
    bucket: Bucket,
    severity: Severity,
    what: str,
) -> Finding:
    return Finding(
        bucket=bucket,
        title=f"{detector_id}: {function.display_name}",
        severity=severity,
        what=what,
        why=("Ported from a benchmarked Audit Copilot hypothesis; candidate requiring validation."),
        where=f"{function.location.file_path}:{function.location.line}",
        location=function.location,
        evidence_source=EvidenceSource.SOLC_AST,
        confidence=Confidence.MEDIUM,
        validation_status=ValidationStatus.NEEDS_REVIEW,
        analyzer=PORT_VERSION,
        metadata={"detector_id": detector_id, "origin": "audit-copilot-benchmark"},
    )


def _sensitive_control_plane(name: str) -> bool:
    return any(
        term in name
        for term in (
            "setowner",
            "transferownership",
            "grantrole",
            "revokerole",
            "setadmin",
            "setoracle",
            "setfee",
            "setgovernance",
            "upgrade",
            "pause",
            "unpause",
        )
    )


def _call_name(node: dict[str, Any]) -> str:
    expression = node.get("expression")
    if isinstance(expression, dict):
        return str(expression.get("memberName", "")).lower()
    return ""
