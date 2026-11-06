from __future__ import annotations

from dataclasses import replace

from forge_codegraph.analyzers.authorization import analyze_authorization
from forge_codegraph.analyzers.buckets import AnalysisResult, Finding, Severity
from forge_codegraph.analyzers.callback import analyze_callbacks
from forge_codegraph.analyzers.entrypoint import analyze_entrypoints
from forge_codegraph.analyzers.external_call import analyze_external_calls
from forge_codegraph.analyzers.internal_call import analyze_internal_calls
from forge_codegraph.analyzers.ported import analyze_ported_detectors
from forge_codegraph.analyzers.state_access import analyze_state_access
from forge_codegraph.analyzers.state_transition import analyze_state_transitions
from forge_codegraph.analyzers.upgradeability import analyze_upgradeability
from forge_codegraph.analyzers.value_flow import analyze_value_flow
from forge_codegraph.compiler_context import CompilerEvidenceState
from forge_codegraph.domain import Confidence, ContractFact, ValidationStatus

ANALYSIS_VERSION = "forge-security-analysis/1.2.0"


def analyze_contract(contract: ContractFact) -> AnalysisResult:
    """Run the complete registered static security analyzer set.

    This function intentionally has no severity threshold. A company audit must
    surface informational, low, medium, high, and critical candidates rather
    than behaving like a bounty triage filter.
    """
    result = AnalysisResult()
    analyzers = (
        analyze_state_access,
        analyze_authorization,
        analyze_external_calls,
        analyze_ported_detectors,
        analyze_value_flow,
        analyze_state_transitions,
        analyze_upgradeability,
        analyze_internal_calls,
        analyze_callbacks,
    )
    for analyzer in analyzers:
        result = result + analyzer(contract)

    entrypoint_rels, entrypoint_gaps, entrypoint_findings = analyze_entrypoints(contract)
    result = AnalysisResult(
        result.relationships + tuple(entrypoint_rels),
        result.gaps + tuple(entrypoint_gaps),
        result.findings + tuple(entrypoint_findings),
    )

    context = contract.compiler_context
    context_gaps: list[str] = []
    if context is None:
        context_gaps.append(
            "semantic-context: compiler context unavailable; "
            "version-sensitive semantics are not established"
        )
    elif context.state is CompilerEvidenceState.UNKNOWN:
        context_gaps.append(
            "semantic-context: compiler version unknown; "
            "version-sensitive semantics are not established"
        )
    elif context.state is CompilerEvidenceState.AMBIGUOUS:
        context_gaps.append(
            f"semantic-context: compiler context ambiguous ({context.compiler_version})"
        )
    result = AnalysisResult(
        result.relationships, result.gaps + tuple(context_gaps), result.findings
    )
    return _qualify(result, contract)


def _qualify(result: AnalysisResult, contract: ContractFact) -> AnalysisResult:
    qualified: list[Finding] = []
    context = contract.compiler_context
    compiler_version = getattr(context, "compiler_version", None) or "unknown"
    compiler_state = getattr(context, "state", CompilerEvidenceState.UNKNOWN).value
    for finding in result.findings:
        metadata = {
            **finding.metadata,
            "compiler_version": compiler_version,
            "compiler_state": compiler_state,
            "audit_severity_policy": "all-severities",
        }
        finding = replace(finding, metadata=metadata)
        if finding.severity in {Severity.HIGH, Severity.CRITICAL}:
            finding = replace(
                finding,
                confidence=Confidence.MEDIUM,
                validation_status=ValidationStatus.NEEDS_REVIEW,
            )
        qualified.append(finding)
    return AnalysisResult(result.relationships, result.gaps, tuple(qualified))
