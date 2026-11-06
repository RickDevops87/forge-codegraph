from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from forge_codegraph.analyzers import analyze_contract
from forge_codegraph.analyzers.buckets import Bucket, Finding, Severity
from forge_codegraph.detector_registry import missing_benchmark_detectors
from forge_codegraph.domain import ContractFact

ALL_SEVERITIES = tuple(Severity)
ALL_BUCKETS = tuple(Bucket)


@dataclass(frozen=True)
class AuditCoverage:
    contracts_analyzed: int
    findings_by_severity: dict[str, int]
    findings_by_bucket: dict[str, int]
    gaps: tuple[str, ...]
    compiler_context_failures: int
    analyzers_run: tuple[str, ...]
    severity_policy: str = "all-severities"

    @property
    def complete(self) -> bool:
        return not self.gaps and self.compiler_context_failures == 0


@dataclass(frozen=True)
class FullAuditResult:
    findings: tuple[Finding, ...]
    gaps: tuple[str, ...]
    coverage: AuditCoverage

    def by_severity(self) -> dict[Severity, list[Finding]]:
        result: dict[Severity, list[Finding]] = {severity: [] for severity in ALL_SEVERITIES}
        for finding in self.findings:
            result[finding.severity].append(finding)
        return result

    def by_bucket(self) -> dict[Bucket, list[Finding]]:
        result: dict[Bucket, list[Finding]] = {bucket: [] for bucket in ALL_BUCKETS}
        for finding in self.findings:
            result[finding.bucket].append(finding)
        return result


def run_full_audit(contracts: list[ContractFact]) -> FullAuditResult:
    """Run the complete registered audit without severity filtering.

    Unsupported detector classes and semantic gaps remain visible. A clean
    high/critical result therefore never masquerades as a clean audit.
    """
    findings: list[Finding] = []
    gaps: list[str] = list(
        f"benchmark-detector-unimplemented: {detector_id}"
        for detector_id in missing_benchmark_detectors()
    )
    analyzers: set[str] = set()
    context_failures = 0

    for contract in contracts:
        analysis = analyze_contract(contract)
        findings.extend(analysis.findings)
        gaps.extend(analysis.gaps)
        analyzers.update(finding.analyzer for finding in analysis.findings)
        context_failures += sum(1 for gap in analysis.gaps if gap.startswith("semantic-context:"))

    severity_counts = Counter(finding.severity.value for finding in findings)
    bucket_counts = Counter(finding.bucket.value for finding in findings)
    unique_gaps = tuple(dict.fromkeys(gaps))
    coverage = AuditCoverage(
        contracts_analyzed=len(contracts),
        findings_by_severity={
            severity.value: severity_counts.get(severity.value, 0) for severity in ALL_SEVERITIES
        },
        findings_by_bucket={
            bucket.value: bucket_counts.get(bucket.value, 0) for bucket in ALL_BUCKETS
        },
        gaps=unique_gaps,
        compiler_context_failures=context_failures,
        analyzers_run=tuple(sorted(analyzers)),
    )
    return FullAuditResult(tuple(findings), unique_gaps, coverage)
