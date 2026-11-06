from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from forge_codegraph.domain import (
    Confidence,
    EvidenceSource,
    JsonObject,
    RelationshipFact,
    SourceLocation,
    ValidationStatus,
)


class Bucket(StrEnum):
    WHO = "access"
    HOW_MUCH = "value"
    WHEN = "order"
    STRUCTURE = "structure"


class Severity(StrEnum):
    INFO = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True)
class Finding:
    bucket: Bucket
    title: str
    severity: Severity
    what: str
    why: str
    where: str
    version_note: str = ""
    example_good: str = ""
    example_bad: str = ""
    location: SourceLocation | None = None
    evidence_source: EvidenceSource = EvidenceSource.SOLC_AST
    confidence: Confidence = Confidence.MEDIUM
    validation_status: ValidationStatus = ValidationStatus.NEEDS_REVIEW
    analyzer: str = "unknown"
    metadata: JsonObject = field(default_factory=dict)

    @property
    def is_candidate(self) -> bool:
        return self.validation_status not in {
            ValidationStatus.REJECTED,
            ValidationStatus.MANUALLY_CONFIRMED,
            ValidationStatus.RUNTIME_CONFIRMED,
        }


@dataclass(frozen=True)
class AnalysisResult:
    relationships: tuple[RelationshipFact, ...] = ()
    gaps: tuple[str, ...] = ()
    findings: tuple[Finding, ...] = ()

    def __add__(self, other: AnalysisResult) -> AnalysisResult:
        return AnalysisResult(
            relationships=self.relationships + other.relationships,
            gaps=self.gaps + other.gaps,
            findings=self.findings + other.findings,
        )

    @classmethod
    def from_parts(
        cls,
        relationships: list[RelationshipFact],
        gaps: list[str],
        findings: list[Finding],
    ) -> AnalysisResult:
        return cls(tuple(relationships), tuple(gaps), tuple(findings))


@dataclass
class AnalysisReport:
    source: str
    contract: str
    compiler_version: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def by_bucket(self) -> dict[Bucket, list[Finding]]:
        out: dict[Bucket, list[Finding]] = {bucket: [] for bucket in Bucket}
        for finding in self.findings:
            out[finding.bucket].append(finding)
        return out
