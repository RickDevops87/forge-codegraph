from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class QualificationMetrics:
    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0
    unsupported: int = 0
    evidence_complete: int = 0
    reproducible: int = 0
    semantic_context_failures: int = 0

    @property
    def total(self) -> int:
        return self.true_positives + self.false_positives + self.false_negatives + self.unsupported


def evaluate_cases(
    cases: list[Mapping[str, object]],
    observations: Mapping[str, Mapping[str, object]],
) -> QualificationMetrics:
    tp = fp = fn = unsupported = complete = reproducible = context_failures = 0
    for case in cases:
        case_id = str(case["id"])
        expected = str(case["expected"])
        observation = observations.get(case_id, {})
        supported = bool(observation.get("supported", True))
        detected = bool(observation.get("detected", False))
        if not supported:
            unsupported += 1
        elif expected == "positive" and detected:
            tp += 1
        elif expected == "positive" and not detected:
            fn += 1
        elif expected == "negative" and detected:
            fp += 1
        if bool(observation.get("evidence_complete", False)):
            complete += 1
        if bool(observation.get("reproducible", False)):
            reproducible += 1
        if bool(observation.get("semantic_context_failure", False)):
            context_failures += 1
    return QualificationMetrics(tp, fp, fn, unsupported, complete, reproducible, context_failures)


def detector_promotable(
    metrics: QualificationMetrics,
    *,
    required_controls_passed: bool,
    compiler_requirements_satisfied: bool,
    regressions_passed: bool,
) -> bool:
    return (
        required_controls_passed
        and compiler_requirements_satisfied
        and regressions_passed
        and metrics.false_positives == 0
        and metrics.false_negatives == 0
        and metrics.unsupported == 0
    )
