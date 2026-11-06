from __future__ import annotations

from dataclasses import dataclass

from forge_codegraph.analyzers.ported import PORTED_DETECTOR_IDS


@dataclass(frozen=True)
class DetectorSpec:
    detector_id: str
    bucket: str
    source: str
    implemented: bool


BENCHMARK_DETECTORS = (
    ("missing-access-control", "access"),
    ("signature-replay", "access"),
    ("whitelist-trap", "access"),
    ("share-manipulation", "value"),
    ("missing-min-shares", "value"),
    ("forced-eth-accounting", "value"),
    ("reclaim-drain", "value"),
    ("bad-debt-socialization", "value"),
    ("virtual-share-leakage", "value"),
    ("dust-liquidation-rounding", "value"),
    ("reward-insolvency", "value"),
    ("external-call-order", "order"),
    ("read-only-reentrancy", "order"),
    ("dos-unbounded-loop", "order"),
    ("oracle-spot-price-manipulation", "value"),
)


def benchmark_detector_specs() -> tuple[DetectorSpec, ...]:
    return tuple(
        DetectorSpec(
            detector_id=detector_id,
            bucket=bucket,
            source="audit-copilot-benchmark",
            implemented=detector_id in PORTED_DETECTOR_IDS,
        )
        for detector_id, bucket in BENCHMARK_DETECTORS
    )


def missing_benchmark_detectors() -> tuple[str, ...]:
    return tuple(spec.detector_id for spec in benchmark_detector_specs() if not spec.implemented)
