from __future__ import annotations

import json
from pathlib import Path

from forge_codegraph.detector_registry import (
    benchmark_detector_specs,
    missing_benchmark_detectors,
)

MANIFEST = Path(__file__).parent / "qualification" / "manifest.json"


def test_every_benchmark_detector_has_an_explicit_registry_entry():
    raw = json.loads(MANIFEST.read_text())
    manifest_ids = {str(case["detector_id"]) for case in raw["cases"]}
    registry_ids = {spec.detector_id for spec in benchmark_detector_specs()}
    assert manifest_ids <= registry_ids


def test_unimplemented_detectors_are_explicitly_visible():
    missing = set(missing_benchmark_detectors())
    assert missing
    assert "signature-replay" in missing
    assert "oracle-spot-price-manipulation" in missing
