from __future__ import annotations

import json
from pathlib import Path

MANIFEST = Path(__file__).parent / "regressions" / "manifest.json"
ALLOWED = {
    "compiler_context",
    "missing_graph_fact",
    "detector_logic",
    "unsupported_construct",
    "insufficient_evidence",
    "false_negative",
    "model_reasoning",
    "fixture_gap",
}


def test_regression_cases_require_root_cause_and_expected_behavior():
    raw = json.loads(MANIFEST.read_text())
    assert raw["cases"]
    for case in raw["cases"]:
        assert case["miss_reason"] in ALLOWED
        assert case["expected_behavior"]
        assert case["source_ref"]
        assert case["ground_truth_status"] in {"confirmed", "unresolved"}


def test_compiler_context_failure_is_a_permanent_regression_class():
    raw = json.loads(MANIFEST.read_text())
    assert any(case["miss_reason"] == "compiler_context" for case in raw["cases"])
