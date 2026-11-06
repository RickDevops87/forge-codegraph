from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).parent / "qualification"
ALLOWED_BUCKETS = {"access", "value", "order"}
ALLOWED_EXPECTED = {"positive", "negative", "unsupported"}


def load_manifest() -> list[dict[str, object]]:
    raw = json.loads((ROOT / "manifest.json").read_text())
    return list(raw["cases"])


def test_every_case_has_detector_bucket_expected_control_and_fixture():
    cases = load_manifest()
    assert cases
    for case in cases:
        assert case["detector_id"]
        assert case["bucket"] in ALLOWED_BUCKETS
        assert case["expected"] in ALLOWED_EXPECTED
        assert case["control"] in {"positive", "negative"}
        assert case["fixture"]


def test_corpus_covers_all_three_forge_buckets():
    assert {str(case["bucket"]) for case in load_manifest()} == ALLOWED_BUCKETS


def test_corpus_contains_positive_and_negative_controls():
    controls = {str(case["control"]) for case in load_manifest()}
    assert controls == {"positive", "negative"}
