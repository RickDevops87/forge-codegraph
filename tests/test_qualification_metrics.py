from forge_codegraph.qualification import detector_promotable, evaluate_cases


def test_metrics_distinguish_false_negative_from_unsupported():
    cases = [
        {"id": "tp", "expected": "positive"},
        {"id": "fp", "expected": "negative"},
        {"id": "fn", "expected": "positive"},
        {"id": "unsupported", "expected": "positive"},
    ]
    observations = {
        "tp": {
            "detected": True,
            "supported": True,
            "evidence_complete": True,
            "reproducible": True,
        },
        "fp": {"detected": True, "supported": True},
        "fn": {"detected": False, "supported": True},
        "unsupported": {"detected": False, "supported": False},
    }
    metrics = evaluate_cases(cases, observations)

    assert metrics.true_positives == 1
    assert metrics.false_positives == 1
    assert metrics.false_negatives == 1
    assert metrics.unsupported == 1
    assert metrics.evidence_complete == 1
    assert metrics.reproducible == 1


def test_detector_is_not_promotable_with_any_unresolved_error():
    cases = [{"id": "x", "expected": "positive"}]
    metrics = evaluate_cases(cases, {"x": {"detected": True, "supported": True}})
    assert detector_promotable(
        metrics,
        required_controls_passed=True,
        compiler_requirements_satisfied=True,
        regressions_passed=True,
    )
