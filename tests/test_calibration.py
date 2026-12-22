from __future__ import annotations

from pathlib import Path

import pytest

from forge_codegraph.calibration import (
    CALIBRATION_REPOS,
    calibration_status,
    record_calibration_result,
    solidity_docs_status,
)


def test_calibration_requires_solidity_pdf_and_all_three_repos(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    docs_dir = tmp_path / "training" / "solidity-docs"
    video_dir = tmp_path / "training" / "videos"
    ws.mkdir()
    docs_dir.mkdir(parents=True)
    video_dir.mkdir(parents=True)

    initial = calibration_status(ws, docs_dir=docs_dir, training_root=tmp_path)
    assert initial["production_audit_unlocked"] is False
    assert initial["required_repos"] == 3
    assert initial["calibrated_repos"] == 0
    assert initial["solidity_docs"]["ready"] is False  # type: ignore[index]

    # Add offline Solidity PDF reference and one training video.
    (docs_dir / "solidity-0.8.20.pdf").write_bytes(b"%PDF-1.7 synthetic solidity docs")
    (video_dir / "thunder-loan-walkthrough.mp4").write_bytes(b"mp4-placeholder")
    assert solidity_docs_status(docs_dir)["ready"] is True

    # Two of three repos passed -> still locked.
    for slug in ("thunder-loan", "t-swap"):
        record_calibration_result(
            ws,
            repo_slug=slug,
            model_id="qwen4-35b-a3b-uncensored",
            operator="rick",
            true_positives_found=5,
            false_positives_rejected=2,
            pocs_reproduced=5,
            passed=True,
        )
    mid = calibration_status(ws, docs_dir=docs_dir, training_root=tmp_path)
    assert mid["calibrated_repos"] == 2
    assert mid["production_audit_unlocked"] is False

    # Pass third repo -> unlocked.
    record_calibration_result(
        ws,
        repo_slug="boss-bridge",
        model_id="qwen4-35b-a3b-uncensored",
        operator="rick",
        true_positives_found=4,
        false_positives_rejected=1,
        pocs_reproduced=4,
        passed=True,
        notes="Signature replay PoC reproduced manually.",
    )
    final = calibration_status(ws, docs_dir=docs_dir, training_root=tmp_path)
    assert final["calibrated_repos"] == 3
    assert final["production_audit_unlocked"] is True
    repos_by_slug = {r["slug"]: r for r in final["repos"]}  # type: ignore[attr-defined]
    assert repos_by_slug["thunder-loan"]["training_video_present"] is True
    assert repos_by_slug["t-swap"]["training_video_present"] is False
    assert [r.slug for r in CALIBRATION_REPOS] == ["thunder-loan", "t-swap", "boss-bridge"]
    assert final["total_estimated_minutes"] == 50
    assert final["remaining_estimated_minutes"] == 0
    assert final["total_estimated_tokens_k"] == 335


def test_calibration_reused_once_per_model_across_workspaces(tmp_path: Path) -> None:
    shared_dir = tmp_path / "shared-calibration"
    docs_dir = tmp_path / "training" / "solidity-docs"
    docs_dir.mkdir(parents=True)
    (docs_dir / "solidity-0.8.20.pdf").write_bytes(b"%PDF-1.7 synthetic")

    ws_a = tmp_path / "ws-protocol-a"
    ws_b = tmp_path / "ws-protocol-b"
    ws_a.mkdir()
    ws_b.mkdir()

    for slug in ("thunder-loan", "t-swap", "boss-bridge"):
        record_calibration_result(
            ws_a,
            repo_slug=slug,
            model_id="org/model-a",
            operator="rick",
            true_positives_found=3,
            false_positives_rejected=1,
            pocs_reproduced=3,
            passed=True,
            calibration_dir=shared_dir,
        )

    # Workspace B reuses Model A's calibration without repeating onboarding.
    status_a = calibration_status(
        ws_b,
        docs_dir=docs_dir,
        calibration_dir=shared_dir,
        model_id="org/model-a",
    )
    assert status_a["calibration_scope"] == "per_model"
    assert status_a["calibrated_repos"] == 3
    assert status_a["remaining_estimated_minutes"] == 0
    assert status_a["production_audit_unlocked"] is True

    # A different model remains locked until it completes its own calibration.
    status_b = calibration_status(
        ws_b,
        docs_dir=docs_dir,
        calibration_dir=shared_dir,
        model_id="org/model-b",
    )
    assert status_b["calibrated_repos"] == 0
    assert status_b["remaining_estimated_minutes"] == 50
    assert status_b["remaining_estimated_tokens_k"] == 335
    assert status_b["production_audit_unlocked"] is False


def test_record_calibration_rejects_unknown_repo_and_negative_counts(tmp_path: Path) -> None:
    with pytest.raises(KeyError, match="unknown calibration repo"):
        record_calibration_result(
            tmp_path,
            repo_slug="nonexistent-repo",
            model_id="m",
            operator="rick",
            true_positives_found=0,
            false_positives_rejected=0,
            pocs_reproduced=0,
            passed=False,
        )
    with pytest.raises(ValueError, match="non-negative"):
        record_calibration_result(
            tmp_path,
            repo_slug="thunder-loan",
            model_id="m",
            operator="rick",
            true_positives_found=-1,
            false_positives_rejected=0,
            pocs_reproduced=0,
            passed=False,
        )
