"""Pre-audit Solidity docs check and 3-repo CodeHawks AI calibration gate."""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CalibrationRepo:
    slug: str
    title: str
    source: str
    toolchain: str
    solidity_version: str
    pinned_commit: str | None
    focus_areas: tuple[str, ...]
    training_video_relpath: str
    estimated_minutes: int
    estimated_tokens_k: int


CALIBRATION_REPOS: tuple[CalibrationRepo, ...] = (
    CalibrationRepo(
        slug="thunder-loan",
        title="Thunder Loan (CodeHawks)",
        source="Cyfrin/CodeHawks",
        toolchain="foundry",
        solidity_version="0.8.20",
        pinned_commit="e8ce05f5530ca965165d41547b289604f873fdf6",
        focus_areas=(
            "flash-loan deposit-as-repayment accounting",
            "UUPS upgrade storage collision",
            "TSwap spot-price oracle fee manipulation",
            "cross-contract counterevidence filtering",
        ),
        training_video_relpath="training/videos/thunder-loan-walkthrough.mp4",
        estimated_minutes=20,
        estimated_tokens_k=140,
    ),
    CalibrationRepo(
        slug="t-swap",
        title="T-Swap (CodeHawks)",
        source="Cyfrin/CodeHawks",
        toolchain="foundry",
        solidity_version="0.8.20",
        pinned_commit=None,
        focus_areas=(
            "AMM constant-product invariant breaks",
            "weird/fee-on-transfer ERC-20 assumptions",
            "protocol fee accounting and slippage bounds",
            "cross-contract guard counterevidence checks",
        ),
        training_video_relpath="training/videos/t-swap-walkthrough.mp4",
        estimated_minutes=15,
        estimated_tokens_k=100,
    ),
    CalibrationRepo(
        slug="boss-bridge",
        title="Boss Bridge (CodeHawks)",
        source="Cyfrin/CodeHawks",
        toolchain="foundry",
        solidity_version="0.8.20",
        pinned_commit=None,
        focus_areas=(
            "signature replay and signer verification",
            "arbitrary external call trust boundaries",
            "bridge vault approval and withdrawal limits",
            "cross-contract counterevidence mapping",
        ),
        training_video_relpath="training/videos/boss-bridge-walkthrough.mp4",
        estimated_minutes=15,
        estimated_tokens_k=95,
    ),
)

CALIBRATION_BY_SLUG: dict[str, CalibrationRepo] = {item.slug: item for item in CALIBRATION_REPOS}


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def solidity_docs_status(docs_dir: Path) -> dict[str, object]:
    """Check whether an offline docs.soliditylang.org PDF reference is installed."""
    resolved = docs_dir.resolve()
    pdfs = sorted(resolved.glob("solidity*.pdf")) if resolved.is_dir() else []
    artifacts = [
        {
            "filename": pdf.name,
            "path": str(pdf),
            "size_bytes": pdf.stat().st_size,
            "sha256": _sha256_file(pdf),
        }
        for pdf in pdfs
        if pdf.is_file()
    ]
    return {
        "docs_dir": str(resolved),
        "ready": bool(artifacts),
        "artifacts": artifacts,
        "download_instructions": (
            "Open https://docs.soliditylang.org/, select the target compiler version in the "
            "bottom-right versions menu, choose PDF, and save as "
            f"{resolved / 'solidity-<version>.pdf'}."
        ),
    }


def _safe_model_slug(model_id: str) -> str:
    cleaned = model_id.strip()
    prefix = re.sub(r"[^A-Za-z0-9._-]+", "_", cleaned).strip("._-") or "model"
    suffix = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:8]
    return f"{prefix}-{suffix}"


def _calibration_base(workspace: Path, calibration_dir: Path | None) -> Path:
    if calibration_dir is not None:
        return calibration_dir.resolve()
    return workspace.resolve() / ".forge-codegraph" / "calibration"


def _store_paths(base: Path, model_id: str | None) -> tuple[Path, Path]:
    target = base / "models" / _safe_model_slug(model_id) if model_id and model_id.strip() else base
    return target / "scorecard.json", target / "history.jsonl"


def _write_scorecard(
    scorecard_file: Path,
    history_file: Path,
    record: dict[str, Any],
    *,
    model_id: str | None,
) -> None:
    history_file.parent.mkdir(parents=True, exist_ok=True)
    with history_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")

    current: dict[str, Any] = {}
    if scorecard_file.is_file():
        try:
            loaded = json.loads(scorecard_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                current = loaded
        except (OSError, json.JSONDecodeError):
            current = {}
    repos_state = current.get("repos", {})
    if not isinstance(repos_state, dict):
        repos_state = {}
    repos_state[str(record["repo_slug"])] = record
    scorecard: dict[str, Any] = {
        "schema_version": 1,
        "updated_at_utc": _utc_now(),
        "repos": repos_state,
    }
    if model_id is not None:
        scorecard["model_id"] = model_id
    scorecard_file.write_text(json.dumps(scorecard, indent=2, sort_keys=True) + "\n", "utf-8")


def record_calibration_result(
    workspace: Path,
    *,
    repo_slug: str,
    model_id: str,
    operator: str,
    true_positives_found: int,
    false_positives_rejected: int,
    pocs_reproduced: int,
    passed: bool,
    notes: str = "",
    calibration_dir: Path | None = None,
) -> dict[str, object]:
    """Append one calibration run result and refresh the per-model scorecard."""
    if repo_slug not in CALIBRATION_BY_SLUG:
        allowed = ", ".join(CALIBRATION_BY_SLUG)
        raise KeyError(f"unknown calibration repo {repo_slug!r}; expected one of: {allowed}")
    normalized_model = model_id.strip()
    if not normalized_model or not operator.strip():
        raise ValueError("model_id and operator must be non-blank")
    if min(true_positives_found, false_positives_rejected, pocs_reproduced) < 0:
        raise ValueError("calibration counts must be non-negative")

    record: dict[str, Any] = {
        "timestamp_utc": _utc_now(),
        "repo_slug": repo_slug,
        "model_id": normalized_model,
        "operator": operator.strip(),
        "true_positives_found": true_positives_found,
        "false_positives_rejected": false_positives_rejected,
        "pocs_reproduced": pocs_reproduced,
        "passed": bool(passed),
        "notes": notes.strip(),
    }

    base = _calibration_base(workspace, calibration_dir)
    model_scorecard, model_history = _store_paths(base, normalized_model)
    _write_scorecard(model_scorecard, model_history, record, model_id=normalized_model)

    # Preserve backward-compatible workspace-level scorecard when no shared dir is used.
    if calibration_dir is None:
        ws_scorecard, ws_history = _store_paths(base, None)
        _write_scorecard(ws_scorecard, ws_history, record, model_id=None)

    return record


def calibration_status(
    workspace: Path,
    docs_dir: Path | None = None,
    training_root: Path | None = None,
    *,
    calibration_dir: Path | None = None,
    model_id: str | None = None,
) -> dict[str, object]:
    """Summarize Solidity PDF readiness, training videos, and 3-repo calibration gate."""
    ws = workspace.resolve()
    troot = (training_root or ws).resolve()
    ddir = (docs_dir or (troot / "training" / "solidity-docs")).resolve()
    docs = solidity_docs_status(ddir)

    normalized_model = model_id.strip() if model_id and model_id.strip() else None
    base = _calibration_base(ws, calibration_dir)
    scorecard_file, _ = _store_paths(base, normalized_model)
    repos_state: dict[str, Any] = {}
    if scorecard_file.is_file():
        try:
            loaded = json.loads(scorecard_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("repos"), dict):
                repos_state = loaded["repos"]
        except (OSError, json.JSONDecodeError):
            repos_state = {}

    repo_statuses: list[dict[str, object]] = []
    passed_count = 0
    total_minutes = 0
    total_tokens_k = 0
    remaining_minutes = 0
    remaining_tokens_k = 0
    for spec in CALIBRATION_REPOS:
        entry = repos_state.get(spec.slug)
        passed = isinstance(entry, dict) and bool(entry.get("passed"))
        total_minutes += spec.estimated_minutes
        total_tokens_k += spec.estimated_tokens_k
        if passed:
            passed_count += 1
        else:
            remaining_minutes += spec.estimated_minutes
            remaining_tokens_k += spec.estimated_tokens_k
        video_path = troot / spec.training_video_relpath
        repo_statuses.append(
            {
                "slug": spec.slug,
                "title": spec.title,
                "toolchain": spec.toolchain,
                "solidity_version": spec.solidity_version,
                "pinned_commit": spec.pinned_commit,
                "focus_areas": list(spec.focus_areas),
                "calibrated": passed,
                "latest_run": entry,
                "estimated_minutes": spec.estimated_minutes,
                "estimated_tokens_k": spec.estimated_tokens_k,
                "training_video_path": str(video_path),
                "training_video_present": video_path.is_file(),
            }
        )

    unlocked = bool(docs["ready"]) and passed_count == len(CALIBRATION_REPOS)
    return {
        "schema_version": 1,
        "calibration_scope": "per_model" if normalized_model else "workspace",
        "model_id": normalized_model,
        "calibration_dir": str(base),
        "scorecard_path": str(scorecard_file),
        "solidity_docs": docs,
        "required_repos": len(CALIBRATION_REPOS),
        "calibrated_repos": passed_count,
        "total_estimated_minutes": total_minutes,
        "total_estimated_tokens_k": total_tokens_k,
        "remaining_estimated_minutes": remaining_minutes,
        "remaining_estimated_tokens_k": remaining_tokens_k,
        "onboarding_note": (
            "Calibration is tracked once per AI model/configuration and reused across repositories."
        ),
        "repos": repo_statuses,
        "production_audit_unlocked": unlocked,
    }
