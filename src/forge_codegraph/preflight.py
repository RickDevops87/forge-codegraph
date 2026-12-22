"""Stage 1 mandatory pre-audit build & test preflight gate (Foundry / Hardhat)."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import subprocess
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import Any

PREFLIGHT_SCHEMA_VERSION = 1
HARDHAT_CONFIG_NAMES = (
    "hardhat.config.ts",
    "hardhat.config.js",
    "hardhat.config.mts",
    "hardhat.config.mjs",
    "hardhat.config.cts",
    "hardhat.config.cjs",
)


class Toolchain(StrEnum):
    FOUNDRY = "foundry"
    HARDHAT = "hardhat"


class PreflightError(RuntimeError):
    """Stage 1 build/test preflight failed or its receipt is missing/stale."""


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _receipt_hash(payload: dict[str, Any]) -> str:
    canonical = {k: v for k, v in payload.items() if k != "receipt_sha256"}
    raw = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _git_state(source: Path) -> tuple[str | None, bool | None]:
    try:
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=source,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if head.returncode != 0:
            return None, None
        commit = head.stdout.strip()
        status = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=all"],
            cwd=source,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        dirty = bool(status.stdout.strip()) if status.returncode == 0 else None
        return commit, dirty
    except (OSError, subprocess.SubprocessError):
        return None, None


def _detect_available_toolchains(source: Path) -> tuple[Toolchain, ...]:
    found: list[Toolchain] = []
    if (source / "foundry.toml").is_file():
        found.append(Toolchain.FOUNDRY)
    if any((source / name).is_file() for name in HARDHAT_CONFIG_NAMES):
        found.append(Toolchain.HARDHAT)
    return tuple(found)


def detect_toolchain(source: Path, preferred: str = "auto") -> Toolchain:
    """Detect Foundry or Hardhat from repository configuration files."""
    resolved = source.resolve()
    if not resolved.is_dir():
        raise PreflightError(f"source directory does not exist: {resolved}")
    available = _detect_available_toolchains(resolved)
    choice = preferred.strip().lower()
    if choice == "auto":
        if not available:
            raise PreflightError(
                "no Foundry (foundry.toml) or Hardhat (hardhat.config.*) configuration found; "
                "cannot verify live protocol build/test baseline"
            )
        # Prefer Foundry when both configs exist, matching README/qualification conventions.
        return Toolchain.FOUNDRY if Toolchain.FOUNDRY in available else available[0]
    try:
        wanted = Toolchain(choice)
    except ValueError as error:
        raise PreflightError(
            f"unsupported toolchain {preferred!r}; expected 'auto', 'foundry', or 'hardhat'"
        ) from error
    if wanted not in available:
        raise PreflightError(f"requested toolchain {wanted.value!r} config not found in {resolved}")
    return wanted


def _commands_for(toolchain: Toolchain) -> tuple[list[str], list[str], list[str]]:
    if toolchain is Toolchain.FOUNDRY:
        return (
            ["forge", "--version"],
            ["forge", "build"],
            ["forge", "test"],
        )
    return (
        ["npx", "--no-install", "hardhat", "--version"],
        ["npx", "--no-install", "hardhat", "compile"],
        ["npx", "--no-install", "hardhat", "test"],
    )


def _receipt_path(workspace: Path) -> Path:
    return workspace.resolve() / ".forge-codegraph" / "preflight" / "latest.json"


def _write_receipt(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    sealed = {**payload, "receipt_sha256": _receipt_hash(payload)}
    raw = json.dumps(sealed, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    tmp_path = path.with_suffix(".json.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp_path, path)
    path.chmod(0o600)


def _default_runner(
    cmd: list[str],
    *,
    cwd: Path,
    timeout: float,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def run_preflight(
    source: Path,
    workspace: Path,
    *,
    toolchain: str = "auto",
    timeout: float = 300.0,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, object]:
    """Run Stage 1 compile/build and test gate and persist a sealed receipt."""
    if timeout <= 0:
        raise PreflightError("preflight timeout must be greater than zero")
    src = source.resolve()
    ws = workspace.resolve()
    available = _detect_available_toolchains(src)
    selected = detect_toolchain(src, preferred=toolchain)
    version_cmd, build_cmd, test_cmd = _commands_for(selected)
    exec_fn = runner or _default_runner
    commit, dirty = _git_state(src)
    out_path = _receipt_path(ws)

    def _invoke(cmd: list[str], step: str) -> subprocess.CompletedProcess[str]:
        try:
            return exec_fn(cmd, cwd=src, timeout=timeout)
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as error:
            failed: dict[str, Any] = {
                "schema_version": PREFLIGHT_SCHEMA_VERSION,
                "status": "failed",
                "failed_stage": step,
                "error": f"{type(error).__name__}: {error}",
                "toolchain": selected.value,
                "detected_toolchains": [item.value for item in available],
                "source_root": str(src),
                "commit_hash": commit,
                "dirty": dirty,
                "verified_at_utc": _utc_now(),
            }
            _write_receipt(out_path, failed)
            raise PreflightError(
                f"Stage 1 preflight {step} could not run ({selected.value}): {error}"
            ) from error

    version_res = _invoke(version_cmd, "version")
    toolchain_version = (version_res.stdout or version_res.stderr or "").strip().splitlines()
    version_label = toolchain_version[0].strip() if toolchain_version else "unknown"

    build_res = _invoke(build_cmd, "build")
    build_text = (build_res.stdout or "") + "\n" + (build_res.stderr or "")
    if build_res.returncode != 0:
        failed_build: dict[str, Any] = {
            "schema_version": PREFLIGHT_SCHEMA_VERSION,
            "status": "failed",
            "failed_stage": "build",
            "toolchain": selected.value,
            "toolchain_version": version_label,
            "detected_toolchains": [item.value for item in available],
            "source_root": str(src),
            "commit_hash": commit,
            "dirty": dirty,
            "build_command": build_cmd,
            "build_exit_code": build_res.returncode,
            "build_output_sha256": _sha256_text(build_text),
            "verified_at_utc": _utc_now(),
        }
        _write_receipt(out_path, failed_build)
        raise PreflightError(
            f"Stage 1 preflight build failed ({selected.value}, exit {build_res.returncode})"
        )

    test_res = _invoke(test_cmd, "test")
    test_text = (test_res.stdout or "") + "\n" + (test_res.stderr or "")
    if test_res.returncode != 0:
        failed_test: dict[str, Any] = {
            "schema_version": PREFLIGHT_SCHEMA_VERSION,
            "status": "failed",
            "failed_stage": "test",
            "toolchain": selected.value,
            "toolchain_version": version_label,
            "detected_toolchains": [item.value for item in available],
            "source_root": str(src),
            "commit_hash": commit,
            "dirty": dirty,
            "build_command": build_cmd,
            "build_exit_code": build_res.returncode,
            "build_output_sha256": _sha256_text(build_text),
            "test_command": test_cmd,
            "test_exit_code": test_res.returncode,
            "test_output_sha256": _sha256_text(test_text),
            "verified_at_utc": _utc_now(),
        }
        _write_receipt(out_path, failed_test)
        raise PreflightError(
            f"Stage 1 preflight tests failed ({selected.value}, exit {test_res.returncode})"
        )

    receipt: dict[str, Any] = {
        "schema_version": PREFLIGHT_SCHEMA_VERSION,
        "status": "passed",
        "toolchain": selected.value,
        "toolchain_version": version_label,
        "detected_toolchains": [item.value for item in available],
        "source_root": str(src),
        "commit_hash": commit,
        "dirty": dirty,
        "build_command": build_cmd,
        "build_exit_code": build_res.returncode,
        "build_output_sha256": _sha256_text(build_text),
        "test_command": test_cmd,
        "test_exit_code": test_res.returncode,
        "test_output_sha256": _sha256_text(test_text),
        "verified_at_utc": _utc_now(),
    }
    _write_receipt(out_path, receipt)
    sealed_dict: dict[str, object] = {
        **receipt,
        "receipt_sha256": _receipt_hash(receipt),
        "receipt_path": str(out_path),
    }
    return sealed_dict


def verify_preflight_receipt(source: Path, workspace: Path) -> dict[str, object]:
    """Verify an existing Stage 1 receipt matches source root, hash, and current commit."""
    src = source.resolve()
    path = _receipt_path(workspace)
    if not path.is_file():
        raise PreflightError(
            f"Stage 1 preflight receipt missing at {path}; run 'forge-codegraph preflight' first"
        )
    try:
        receipt = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise PreflightError(f"preflight receipt is unreadable: {error}") from error
    if not isinstance(receipt, dict):
        raise PreflightError("preflight receipt must be a JSON object")
    expected_hash = receipt.get("receipt_sha256")
    if not isinstance(expected_hash, str) or _receipt_hash(receipt) != expected_hash:
        raise PreflightError("preflight receipt integrity hash mismatch")
    if receipt.get("status") != "passed":
        raise PreflightError(
            f"Stage 1 preflight has not passed (status={receipt.get('status')!r}, "
            f"failed_stage={receipt.get('failed_stage')!r})"
        )
    if receipt.get("source_root") != str(src):
        raise PreflightError("preflight receipt belongs to a different source directory")
    current_commit, _ = _git_state(src)
    recorded_commit = receipt.get("commit_hash")
    if recorded_commit and current_commit and recorded_commit != current_commit:
        raise PreflightError(
            f"preflight receipt is stale: recorded commit {recorded_commit[:12]} != "
            f"current {current_commit[:12]}"
        )
    return {str(k): v for k, v in receipt.items()}
