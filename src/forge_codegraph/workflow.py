"""Stage 4 dual-pass LLM audit, PoC runner, mitigation verifier & human gate.

Serves as the single structured JSON backend contract for both the CLI and the
Phase B native desktop app (Tauri v2 sidecar).
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

from forge_codegraph.calibration import calibration_status, solidity_docs_status
from forge_codegraph.preflight import PreflightError, Toolchain, detect_toolchain

_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_ALLOWED_SEVERITIES = {"informational", "low", "medium", "high", "critical"}
_SKIP_COPY_NAMES = frozenset(
    {
        ".git",
        ".forge-codegraph",
        "__pycache__",
        "out",
        "cache",
        "artifacts",
        "typechain-types",
    }
)
_SYMLINK_HEAVY_DIRS = frozenset({"lib", "node_modules"})


class WorkflowError(RuntimeError):
    """A Stage 4 workflow input, path boundary, or gate requirement failed."""


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, payload: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)
    path.chmod(0o600)
    return _sha256_bytes(raw)


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _workflow_dir(workspace: Path) -> Path:
    return workspace.resolve() / ".forge-codegraph" / "workflow"


def _finding_dir(workspace: Path, finding_id: str) -> Path:
    if not _FINDING_ID_RE.fullmatch(finding_id):
        raise WorkflowError(f"invalid finding_id {finding_id!r}")
    return _workflow_dir(workspace) / "findings" / finding_id


def _safe_rel_path(rel_path: str) -> PurePosixPath:
    norm = PurePosixPath(rel_path.replace("\\", "/"))
    if norm.is_absolute() or ".." in norm.parts or str(norm) in {"", "."}:
        raise WorkflowError(f"unsafe relative path: {rel_path!r}")
    return norm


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


def _poc_command(toolchain: Toolchain, poc_rel: str) -> list[str]:
    if toolchain is Toolchain.FOUNDRY:
        return ["forge", "test", "--match-path", poc_rel, "-vvv"]
    return ["npx", "--no-install", "hardhat", "test", poc_rel]


def _full_test_command(toolchain: Toolchain) -> list[str]:
    if toolchain is Toolchain.FOUNDRY:
        return ["forge", "test"]
    return ["npx", "--no-install", "hardhat", "test"]


def _prepare_isolated_copy(
    src: Path,
    copy_root: Path,
    *,
    writable_rel_targets: tuple[PurePosixPath, ...] = (),
) -> None:
    """Copy source into an isolated temp directory, symlinking heavy read-only dirs."""
    writable_roots = {target.parts[0] for target in writable_rel_targets if target.parts}
    symlink_dirs = [
        name
        for name in sorted(_SYMLINK_HEAVY_DIRS)
        if name not in writable_roots and (src / name).is_dir()
    ]
    symlink_set = set(symlink_dirs)

    def _ignore(directory: str, names: list[str]) -> set[str]:
        ignored = {name for name in names if name in _SKIP_COPY_NAMES}
        if Path(directory).resolve() == src.resolve():
            ignored.update(name for name in names if name in symlink_set)
        return ignored

    shutil.copytree(src, copy_root, symlinks=True, ignore=_ignore)
    for name in symlink_dirs:
        os.symlink(src / name, copy_root / name)


def _assert_within_copy(copy_root: Path, target_dest: Path) -> None:
    """Reject symlink traversal or any resolved path escaping copy_root."""
    rel = target_dest.relative_to(copy_root)
    cursor = copy_root
    for part in rel.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise WorkflowError(f"refusing to write through symlink inside temp copy: {rel}")
    if not target_dest.resolve().is_relative_to(copy_root.resolve()):
        raise WorkflowError(f"target path escapes isolated temp copy: {rel}")


def workflow_status(
    source: Path,
    workspace: Path,
    *,
    docs_dir: Path | None = None,
    training_root: Path | None = None,
    calibration_dir: Path | None = None,
    model_id: str | None = None,
) -> dict[str, object]:
    """Return unified JSON state across calibration and Stages 1-4."""
    ws = workspace.resolve()
    cal = calibration_status(
        ws,
        docs_dir=docs_dir,
        training_root=training_root,
        calibration_dir=calibration_dir,
        model_id=model_id,
    )
    docs_info = cal["solidity_docs"]
    docs_ready = isinstance(docs_info, dict) and bool(docs_info.get("ready"))
    preflight = _read_json(ws / ".forge-codegraph" / "preflight" / "latest.json")
    stage2 = _read_json(ws / ".forge-codegraph" / "reports" / "codegraph-findings-and-gaps.json")
    stage3 = _read_json(ws / ".forge-codegraph" / "reports" / "embedded-assessment.json")
    pass1 = _read_json(_workflow_dir(ws) / "pass1-audit.json")
    bundle_path = _workflow_dir(ws) / "pass2-synthesis-bundle.json"
    bundle = _read_json(bundle_path)

    findings_root = _workflow_dir(ws) / "findings"
    human_counts = {"awaiting_human_reproduction": 0, "validated": 0, "disproved": 0}
    mitigation_counts = {"unverified": 0, "verified": 0, "failed": 0}
    if findings_root.is_dir():
        for entry in sorted(findings_root.iterdir()):
            meta = _read_json(entry / "finding.json")
            if meta is None:
                continue
            hs = str(meta.get("human_status", "awaiting_human_reproduction"))
            ms = str(meta.get("mitigation_status", "unverified"))
            human_counts[hs] = human_counts.get(hs, 0) + 1
            mitigation_counts[ms] = mitigation_counts.get(ms, 0) + 1

    return {
        "schema_version": 1,
        "source_root": str(source.resolve()),
        "workspace": str(ws),
        "calibration": {
            "production_audit_unlocked": cal["production_audit_unlocked"],
            "calibrated_repos": cal["calibrated_repos"],
            "required_repos": cal["required_repos"],
            "solidity_docs_ready": docs_ready,
            "calibration_scope": cal["calibration_scope"],
            "model_id": cal["model_id"],
        },
        "stage1_preflight": {
            "present": preflight is not None,
            "status": preflight.get("status") if preflight else None,
            "toolchain": preflight.get("toolchain") if preflight else None,
        },
        "stage2_codegraph": {
            "db_present": (ws / ".forge-codegraph" / "graph" / "security.db").is_file(),
            "report_present": stage2 is not None,
            "finding_count": (stage2 or {}).get("summary", {}).get("finding_count"),
            "coverage_gap_count": (stage2 or {}).get("summary", {}).get("coverage_gap_count"),
        },
        "stage3_embedded": {
            "report_present": stage3 is not None,
            "hotspot_count": (stage3 or {}).get("summary", {}).get("hotspot_count"),
            "missed_by_codegraph_count": (stage3 or {})
            .get("summary", {})
            .get("missed_by_codegraph_count"),
        },
        "stage4_pass1": {
            "present": pass1 is not None,
            "model_id": pass1.get("model_id") if pass1 else None,
            "recorded_at_utc": pass1.get("recorded_at_utc") if pass1 else None,
        },
        "stage4_pass2_bundle": {
            "present": bundle is not None,
            "bundle_path": str(bundle_path) if bundle is not None else None,
        },
        "findings": {
            "total": sum(human_counts.values()),
            "by_human_status": human_counts,
            "by_mitigation_status": mitigation_counts,
        },
    }


def record_pass1_audit(
    workspace: Path,
    *,
    model_id: str,
    summary: str,
    candidates: list[dict[str, Any]] | None = None,
    notes: str = "",
) -> dict[str, object]:
    """Persist the independent Stage 4 Pass 1 LLM audit output."""
    if not model_id.strip() or not summary.strip():
        raise WorkflowError("model_id and summary must be non-blank")
    payload: dict[str, Any] = {
        "schema_version": 1,
        "recorded_at_utc": _utc_now(),
        "model_id": model_id.strip(),
        "summary": summary.strip(),
        "candidates": list(candidates or []),
        "notes": notes.strip(),
    }
    path = _workflow_dir(workspace) / "pass1-audit.json"
    digest = _write_json(path, payload)
    return {
        "path": str(path),
        "sha256": digest,
        "model_id": payload["model_id"],
        "candidate_count": len(payload["candidates"]),
    }


def build_pass2_synthesis_bundle(
    source: Path,
    workspace: Path,
    *,
    docs_dir: Path | None = None,
    allow_partial: bool = False,
) -> dict[str, object]:
    """Combine Stage 1, Stage 2, Stage 3, Pass 1, and Solidity PDF status for Pass 2 LLM review."""
    ws = workspace.resolve()
    preflight = _read_json(ws / ".forge-codegraph" / "preflight" / "latest.json")
    stage2 = _read_json(ws / ".forge-codegraph" / "reports" / "codegraph-findings-and-gaps.json")
    stage3 = _read_json(ws / ".forge-codegraph" / "reports" / "embedded-assessment.json")
    pass1 = _read_json(_workflow_dir(ws) / "pass1-audit.json")

    missing = [
        name
        for name, data in (
            ("stage2_codegraph_report", stage2),
            ("stage3_embedded_assessment", stage3),
            ("stage4_pass1_audit", pass1),
        )
        if data is None
    ]
    if missing and not allow_partial:
        raise WorkflowError(
            "cannot build Pass 2 synthesis bundle; missing required inputs: " + ", ".join(missing)
        )

    ddir = (docs_dir or (ws / "training" / "solidity-docs")).resolve()
    bundle: dict[str, Any] = {
        "schema_version": 1,
        "built_at_utc": _utc_now(),
        "source_root": str(source.resolve()),
        "workspace": str(ws),
        "complete": not missing,
        "missing_inputs": missing,
        "solidity_docs": solidity_docs_status(ddir),
        "stage1_preflight": preflight,
        "stage2_codegraph": stage2,
        "stage3_embedded": stage3,
        "stage4_pass1": pass1,
    }
    path = _workflow_dir(ws) / "pass2-synthesis-bundle.json"
    digest = _write_json(path, bundle)
    return {
        "bundle_path": str(path),
        "bundle_sha256": digest,
        "complete": bundle["complete"],
        "missing_inputs": missing,
    }


def register_finding(
    workspace: Path,
    *,
    finding_id: str,
    title: str,
    severity: str,
    contract: str,
    file_path: str,
    line: int,
    root_cause: str,
    impact: str,
    poc_filename: str,
    poc_code: str,
    mitigation_target_file: str,
    mitigation_code: str,
    model_id: str,
) -> dict[str, object]:
    """Register one Pass 2 finding with its PoC test and proposed mitigation patch."""
    fdir = _finding_dir(workspace, finding_id)
    sev = severity.strip().lower()
    if sev not in _ALLOWED_SEVERITIES:
        raise WorkflowError(f"unsupported severity {severity!r}")
    if not _SAFE_FILENAME_RE.fullmatch(poc_filename):
        raise WorkflowError(f"invalid poc_filename {poc_filename!r}")
    if line < 1:
        raise WorkflowError("line must be >= 1")
    rel_source = _safe_rel_path(file_path)
    rel_target = _safe_rel_path(mitigation_target_file)
    if not title.strip() or not poc_code.strip() or not mitigation_code.strip():
        raise WorkflowError("title, poc_code, and mitigation_code must be non-blank")

    poc_path = fdir / "poc" / poc_filename
    poc_path.parent.mkdir(parents=True, exist_ok=True)
    poc_path.write_text(poc_code, encoding="utf-8")

    ext = rel_target.suffix or ".sol"
    mit_path = fdir / "mitigation" / f"patched_file{ext}"
    mit_path.parent.mkdir(parents=True, exist_ok=True)
    mit_path.write_text(mitigation_code, encoding="utf-8")

    record: dict[str, Any] = {
        "schema_version": 1,
        "finding_id": finding_id,
        "title": title.strip(),
        "severity": sev,
        "contract": contract.strip(),
        "file_path": rel_source.as_posix(),
        "line": line,
        "root_cause": root_cause.strip(),
        "impact": impact.strip(),
        "model_id": model_id.strip(),
        "poc_filename": poc_filename,
        "poc_path": str(poc_path),
        "poc_sha256": _sha256_bytes(poc_code.encode("utf-8")),
        "mitigation_target_file": rel_target.as_posix(),
        "mitigation_path": str(mit_path),
        "mitigation_sha256": _sha256_bytes(mitigation_code.encode("utf-8")),
        "human_status": "awaiting_human_reproduction",
        "mitigation_status": "unverified",
        "created_at_utc": _utc_now(),
    }
    meta_path = fdir / "finding.json"
    _write_json(meta_path, record)
    return record


def _load_finding(workspace: Path, finding_id: str) -> tuple[Path, dict[str, Any]]:
    fdir = _finding_dir(workspace, finding_id)
    meta = _read_json(fdir / "finding.json")
    if meta is None:
        raise WorkflowError(f"finding {finding_id!r} not found")
    return fdir, meta


def run_finding_poc(
    source: Path,
    workspace: Path,
    finding_id: str,
    *,
    toolchain: str = "auto",
    timeout: float = 300.0,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, object]:
    """Execute one finding's PoC inside an isolated copy of source (never mutating source)."""
    src = source.resolve()
    fdir, meta = _load_finding(workspace, finding_id)
    try:
        selected = detect_toolchain(src, preferred=toolchain)
    except PreflightError as error:
        raise WorkflowError(str(error)) from error

    poc_path = Path(str(meta["poc_path"]))
    if not poc_path.is_file():
        raise WorkflowError(f"PoC file missing: {poc_path}")
    exec_fn = runner or _default_runner
    poc_rel = f"test/forge_poc/{meta['poc_filename']}"

    with tempfile.TemporaryDirectory(prefix="forge-poc-") as tmp:
        copy_root = Path(tmp) / "target"
        poc_rel_path = _safe_rel_path(poc_rel)
        _prepare_isolated_copy(src, copy_root, writable_rel_targets=(poc_rel_path,))
        dest = copy_root / poc_rel_path
        _assert_within_copy(copy_root, dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(poc_path, dest)
        cmd = _poc_command(selected, poc_rel)
        res = exec_fn(cmd, cwd=copy_root, timeout=timeout)

    receipt: dict[str, Any] = {
        "schema_version": 1,
        "finding_id": finding_id,
        "toolchain": selected.value,
        "command": cmd,
        "exit_code": res.returncode,
        "poc_passed": res.returncode == 0,
        "executed_at_utc": _utc_now(),
        "output_preview": ((res.stdout or "") + "\n" + (res.stderr or "")).strip()[:2000],
    }
    _write_json(fdir / "poc-receipt.json", receipt)
    return receipt


def verify_finding_mitigation(
    source: Path,
    workspace: Path,
    finding_id: str,
    *,
    toolchain: str = "auto",
    timeout: float = 300.0,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, object]:
    """Apply mitigation inside an isolated copy, re-run PoC + full protocol test suite."""
    src = source.resolve()
    fdir, meta = _load_finding(workspace, finding_id)
    try:
        selected = detect_toolchain(src, preferred=toolchain)
    except PreflightError as error:
        raise WorkflowError(str(error)) from error

    poc_path = Path(str(meta["poc_path"]))
    mit_path = Path(str(meta["mitigation_path"]))
    if not poc_path.is_file() or not mit_path.is_file():
        raise WorkflowError("PoC or mitigation file is missing")
    rel_target = _safe_rel_path(str(meta["mitigation_target_file"]))
    poc_rel = f"test/forge_poc/{meta['poc_filename']}"
    exec_fn = runner or _default_runner

    with tempfile.TemporaryDirectory(prefix="forge-mitigation-") as tmp:
        copy_root = Path(tmp) / "target"
        poc_rel_path = _safe_rel_path(poc_rel)
        _prepare_isolated_copy(src, copy_root, writable_rel_targets=(rel_target, poc_rel_path))
        target_dest = copy_root / rel_target
        _assert_within_copy(copy_root, target_dest)
        target_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(mit_path, target_dest)

        poc_dest = copy_root / poc_rel_path
        _assert_within_copy(copy_root, poc_dest)
        poc_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(poc_path, poc_dest)

        poc_cmd = _poc_command(selected, poc_rel)
        poc_res = exec_fn(poc_cmd, cwd=copy_root, timeout=timeout)
        poc_dest.unlink(missing_ok=True)

        suite_cmd = _full_test_command(selected)
        suite_res = exec_fn(suite_cmd, cwd=copy_root, timeout=timeout)

    # Exploit PoC should fail once mitigated, while the full protocol test suite passes.
    exploit_blocked = poc_res.returncode != 0
    suite_passed = suite_res.returncode == 0
    verified = exploit_blocked and suite_passed
    status = "verified" if verified else "failed"

    receipt: dict[str, Any] = {
        "schema_version": 1,
        "finding_id": finding_id,
        "toolchain": selected.value,
        "exploit_poc_command": poc_cmd,
        "exploit_poc_exit_code": poc_res.returncode,
        "exploit_blocked": exploit_blocked,
        "protocol_suite_command": suite_cmd,
        "protocol_suite_exit_code": suite_res.returncode,
        "protocol_suite_passed": suite_passed,
        "mitigation_status": status,
        "verified_at_utc": _utc_now(),
    }
    _write_json(fdir / "mitigation-receipt.json", receipt)
    meta["mitigation_status"] = status
    _write_json(fdir / "finding.json", meta)
    return receipt


def adjudicate_finding(
    workspace: Path,
    finding_id: str,
    *,
    operator: str,
    decision: str,
    rationale: str,
    mitigation_verified: bool | None = None,
) -> dict[str, object]:
    """Record the mandatory human operator verdict (validated or disproved)."""
    if decision not in {"validated", "disproved"}:
        raise WorkflowError("decision must be 'validated' or 'disproved'")
    if not operator.strip() or not rationale.strip():
        raise WorkflowError("operator and rationale must be non-blank")

    fdir, meta = _load_finding(workspace, finding_id)
    entry: dict[str, Any] = {
        "timestamp_utc": _utc_now(),
        "finding_id": finding_id,
        "operator": operator.strip(),
        "decision": decision,
        "rationale": rationale.strip(),
        "mitigation_verified": mitigation_verified,
    }
    meta["human_status"] = decision
    meta["adjudicated_by"] = entry["operator"]
    meta["adjudicated_at_utc"] = entry["timestamp_utc"]
    if mitigation_verified is not None:
        meta["mitigation_status"] = "verified" if mitigation_verified else "failed"
    _write_json(fdir / "finding.json", meta)

    ledger = _workflow_dir(workspace) / "adjudications.jsonl"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    with ledger.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry
