from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from forge_codegraph.preflight import (
    PreflightError,
    Toolchain,
    detect_toolchain,
    run_preflight,
    verify_preflight_receipt,
)


def _ok(cmd: list[str], stdout: str = "ok") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")


def _fail(cmd: list[str], code: int = 1, stderr: str = "boom") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, code, stdout="", stderr=stderr)


def test_detect_toolchain_foundry_hardhat_and_override(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(PreflightError, match="no Foundry"):
        detect_toolchain(empty)

    foundry_repo = tmp_path / "foundry_repo"
    foundry_repo.mkdir()
    (foundry_repo / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
    assert detect_toolchain(foundry_repo) is Toolchain.FOUNDRY

    hardhat_repo = tmp_path / "hardhat_repo"
    hardhat_repo.mkdir()
    (hardhat_repo / "hardhat.config.ts").write_text("export default {};\n", encoding="utf-8")
    assert detect_toolchain(hardhat_repo) is Toolchain.HARDHAT

    both_repo = tmp_path / "both_repo"
    both_repo.mkdir()
    (both_repo / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
    (both_repo / "hardhat.config.js").write_text("module.exports = {};\n", encoding="utf-8")
    assert detect_toolchain(both_repo) is Toolchain.FOUNDRY
    assert detect_toolchain(both_repo, preferred="hardhat") is Toolchain.HARDHAT


def test_run_and_verify_preflight_foundry_pass(tmp_path: Path) -> None:
    src = tmp_path / "protocol"
    ws = tmp_path / "ws"
    src.mkdir()
    ws.mkdir()
    (src / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_runner(
        cmd: list[str], *, cwd: Path, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        assert cwd == src.resolve()
        assert timeout > 0
        calls.append(cmd)
        if "--version" in cmd:
            return _ok(cmd, stdout="forge 0.2.0\n")
        return _ok(cmd, stdout="passed")

    receipt = run_preflight(src, ws, runner=fake_runner)
    assert receipt["status"] == "passed"
    assert receipt["toolchain"] == "foundry"
    assert calls == [["forge", "--version"], ["forge", "build"], ["forge", "test"]]

    verified = verify_preflight_receipt(src, ws)
    assert verified["receipt_sha256"] == receipt["receipt_sha256"]

    # Tampering with receipt fails integrity verification.
    rpath = ws / ".forge-codegraph" / "preflight" / "latest.json"
    tampered = json.loads(rpath.read_text(encoding="utf-8"))
    tampered["status"] = "passed"
    tampered["toolchain_version"] = "tampered"
    rpath.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(PreflightError, match="integrity hash mismatch"):
        verify_preflight_receipt(src, ws)


def test_run_preflight_hardhat_and_fail_closed_on_test_failure(tmp_path: Path) -> None:
    src = tmp_path / "hh"
    ws = tmp_path / "ws"
    src.mkdir()
    ws.mkdir()
    (src / "hardhat.config.ts").write_text("export default {};\n", encoding="utf-8")
    calls: list[list[str]] = []

    def failing_tests(
        cmd: list[str], *, cwd: Path, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        del cwd, timeout
        calls.append(cmd)
        if cmd[-1] == "test":
            return _fail(cmd, code=1, stderr="1 failing")
        return _ok(cmd, stdout="2.22.0\n")

    with pytest.raises(PreflightError, match="tests failed"):
        run_preflight(src, ws, toolchain="hardhat", runner=failing_tests)
    assert calls[-1] == ["npx", "--no-install", "hardhat", "test"]

    with pytest.raises(PreflightError, match="has not passed"):
        verify_preflight_receipt(src, ws)
