from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from forge_codegraph.workflow import (
    WorkflowError,
    adjudicate_finding,
    build_pass2_synthesis_bundle,
    record_pass1_audit,
    register_finding,
    run_finding_poc,
    verify_finding_mitigation,
    workflow_status,
)


def _proc(cmd: list[str], code: int, stdout: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, code, stdout=stdout, stderr="")


def test_workflow_end_to_end_isolated_poc_mitigation_and_adjudication(tmp_path: Path) -> None:
    src = tmp_path / "protocol"
    ws = tmp_path / "ws"
    (src / "src").mkdir(parents=True)
    ws.mkdir()
    (src / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
    original_vault = "contract Vault { uint256 public fee = 100; }\n"
    vault_path = src / "src" / "Vault.sol"
    vault_path.write_text(original_vault, encoding="utf-8")

    # Missing Stage 2/3/Pass 1 fails closed.
    with pytest.raises(WorkflowError, match="missing required inputs"):
        build_pass2_synthesis_bundle(src, ws)

    # Seed Stage 2 + Stage 3 reports + record Pass 1.
    reports = ws / ".forge-codegraph" / "reports"
    reports.mkdir(parents=True)
    (reports / "codegraph-findings-and-gaps.json").write_text(
        json.dumps({"summary": {"finding_count": 1, "coverage_gap_count": 2}}),
        encoding="utf-8",
    )
    (reports / "embedded-assessment.json").write_text(
        json.dumps({"summary": {"hotspot_count": 3, "missed_by_codegraph_count": 2}}),
        encoding="utf-8",
    )
    record_pass1_audit(
        ws,
        model_id="qwen4-35b-a3b-uncensored",
        summary="Independent first-pass review found potential fee overwrite.",
        candidates=[{"id": "P1-1", "location": "src/Vault.sol:1"}],
    )

    bundle = build_pass2_synthesis_bundle(src, ws)
    assert bundle["complete"] is True
    assert Path(str(bundle["bundle_path"])).is_file()

    # Register finding with PoC + mitigation.
    finding = register_finding(
        ws,
        finding_id="F-001",
        title="Fee overwrite on upgrade",
        severity="high",
        contract="Vault",
        file_path="src/Vault.sol",
        line=1,
        root_cause="Unaligned storage slot",
        impact="Fee jumps to 100%",
        poc_filename="poc_F001.t.sol",
        poc_code="contract PocF001 { function test_exploit() public {} }\n",
        mitigation_target_file="src/Vault.sol",
        mitigation_code="contract Vault { uint256 public reserved; uint256 public fee = 100; }\n",
        model_id="qwen4-35b-a3b-uncensored",
    )
    assert finding["human_status"] == "awaiting_human_reproduction"

    # Execute PoC in isolated copy (must NOT mutate source!).
    poc_calls: list[list[str]] = []

    def poc_runner(
        cmd: list[str], *, cwd: Path, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        del timeout
        assert cwd.resolve() != src.resolve()
        assert (cwd / "test" / "forge_poc" / "poc_F001.t.sol").is_file()
        poc_calls.append(cmd)
        return _proc(cmd, 0, stdout="[PASS] test_exploit()")

    poc_receipt = run_finding_poc(src, ws, "F-001", runner=poc_runner)
    assert poc_receipt["poc_passed"] is True
    assert vault_path.read_text(encoding="utf-8") == original_vault
    assert not (src / "test" / "forge_poc").exists()

    # Verify mitigation inside isolated copy: PoC fails (exit 1), full suite passes (exit 0).
    def mit_runner(
        cmd: list[str], *, cwd: Path, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        del timeout
        assert cwd.resolve() != src.resolve()
        assert "reserved" in (cwd / "src" / "Vault.sol").read_text(encoding="utf-8")
        if "--match-path" in cmd:
            return _proc(cmd, 1, stdout="[FAIL] exploit reverted")
        return _proc(cmd, 0, stdout="[PASS] protocol suite")

    mit_receipt = verify_finding_mitigation(src, ws, "F-001", runner=mit_runner)
    assert mit_receipt["exploit_blocked"] is True
    assert mit_receipt["protocol_suite_passed"] is True
    assert mit_receipt["mitigation_status"] == "verified"
    assert vault_path.read_text(encoding="utf-8") == original_vault

    # Human marks finding validated.
    adj = adjudicate_finding(
        ws,
        "F-001",
        operator="rick",
        decision="validated",
        rationale="Reproduced locally and confirmed mitigation blocks exploit.",
        mitigation_verified=True,
    )
    assert adj["decision"] == "validated"

    status = workflow_status(src, ws)
    assert status["stage2_codegraph"]["report_present"] is True  # type: ignore[index]
    assert status["stage3_embedded"]["missed_by_codegraph_count"] == 2  # type: ignore[index]
    assert status["stage4_pass1"]["present"] is True  # type: ignore[index]
    assert status["stage4_pass2_bundle"]["present"] is True  # type: ignore[index]
    assert status["findings"]["by_human_status"]["validated"] == 1  # type: ignore[index]
    assert status["findings"]["by_mitigation_status"]["verified"] == 1  # type: ignore[index]


def test_register_finding_blocks_path_traversal(tmp_path: Path) -> None:
    with pytest.raises(WorkflowError, match="invalid finding_id"):
        register_finding(
            tmp_path,
            finding_id="../escape",
            title="Bad",
            severity="low",
            contract="X",
            file_path="src/X.sol",
            line=1,
            root_cause="r",
            impact="i",
            poc_filename="p.t.sol",
            poc_code="c",
            mitigation_target_file="src/X.sol",
            mitigation_code="m",
            model_id="m",
        )
    with pytest.raises(WorkflowError, match="unsafe relative path"):
        register_finding(
            tmp_path,
            finding_id="F-002",
            title="Bad",
            severity="low",
            contract="X",
            file_path="src/X.sol",
            line=1,
            root_cause="r",
            impact="i",
            poc_filename="p.t.sol",
            poc_code="c",
            mitigation_target_file="../../etc/passwd",
            mitigation_code="m",
            model_id="m",
        )


def test_workflow_symlinks_heavy_dirs_and_blocks_symlink_write_escape(tmp_path: Path) -> None:
    src = tmp_path / "protocol"
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    (src / "src").mkdir(parents=True)
    (src / "lib" / "forge-std").mkdir(parents=True)
    (src / "node_modules" / "pkg").mkdir(parents=True)
    outside.mkdir()
    ws.mkdir()

    (src / "foundry.toml").write_text("[profile.default]\n", encoding="utf-8")
    (src / "src" / "Vault.sol").write_text("contract Vault {}\n", encoding="utf-8")
    (src / "lib" / "forge-std" / "Test.sol").write_text("contract Test {}\n", encoding="utf-8")
    (src / "node_modules" / "pkg" / "index.js").write_text("module.exports = {};\n", "utf-8")
    outside_secret = outside / "target.sol"
    outside_secret.write_text("ORIGINAL_OUTSIDE\n", encoding="utf-8")

    register_finding(
        ws,
        finding_id="F-SYM",
        title="Symlink test",
        severity="medium",
        contract="Vault",
        file_path="src/Vault.sol",
        line=1,
        root_cause="rc",
        impact="imp",
        poc_filename="poc_sym.t.sol",
        poc_code="contract Poc {}\n",
        mitigation_target_file="src/Vault.sol",
        mitigation_code="contract Vault { uint256 x; }\n",
        model_id="m",
    )

    def check_symlinks_runner(
        cmd: list[str], *, cwd: Path, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        del timeout
        assert (cwd / "lib").is_symlink()
        assert (cwd / "node_modules").is_symlink()
        assert (cwd / "lib").resolve() == (src / "lib").resolve()
        assert (cwd / "node_modules").resolve() == (src / "node_modules").resolve()
        return _proc(cmd, 0)

    receipt = run_finding_poc(src, ws, "F-SYM", runner=check_symlinks_runner)
    assert receipt["poc_passed"] is True
    assert not (src / "test" / "forge_poc").exists()

    # Replace src/Vault.sol with a symlink pointing outside the repo.
    (src / "src" / "Vault.sol").unlink()
    (src / "src" / "Vault.sol").symlink_to(outside_secret)

    with pytest.raises(WorkflowError, match="symlink"):
        verify_finding_mitigation(src, ws, "F-SYM", runner=check_symlinks_runner)
    assert outside_secret.read_text(encoding="utf-8") == "ORIGINAL_OUTSIDE\n"
