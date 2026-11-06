from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills"
EXPECTED_SKILLS = {
    "security-review",
    "protocol-mapping",
    "vulnerability-identification",
    "finding-verification",
    "security-reporting",
    "mitigation-review",
}
EXPECTED_SCRIPTS = {
    "security-review/scripts/validate_review_state.py",
    "protocol-mapping/scripts/scope_inventory.py",
    "vulnerability-identification/scripts/select_references.py",
    "finding-verification/scripts/validate_finding.py",
}


def _frontmatter(path: Path) -> dict[str, str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines and lines[0] == "---", f"{path} must start with YAML frontmatter"
    end = lines.index("---", 1)
    result: dict[str, str] = {}
    for line in lines[1:end]:
        if ":" not in line or line.startswith(" "):
            continue
        key, value = line.split(":", 1)
        result[key.strip()] = value.strip().strip('"').strip("'")
    return result


def _run(script: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SKILLS / script), *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def test_skill_discovery_metadata_is_complete_and_trigger_focused() -> None:
    assert SKILLS.is_dir(), "project-root skills/ directory is required"
    discovered = {p.name for p in SKILLS.iterdir() if (p / "SKILL.md").is_file()}
    assert discovered == EXPECTED_SKILLS

    for name in sorted(EXPECTED_SKILLS):
        metadata = _frontmatter(SKILLS / name / "SKILL.md")
        assert metadata["name"] == name
        description = metadata["description"]
        assert description.startswith("Use when")
        assert len(description) <= 500


def test_skill_markdown_relative_links_resolve() -> None:
    pattern = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
    for name in EXPECTED_SKILLS:
        skill = SKILLS / name / "SKILL.md"
        for target in pattern.findall(skill.read_text(encoding="utf-8")):
            if target.startswith(("http://", "https://", "#")):
                continue
            relative = target.split("#", 1)[0]
            assert (skill.parent / relative).exists(), f"broken link in {skill}: {target}"


def test_helper_scripts_have_working_help() -> None:
    for script in sorted(EXPECTED_SCRIPTS):
        result = _run(script, "--help")
        assert result.returncode == 0, result.stderr
        assert "usage:" in result.stdout.lower()


def test_scope_inventory_reports_solidity_context_without_mutation(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    contract = tmp_path / "src" / "Vault.sol"
    contract.write_text(
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.8.24;\n"
        "contract Vault {\n"
        "    uint256 public total;\n"
        "    function set(uint256 x) external { total = x; }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "foundry.toml").write_text("[profile.default]\nsrc = 'src'\n", encoding="utf-8")
    before = contract.read_bytes()

    result = _run("protocol-mapping/scripts/scope_inventory.py", str(tmp_path))

    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["solidity_file_count"] == 1
    assert payload["solidity_files"][0]["path"] == "src/Vault.sol"
    assert payload["solidity_files"][0]["pragmas"] == ["^0.8.24"]
    assert payload["solidity_files"][0]["nsloc"] >= 4
    assert "foundry.toml" in payload["config_paths"]
    assert contract.read_bytes() == before


def test_review_state_validator_requires_mapping_gate(tmp_path: Path) -> None:
    valid = {
        "repository": "example/protocol",
        "commit": "abc123",
        "scope": ["src/Vault.sol"],
        "compiler_context": {"solidity": "0.8.24"},
        "mapped_contracts": ["Vault"],
        "actors_roles": {"owner": ["upgrade"]},
        "external_dependencies": ["Chainlink ETH/USD"],
        "known_issues": [],
        "invariants": ["assets >= liabilities"],
    }
    path = tmp_path / "review.json"
    path.write_text(json.dumps(valid), encoding="utf-8")
    ok = _run("security-review/scripts/validate_review_state.py", str(path))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert json.loads(ok.stdout)["valid"] is True

    invalid = dict(valid)
    invalid["invariants"] = []
    path.write_text(json.dumps(invalid), encoding="utf-8")
    bad = _run("security-review/scripts/validate_review_state.py", str(path))
    assert bad.returncode == 1
    assert "invariants" in json.loads(bad.stdout)["missing"]


def test_context_selects_only_relevant_deep_references(tmp_path: Path) -> None:
    context = {
        "tokens": {"erc777": True, "fee_on_transfer": True},
        "external_oracles": True,
        "upgradeable": True,
        "signatures": False,
        "bridge": False,
        "amm": False,
        "governance": False,
    }
    path = tmp_path / "context.json"
    path.write_text(json.dumps(context), encoding="utf-8")

    result = _run("vulnerability-identification/scripts/select_references.py", str(path))

    assert result.returncode == 0, result.stderr
    selected = set(json.loads(result.stdout)["references"])
    assert "references/reentrancy-state-order-dos.md" in selected
    assert "references/token-integration.md" in selected
    assert "references/oracles-mev-governance.md" in selected
    assert "references/upgradeability-storage.md" in selected
    assert "references/signatures-bridges.md" not in selected


def test_finding_validator_blocks_unproven_report_ready_claims(tmp_path: Path) -> None:
    finding = {
        "finding_id": "FG-001",
        "source_location": "src/Vault.sol:42",
        "commit": "abc123",
        "scope": "src/Vault.sol",
        "hypothesis": "withdraw updates accounting after external transfer",
        "proof_status": "confirmed",
        "proof": {"command": "forge test --match-test test_reentrant", "result": "passed"},
        "expected_result": "attacker withdraws twice",
        "observed_result": "attacker balance increased twice before accounting update",
        "impact": "unauthorized asset loss",
        "likelihood": "reachable by any depositor",
        "counterevidence": "nonReentrant absent; state update occurs after call",
    }
    path = tmp_path / "finding.json"
    path.write_text(json.dumps(finding), encoding="utf-8")
    ok = _run("finding-verification/scripts/validate_finding.py", str(path))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert json.loads(ok.stdout)["report_ready"] is True

    finding["proof"] = {}
    path.write_text(json.dumps(finding), encoding="utf-8")
    bad = _run("finding-verification/scripts/validate_finding.py", str(path))
    assert bad.returncode == 1
    payload = json.loads(bad.stdout)
    assert payload["report_ready"] is False
    assert "proof" in payload["missing"]
