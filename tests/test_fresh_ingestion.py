from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.db import SecurityGraph
from forge_codegraph.fresh import (
    CompilationError,
    MissingCompilerError,
    MissingDependencyError,
    UnresolvedImportError,
    UnsupportedCompilerVersionError,
    compile_repository,
    discover_repository,
)
from forge_codegraph.service import ForgeCodeGraph


def _copy_phase2_fixture(tmp_path: Path) -> Path:
    source = Path(__file__).parent / "fixtures" / "phase2_repo"
    target = tmp_path / "phase2_repo"
    shutil.copytree(source, target)
    subprocess.run(["git", "init", "-b", "main"], cwd=target, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "fixture@example.invalid"], cwd=target, check=True
    )
    subprocess.run(["git", "config", "user.name", "Fixture"], cwd=target, check=True)
    subprocess.run(["git", "add", "."], cwd=target, check=True)
    subprocess.run(["git", "commit", "-m", "fixture"], cwd=target, check=True, capture_output=True)
    return target


@pytest.fixture
def phase2_repo(tmp_path: Path) -> Path:
    return _copy_phase2_fixture(tmp_path)


def test_discovers_solidity_layout_and_remappings(phase2_repo: Path) -> None:
    repo = discover_repository(phase2_repo)

    assert repo.source_roots == ("src", "lib", "test", "script")
    assert repo.import_roots == ("src", "lib", "test", "script")
    assert repo.remappings == ("@lib/=lib/",)
    assert repo.source_files == (
        "lib/MathLib.sol",
        "script/DeployVault.sol",
        "src/BaseVault.sol",
        "src/IVault.sol",
        "src/Vault.sol",
        "test/VaultHarness.sol",
    )
    assert repo.compiler_version == "0.8.24"


def test_discovers_bootstrap_imports_without_declaration_semantics(phase2_repo: Path) -> None:
    repo = discover_repository(phase2_repo)

    assert not hasattr(repo, "declarations")
    assert ("src/Vault.sol", "@lib/MathLib.sol", "lib/MathLib.sol") in repo.imports
    assert ("src/Vault.sol", "./BaseVault.sol", "src/BaseVault.sol") in repo.imports


def test_compiles_fresh_repo_to_build_info(phase2_repo: Path, tmp_path: Path) -> None:
    repo = discover_repository(phase2_repo)
    build = compile_repository(repo, tmp_path / "build")
    bundle = CompilerArtifactAdapter(phase2_repo, [build.build_info_path]).load()

    assert build.compiler_version.startswith("0.8.")
    assert build.build_info_path.is_file()
    assert {contract.name for contract in bundle.contracts} >= {
        "IVault",
        "MathLib",
        "BaseVault",
        "Vault",
    }
    vault = next(contract for contract in bundle.contracts if contract.name == "Vault")
    assert vault.location.line is not None
    assert {function.name for function in vault.functions} >= {
        "deposit",
        "forwardDeposit",
        "_credit",
    }
    assert {modifier.name for modifier in vault.modifiers} >= {"onlyOwner"}
    assert {variable.name for variable in vault.variables} >= {"balances", "remote", "fee", "owner"}


def test_fresh_ingest_materializes_compiler_nodes_without_codegraph(phase2_repo: Path) -> None:
    result = ForgeCodeGraph(phase2_repo, phase2_repo).ingest_fresh()
    graph = SecurityGraph(phase2_repo / ".forge-codegraph" / "graph" / "security.db")

    assert result["codegraph_nodes_imported"] == 0
    assert result["contracts"] >= 4
    assert result["fresh_ingestion"] is True
    assert graph.scalar("SELECT COUNT(*) FROM codegraph_nodes") == 0
    assert graph.scalar("SELECT COUNT(*) FROM security_nodes WHERE category='contract'") >= 4
    assert graph.scalar("SELECT COUNT(*) FROM security_nodes WHERE category='function'") >= 8
    assert graph.scalar("SELECT COUNT(*) FROM compilation_units") == 1


def test_fresh_ingest_cli_dry_run_discovers_without_compiling(phase2_repo: Path) -> None:
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "forge_codegraph.cli",
            "--source",
            str(phase2_repo),
            "--workspace",
            str(phase2_repo),
            "--json",
            "fresh-ingest",
            "--dry-run",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    result = json.loads(completed.stdout)
    assert result["dry_run"] is True
    assert result["fresh_ingestion"] is True
    assert "src/Vault.sol" in result["source_files"]
    assert not (phase2_repo / ".forge-codegraph").exists()


def test_malformed_solidity_fails_with_evidence(phase2_repo: Path, tmp_path: Path) -> None:
    (phase2_repo / "src" / "Broken.sol").write_text("pragma solidity ^0.8.24; contract Broken {")

    with pytest.raises(CompilationError, match="solc reported errors") as exc:
        compile_repository(discover_repository(phase2_repo), tmp_path / "build")

    assert exc.value.evidence_path is not None
    assert exc.value.evidence_path.is_file()
    evidence = json.loads(exc.value.evidence_path.read_text())
    assert evidence["returncode"] == 0
    assert any(error.get("severity") == "error" for error in evidence["errors"])


def test_unsupported_solidity_version_fails_explicitly(phase2_repo: Path, tmp_path: Path) -> None:
    (phase2_repo / "src" / "Future.sol").write_text("pragma solidity ^0.9.0; contract Future {}")

    with pytest.raises(UnsupportedCompilerVersionError, match="unsupported Solidity pragma"):
        compile_repository(discover_repository(phase2_repo), tmp_path / "build")


def test_missing_compiler_fails_explicitly(phase2_repo: Path, tmp_path: Path) -> None:
    with pytest.raises(MissingCompilerError, match="compiler not found"):
        compile_repository(
            discover_repository(phase2_repo),
            tmp_path / "build",
            compiler="solc-not-present-for-phase2-test",
        )


def test_missing_dependency_fails_explicitly(phase2_repo: Path, tmp_path: Path) -> None:
    (phase2_repo / "remappings.txt").write_text("@missing/=lib/missing/\n")
    (phase2_repo / "src" / "NeedsDependency.sol").write_text(
        "\n".join(
            [
                "// SPDX-License-Identifier: MIT",
                "pragma solidity ^0.8.24;",
                'import {Missing} from "@missing/Missing.sol";',
                "contract NeedsDependency {}",
            ]
        )
    )

    with pytest.raises(MissingDependencyError, match="missing dependency"):
        compile_repository(discover_repository(phase2_repo), tmp_path / "build")


def test_unresolved_relative_import_fails_explicitly(phase2_repo: Path, tmp_path: Path) -> None:
    (phase2_repo / "src" / "NeedsLocal.sol").write_text(
        "\n".join(
            [
                "// SPDX-License-Identifier: MIT",
                "pragma solidity ^0.8.24;",
                'import {MissingLocal} from "./MissingLocal.sol";',
                "contract NeedsLocal {}",
            ]
        )
    )

    with pytest.raises(UnresolvedImportError, match="unresolved import"):
        compile_repository(discover_repository(phase2_repo), tmp_path / "build")


def test_duplicate_symbols_in_one_source_are_rejected_by_compiler(
    phase2_repo: Path, tmp_path: Path
) -> None:
    source = phase2_repo / "src" / "Vault.sol"
    source.write_text(source.read_text() + "\ncontract Vault {}\n")

    repo = discover_repository(phase2_repo)
    with pytest.raises(CompilationError, match="solc reported errors"):
        compile_repository(repo, tmp_path / "build")


def test_compiler_build_failure_records_evidence(phase2_repo: Path, tmp_path: Path) -> None:
    compiler = tmp_path / "failing-solc"
    compiler.write_text("#!/usr/bin/env bash\nprintf 'local compiler failure' >&2\nexit 42\n")
    compiler.chmod(0o755)

    with pytest.raises(CompilationError, match="compiler/build failure") as exc:
        compile_repository(
            discover_repository(phase2_repo),
            tmp_path / "build",
            compiler=str(compiler),
        )

    assert exc.value.evidence_path is not None
    assert exc.value.evidence_path.is_file()
    evidence = json.loads(exc.value.evidence_path.read_text())
    assert evidence["returncode"] == 42
    assert evidence["stderr"] == "local compiler failure"


def test_failed_fresh_ingest_preserves_failed_run(phase2_repo: Path) -> None:
    (phase2_repo / "src" / "Broken.sol").write_text("pragma solidity ^0.8.24; contract Broken {")
    app = ForgeCodeGraph(phase2_repo, phase2_repo)

    with pytest.raises(CompilationError):
        app.ingest_fresh()

    graph = SecurityGraph(app.db_path)
    assert graph.scalar("SELECT COUNT(*) FROM analysis_runs WHERE status='failed'") == 1
    assert graph.scalar("SELECT COUNT(*) FROM analysis_runs WHERE status='completed'") == 0
