"""Real compiler integration coverage; missing local binaries are explicit skips."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.compiler_context import CompilerEvidenceState
from forge_codegraph.db import SecurityGraph
from forge_codegraph.domain import Relationship
from forge_codegraph.service import ForgeCodeGraph

VERSIONS = (
    "0.6.0",
    "0.6.12",
    "0.7.0",
    "0.7.6",
    "0.8.0",
    "0.8.13",
    "0.8.21",
    "0.8.24",
    "0.8.28",
    "0.8.36",
)


@pytest.mark.parametrize("version", VERSIONS)
def test_real_compiler_ingestion_and_analysis(tmp_path: Path, version: str) -> None:
    compiler = Path.home() / ".solc-select/artifacts" / f"solc-{version}" / f"solc-{version}"
    if not compiler.is_file():
        pytest.skip(f"install real compiler with solc-select install {version}")
    source = tmp_path / "repo"
    source.mkdir()
    (source / "Counter.sol").write_text(
        "pragma solidity >=0.6.0 <0.9.0;\n"
        'import "./IRemote.sol";\n'
        "contract Base {\n"
        "    uint public count;\n"
        "    modifier counted() { count = count + 1; _; }\n"
        "}\n"
        "contract Counter is Base {\n"
        "    mapping(address => uint) public credits;\n"
        "    IRemote public remote;\n"
        "    function add(uint amount) public counted { count = count + amount; }\n"
        "    function record(uint amount) public { _record(amount); remote.ping(); }\n"
        "    function _record(uint amount) internal { credits[msg.sender] = amount; }\n"
        "}\n"
    )
    (source / "IRemote.sol").write_text(
        "pragma solidity >=0.6.0 <0.9.0; interface IRemote { function ping() external; }"
    )
    for args in (
        ["init", "-b", "main"],
        ["add", "Counter.sol", "IRemote.sol"],
        [
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            "fixture",
        ],
    ):
        subprocess.run(["git", *args], cwd=source, check=True, capture_output=True)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    app = ForgeCodeGraph(source, workspace)
    ingestion = app.ingest_fresh(compiler=str(compiler))
    assert ingestion["compiler_version"] == version
    build_info = app.workspace / ".forge-codegraph/artifacts/build-info/fresh-build-info.json"
    bundle = CompilerArtifactAdapter(source, [build_info]).load()
    counter = next(contract for contract in bundle.contracts if contract.name == "Counter")
    context = counter.compiler_context
    assert context.compiler_version == version
    assert context.state == CompilerEvidenceState.VERIFIED
    assert context.features.overflow_reverts is (int(version.split(".")[1]) >= 8)
    assert context.features.unchecked_keyword is (int(version.split(".")[1]) >= 8)
    assert counter.compilation_unit_id
    assert counter.artifact_hash
    assert counter.storage_layout["storage"]
    assert {modifier.name for modifier in counter.modifiers} == {"counted"}

    app.analyze()
    graph = SecurityGraph(app.db_path)
    assert graph.scalar("SELECT COUNT(*) FROM analysis_runs WHERE status='completed'") == 2
    assert graph.scalar("SELECT COUNT(*) FROM analysis_runs WHERE status='failed'") == 0
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM security_edges e JOIN security_nodes n "
            "ON e.source_node_id=n.id WHERE e.relationship=? "
            "AND n.category='modifier'",
            (Relationship.MODIFIES_STATE.value,),
        )
        == 2
    )
    for relationship in (Relationship.INTERNAL_CALL, Relationship.EXTERNAL_CALL):
        assert (
            graph.scalar(
                "SELECT COUNT(*) FROM security_edges WHERE relationship=?",
                (relationship.value,),
            )
            == 1
        )
