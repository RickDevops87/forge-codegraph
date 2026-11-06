"""Real-compiler regressions for symbolic external receiver identity."""

from __future__ import annotations

import json
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers.common import fact_key, walk
from forge_codegraph.analyzers.external_call import analyze_external_calls
from forge_codegraph.db import SecurityGraph
from forge_codegraph.domain import Relationship, ValidationStatus
from forge_codegraph.service import ForgeCodeGraph

VERSIONS = ("0.6.0", "0.6.12", "0.7.0", "0.7.6", "0.8.0", "0.8.25", "0.8.36")

SOURCE = """
pragma solidity >=0.6.0 <0.9.0;
interface IPeer { function ping() external; }
contract Base {
    address public endpoint;
    IPeer public remote;
    address[] internal endpoints;
    uint160 internal encoded;
    struct Config { address endpoint; }
    Config internal config;
}
contract Client is Base {
    function direct() external { remote.ping(); }
    function castState() external { IPeer(endpoint).ping(); }
    function nestedCast() external { IPeer(address(remote)).ping(); }
    function payableCast() external { IPeer(payable(endpoint)).ping(); }
    function lowLevelCast() external { address(remote).call(""); }
    function parameter(address candidate) external { IPeer(candidate).ping(); }
    function shadow(address endpoint) external { IPeer(endpoint).ping(); }
    function localAlias() external { address candidate = endpoint; IPeer(candidate).ping(); }
    function indexedReceiver() external { IPeer(endpoints[0]).ping(); }
    function member() external { IPeer(config.endpoint).ping(); }
    function integerCast() external { IPeer(address(encoded)).ping(); }
    function computed() external { IPeer(pick(endpoint)).ping(); }
    function conditional(bool flag, address other) external {
        IPeer(flag ? endpoint : other).ping();
    }
    function pick(address candidate) internal pure returns (address) { return candidate; }
}
"""


@pytest.mark.parametrize("version", VERSIONS)
def test_state_receiver_casts_preserve_identity_and_dynamic_gaps(
    tmp_path: Path, version: str
) -> None:
    compiler = Path.home() / ".solc-select/artifacts" / f"solc-{version}" / f"solc-{version}"
    if not compiler.is_file():
        pytest.skip(f"install real compiler with solc-select install {version}")
    source = tmp_path / "repo"
    source.mkdir()
    source_text = SOURCE
    if version != "0.6.0":
        source_text = source_text.replace(
            "contract Client is Base {",
            "contract Client is Base { function nativeValue() external payable { "
            'address(remote).call{value: msg.value, gas: 10000}(""); }',
        )
    (source / "Client.sol").write_text(source_text)
    subprocess.run(["git", "init", "-b", "main"], cwd=source, check=True, capture_output=True)
    subprocess.run(["git", "add", "Client.sol"], cwd=source, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            "fixture",
        ],
        cwd=source,
        check=True,
        capture_output=True,
    )
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    app = ForgeCodeGraph(source, workspace)
    ingestion = app.ingest_fresh(compiler=str(compiler))
    artifact = workspace / ".forge-codegraph/artifacts/build-info/fresh-build-info.json"
    bundle = CompilerArtifactAdapter(source, [artifact]).load()
    client = next(c for c in bundle.contracts if c.name == "Client")
    functions = {f.ast_id: f.name for f in client.functions}
    states = {v.name: v.ast_id for v in client.variables}
    result = analyze_external_calls(client)
    facts = {functions[int(f.source_key.rsplit(":", 1)[1])]: f for f in result.relationships}
    resolved = {
        "direct": "remote",
        "castState": "endpoint",
        "nestedCast": "remote",
        "payableCast": "endpoint",
        "lowLevelCast": "remote",
    }
    if version != "0.6.0":
        resolved["nativeValue"] = "remote"
        assert facts["nativeValue"].metadata["native_value"] is True
        assert len(result.findings) == 1
        assert result.findings[0].validation_status == ValidationStatus.NEEDS_REVIEW
        assert result.findings[0].metadata["target"] == "remote"
    unresolved = {
        "parameter",
        "shadow",
        "localAlias",
        "indexedReceiver",
        "member",
        "integerCast",
        "computed",
        "conditional",
    }
    assert set(facts) == set(resolved) | unresolved
    for name, state in resolved.items():
        fact = facts[name]
        assert fact.target_key == fact_key(client, "external", state), name
        assert fact.unresolved_target is None
        assert fact.validation_status == ValidationStatus.UNREVIEWED
        assert fact.location.line is not None
        if name != "direct":
            assert fact.metadata["receiver_state_ast_id"] == states[state]
            assert fact.metadata["receiver_resolution"] == "state-variable-through-type-conversion"
    for name in unresolved:
        assert facts[name].target_key is None, name
        assert facts[name].validation_status == ValidationStatus.UNRESOLVED
        assert facts[name].unresolved_target
        assert any(f":{name}: unresolved " in gap for gap in result.gaps)

    # Incomplete compiler type evidence must not turn a cast into a guessed binding.
    incomplete = deepcopy(client)
    cast_function = next(f for f in incomplete.functions if f.name == "castState")
    conversion = next(n for n in walk(cast_function.ast) if n.get("kind") == "typeConversion")
    conversion.pop("typeDescriptions")
    incomplete_result = analyze_external_calls(incomplete)
    incomplete_fact = next(
        f
        for f in incomplete_result.relationships
        if f.source_key == fact_key(incomplete, "function", cast_function.ast_id)
    )
    assert incomplete_fact.target_key is None
    assert incomplete_fact.validation_status == ValidationStatus.UNRESOLVED

    analysis = app.analyze()
    graph = SecurityGraph(app.db_path)
    persisted = graph.query(
        "SELECT n.name,t.stable_key,e.compilation_unit_id,e.snapshot_id,ev.artifact_hash,"
        "e.metadata_json FROM security_edges e JOIN security_nodes n ON n.id=e.source_node_id "
        "LEFT JOIN security_nodes t ON t.id=e.target_node_id "
        "JOIN evidence ev ON ev.edge_id=e.id WHERE e.analysis_run_id=? AND e.relationship=?",
        (analysis["run_id"], Relationship.EXTERNAL_CALL.value),
    )
    assert len(persisted) == len(facts)
    for name, target, unit, snapshot, artifact_hash, metadata in persisted:
        assert target == facts[str(name)].target_key
        assert unit == client.compilation_unit_id
        assert snapshot == ingestion["snapshot_id"]
        assert artifact_hash == client.artifact_hash
        assert json.loads(str(metadata)) == facts[str(name)].metadata
    assert graph.scalar(
        "SELECT COUNT(*) FROM coverage_gaps WHERE analysis_run_id=? "
        "AND category='unresolved-security-edge'",
        (analysis["run_id"],),
    ) == len(unresolved)
