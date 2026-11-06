from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph


def test_compilation_units_preserve_per_build_settings_and_conflicts(
    target: Path, build_info: Path, tmp_path: Path
) -> None:
    second = tmp_path / "second-build.json"
    raw: dict[str, Any] = json.loads(build_info.read_text())
    raw["input"]["settings"]["optimizer"]["runs"] = 999
    raw["output"]["contracts"]["src/Fixture.sol"]["Fixture"]["abi"].append(
        {
            "type": "function",
            "name": "secondBuildOnly",
            "stateMutability": "view",
            "inputs": [],
            "outputs": [],
        }
    )
    second.write_text(json.dumps(raw, sort_keys=True))

    bundle = CompilerArtifactAdapter(target, [build_info, second]).load()

    assert len(bundle.compilation_units) == 2
    assert len({unit.id for unit in bundle.compilation_units}) == 2
    assert {unit.settings["optimizer"]["runs"] for unit in bundle.compilation_units} == {
        200,
        999,
    }
    assert any("conflicting compiler outputs" in gap for gap in bundle.coverage_gaps)


def test_abi_signatures_and_selectors_come_from_compiler_output(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)

    abi_row = graph.query(
        """
        SELECT name, metadata_json, compilation_unit_id
        FROM security_nodes
        WHERE category='ABI_function' AND name='setValue(uint256)'
        """
    )
    selector_row = graph.query(
        """
        SELECT name, metadata_json, compilation_unit_id
        FROM security_nodes
        WHERE category='function_selector' AND name='0x55241077'
        """
    )

    assert len(abi_row) == 1
    assert json.loads(abi_row[0][1])["selector_source"] == "solc-evm.methodIdentifiers"
    assert len(selector_row) == 1
    assert selector_row[0][2] == abi_row[0][2]
    assert graph.scalar("SELECT COUNT(*) FROM compilation_units") == 1


def test_overloaded_abi_functions_resolve_with_compiler_canonical_identity(
    target: Path, codegraph_db: Path, build_info: Path, tmp_path: Path
) -> None:
    overloaded = tmp_path / "overloaded.json"
    raw: dict[str, Any] = json.loads(build_info.read_text())
    contract_ast = next(
        node
        for node in raw["output"]["sources"]["src/Fixture.sol"]["ast"]["nodes"]
        if node.get("nodeType") == "ContractDefinition"
    )
    original = next(
        node
        for node in contract_ast["nodes"]
        if node.get("nodeType") == "FunctionDefinition" and node.get("name") == "setValue"
    )
    original["parameters"] = {
        "parameters": [
            {
                "id": 9001,
                "name": "next",
                "src": "650:7:0",
                "storageLocation": "default",
                "typeDescriptions": {"typeIdentifier": "t_uint256", "typeString": "uint256"},
                "typeName": {"nodeType": "ElementaryTypeName", "name": "uint256"},
            }
        ]
    }
    duplicate = copy.deepcopy(original)
    duplicate["id"] = 9999
    duplicate["parameters"]["parameters"][0].update(
        {
            "id": 9002,
            "name": "account",
            "typeDescriptions": {"typeIdentifier": "t_address", "typeString": "address"},
            "typeName": {"nodeType": "ElementaryTypeName", "name": "address"},
        }
    )
    contract_ast["nodes"].append(duplicate)
    artifact = raw["output"]["contracts"]["src/Fixture.sol"]["Fixture"]
    artifact["abi"].append(
        {
            "type": "function",
            "name": "setValue",
            "stateMutability": "nonpayable",
            "inputs": [{"name": "account", "type": "address"}],
            "outputs": [],
        }
    )
    artifact["evm"]["methodIdentifiers"]["setValue(address)"] = "6435c3e7"
    overloaded.write_text(json.dumps(raw, sort_keys=True))

    bundle = CompilerArtifactAdapter(target, [overloaded]).load()
    contract = next(item for item in bundle.contracts if item.name == "Fixture")
    identities = {
        function.canonical_signature: function.selector
        for function in contract.functions
        if function.name == "setValue"
    }
    assert identities == {
        "setValue(uint256)": "0x55241077",
        "setValue(address)": "0x6435c3e7",
    }

    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [overloaded])
    graph = SecurityGraph(app.db_path)
    rows = graph.query(
        """
        SELECT abi.name, crosswalk.match_method, crosswalk.confidence,
               crosswalk.validation_status, crosswalk.ambiguity_json, compiler.metadata_json
        FROM abi_compiler_crosswalk crosswalk
        JOIN security_nodes abi ON abi.id=crosswalk.abi_node_id
        LEFT JOIN security_nodes compiler ON compiler.id=crosswalk.compiler_function_node_id
        WHERE abi.name IN ('setValue(uint256)','setValue(address)')
        ORDER BY abi.name
        """
    )
    assert len(rows) == 2
    expected_selectors = {
        "setValue(uint256)": "0x55241077",
        "setValue(address)": "0x6435c3e7",
    }
    for signature, match_method, confidence, validation, ambiguity_json, metadata_json in rows:
        assert match_method == "compiler-canonical-signature"
        assert confidence == "high"
        assert validation == "unreviewed"
        assert json.loads(ambiguity_json) == []
        metadata = json.loads(metadata_json)
        assert metadata["canonical_signature"] == signature
        assert metadata["selector"] == expected_selectors[signature]
    assert (
        graph.scalar(
            "SELECT COUNT(*) FROM coverage_gaps WHERE category='ambiguous-abi-compiler-crosswalk'"
        )
        == 0
    )


def test_name_only_abi_compiler_fallback_requires_review(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    row = graph.query(
        """
        SELECT crosswalk.match_method, crosswalk.confidence,
               crosswalk.validation_status, crosswalk.ambiguity_json
        FROM abi_compiler_crosswalk crosswalk
        JOIN security_nodes abi ON abi.id=crosswalk.abi_node_id
        WHERE abi.name='setValue(uint256)'
        """
    )
    assert row == [("compiler-function-name", "medium", "needs-review", "[]")]


def test_multiple_builds_retain_per_edge_and_evidence_provenance(
    target: Path, codegraph_db: Path, build_info: Path, tmp_path: Path
) -> None:
    second = tmp_path / "second.json"
    raw: dict[str, Any] = json.loads(build_info.read_text())
    raw["input"]["settings"]["optimizer"]["runs"] = 321
    second.write_text(json.dumps(raw, sort_keys=True))
    expected_hashes = {
        unit.artifact_hash
        for unit in CompilerArtifactAdapter(target, [build_info, second]).load().compilation_units
    }

    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info, second])
    app.analyze()
    graph = SecurityGraph(app.db_path)

    assert graph.scalar("SELECT COUNT(DISTINCT compilation_unit_id) FROM security_edges") == 2
    assert graph.scalar("SELECT COUNT(DISTINCT compilation_unit_id) FROM security_findings") == 2
    assert {
        row[0]
        for row in graph.query(
            "SELECT DISTINCT artifact_hash FROM evidence WHERE artifact_hash IS NOT NULL"
        )
    } == expected_hashes


def test_semantic_state_edge_records_derivation_and_ast_evidence(
    target: Path, codegraph_db: Path, build_info: Path
) -> None:
    app = ForgeCodeGraph(target)
    app.ingest(codegraph_db, [build_info])
    app.analyze()

    row = SecurityGraph(app.db_path).query(
        """
        SELECT derivation_kind, evidence_node_ids_json FROM security_edges
        WHERE relationship='reads_state' LIMIT 1
        """
    )[0]

    assert row[0] == "semantic_derived"
    evidence_node_ids = json.loads(row[1])
    assert evidence_node_ids
    assert all(isinstance(node_id, int) for node_id in evidence_node_ids)
