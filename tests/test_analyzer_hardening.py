from __future__ import annotations

from pathlib import Path

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers.callback import analyze_callbacks
from forge_codegraph.analyzers.common import fact_key, source_location, walk
from forge_codegraph.analyzers.external_call import analyze_external_calls
from forge_codegraph.analyzers.state_access import analyze_state_access
from forge_codegraph.analyzers.structural import StructuralAnalyzer
from forge_codegraph.domain import (
    ContractFact,
    FunctionFact,
    ModifierFact,
    SourceLocation,
    StateVariableFact,
)


def _src(source: bytes, expression: bytes) -> str:
    offset = source.index(expression)
    return f"{offset}:{len(expression)}:0"


def test_structural_core_entity_keys_match_analyzer_fact_keys(
    target: Path, build_info: Path
) -> None:
    """Structural core nodes share the compiler-fact stable-key contract."""
    bundle = CompilerArtifactAdapter(target, [build_info]).load()
    contract = next(item for item in bundle.contracts if item.name == "Fixture")
    function = next(item for item in contract.functions if item.name == "setValue")
    variable = next(item for item in contract.variables if item.name == "value")
    modifier = next(item for item in contract.modifiers if item.name == "onlyOwner")
    graph = StructuralAnalyzer(bundle, repository_name=target.name).analyze()

    def node_key(ast_id: int) -> str:
        return next(
            node.stable_key for node in graph.nodes if node.metadata.get("ast_id") == ast_id
        )

    assert {
        "contract": node_key(contract.ast_id),
        "function": node_key(function.ast_id),
        "state": node_key(variable.ast_id),
        "modifier": node_key(modifier.ast_id),
    } == {
        "contract": fact_key(contract, "contract", contract.ast_id),
        "function": fact_key(contract, "function", function.ast_id),
        "state": fact_key(contract, "state", variable.ast_id),
        "modifier": fact_key(contract, "modifier", modifier.ast_id),
    }
    node_keys = {node.stable_key for node in graph.nodes}
    assert all(
        edge.source_key in node_keys and edge.target_key in node_keys for edge in graph.edges
    )


def test_callback_analyzer_uses_compiler_call_semantics() -> None:
    """Only compiler-classified external calls can create CALLBACK facts."""
    location = SourceLocation("src/Callbacks.sol", 1, 0)
    continuation = {
        "nodeType": "ExpressionStatement",
        "expression": {"nodeType": "Assignment", "operator": "="},
    }

    def function(ast_id: int, name: str, expression: dict) -> FunctionFact:
        return FunctionFact(
            ast_id,
            name,
            "function",
            "external",
            "nonpayable",
            location,
            (),
            {
                "nodeType": "FunctionDefinition",
                "body": {
                    "statements": [
                        {"nodeType": "ExpressionStatement", "expression": expression},
                        continuation,
                    ]
                },
            },
        )

    require_then_write = function(
        1,
        "requireThenWrite",
        {
            "nodeType": "FunctionCall",
            "expression": {
                "nodeType": "Identifier",
                "name": "require",
                "typeDescriptions": {
                    "typeIdentifier": "t_function_require_pure$_t_bool_$returns$__$",
                    "typeString": "function (bool) pure",
                },
            },
            "arguments": [],
        },
    )
    internal_then_write = function(
        2,
        "internalThenWrite",
        {
            "nodeType": "FunctionCall",
            "expression": {
                "nodeType": "Identifier",
                "name": "helper",
                "typeDescriptions": {
                    "typeIdentifier": "t_function_internal_nonpayable$__$returns$__$",
                    "typeString": "function () internal",
                },
            },
            "arguments": [],
        },
    )
    external_then_write = function(
        3,
        "externalThenWrite",
        {
            "nodeType": "FunctionCall",
            "expression": {
                "nodeType": "MemberAccess",
                "memberName": "ping",
                "typeDescriptions": {
                    "typeIdentifier": "t_function_external_nonpayable$__$returns$__$",
                    "typeString": "function () external",
                },
            },
            "arguments": [],
        },
    )
    low_level_then_write = function(
        4,
        "lowLevelThenWrite",
        {
            "nodeType": "FunctionCall",
            "expression": {
                "nodeType": "MemberAccess",
                "memberName": "call",
                "typeDescriptions": {
                    "typeIdentifier": (
                        "t_function_barecall_payable$_t_bytes_memory_ptr_$returns$_t_bool_"
                        "$_t_bytes_memory_ptr_$"
                    ),
                    "typeString": "function (bytes memory) payable returns (bool,bytes memory)",
                },
            },
            "arguments": [],
        },
    )
    contract = ContractFact(
        5,
        "Callbacks",
        "src/Callbacks.sol",
        location,
        (require_then_write, internal_then_write, external_then_write, low_level_then_write),
        (),
        (),
        (),
        {},
    )

    facts = analyze_callbacks(contract).relationships

    assert {fact.source_key.rsplit(":", 1)[-1] for fact in facts} == {"3", "4"}


def test_state_analyzer_covers_unary_delete_and_modifier_effect_locations() -> None:
    source = b"""contract Counter {
uint counter;
function update() external {
counter++;
delete counter;
}
modifier bump() {
counter += 1;
_;
}
}
"""
    location = SourceLocation("src/Counter.sol", 1, 0)
    counter = StateVariableFact(1, "counter", "internal", location)
    increment = {
        "nodeType": "UnaryOperation",
        "operator": "++",
        "src": _src(source, b"counter++"),
        "subExpression": {
            "nodeType": "Identifier",
            "referencedDeclaration": 1,
            "src": _src(source, b"counter++").split(":", 1)[0] + ":7:0",
        },
    }
    delete = {
        "nodeType": "UnaryOperation",
        "operator": "delete",
        "src": _src(source, b"delete counter"),
        "subExpression": {
            "nodeType": "Identifier",
            "referencedDeclaration": 1,
            "src": f"{source.index(b'counter', source.index(b'delete'))}:7:0",
        },
    }
    modifier_assignment = {
        "nodeType": "Assignment",
        "operator": "+=",
        "src": _src(source, b"counter += 1"),
        "leftHandSide": {
            "nodeType": "Identifier",
            "referencedDeclaration": 1,
            "src": f"{source.index(b'counter', source.index(b'modifier'))}:7:0",
        },
        "rightHandSide": {"nodeType": "Literal", "value": "1"},
    }
    function = FunctionFact(
        2,
        "update",
        "function",
        "external",
        "nonpayable",
        location,
        (),
        {"nodeType": "FunctionDefinition", "body": {"statements": [increment, delete]}},
    )
    modifier = ModifierFact(
        3,
        "bump",
        location,
        {"nodeType": "ModifierDefinition", "body": {"statements": [modifier_assignment]}},
    )
    contract = ContractFact(
        4,
        "Counter",
        "src/Counter.sol",
        location,
        (function,),
        (counter,),
        (modifier,),
        (),
        {},
        source_bytes=source,
    )

    facts = analyze_state_access(contract).relationships
    writes = [fact for fact in facts if fact.relationship.value == "writes_state"]

    assert {fact.location.line for fact in writes} == {4, 5, 8}
    assert any(":modifier:3" in fact.source_key for fact in writes)
    assert {fact.metadata["operator"] for fact in writes} == {"++", "delete", "+="}


def test_external_call_evidence_uses_call_operation_location(
    target: Path, build_info: Path
) -> None:
    contract = CompilerArtifactAdapter(target, [build_info]).load().contracts[0]
    function = next(item for item in contract.functions if item.name == "sendNative")
    call = next(
        node
        for node in walk(function.ast.get("body"))
        if node.get("nodeType") == "FunctionCall"
        and isinstance(node.get("expression"), dict)
        and (node["expression"].get("nodeType") == "FunctionCallOptions")
    )
    member = call["expression"]["expression"]
    expected = source_location(contract, member, function.location)
    analysis = analyze_external_calls(contract)
    facts, _gaps = analysis.relationships, analysis.gaps
    actual = next(fact for fact in facts if fact.metadata["method"] == "call")

    assert actual.location == expected
    assert actual.location.offset != function.location.offset
