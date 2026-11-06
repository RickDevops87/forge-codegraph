from __future__ import annotations

from forge_codegraph.analyzers.ported import analyze_ported_detectors
from forge_codegraph.domain import ContractFact, FunctionFact, SourceLocation


def _contract(functions):
    location = SourceLocation("src/Vault.sol", 1, 0)
    return ContractFact(1, "Vault", "src/Vault.sol", location, tuple(functions), (), (), (), {})


def _fn(name, body, visibility="external"):
    return FunctionFact(
        hash(name) & 0x7FFFFFFF,
        name,
        "function",
        visibility,
        "nonpayable",
        SourceLocation("src/Vault.sol", 10, 0),
        (),
        {"nodeType": "FunctionDefinition", "body": body},
    )


def test_benchmarked_share_detectors_port_into_forge_findings():
    fn = _fn(
        "deposit",
        {
            "nodeType": "Block",
            "statements": [
                {"nodeType": "Identifier", "name": "totalAssets"},
                {"nodeType": "Identifier", "name": "totalShares"},
            ],
        },
    )
    ids = {f.metadata["detector_id"] for f in analyze_ported_detectors(_contract([fn])).findings}
    assert "share-manipulation" in ids
    assert "missing-min-shares" in ids


def test_benchmarked_external_call_detector_requires_state_change():
    safe = _fn(
        "withdraw",
        {
            "nodeType": "Block",
            "statements": [
                {
                    "nodeType": "FunctionCall",
                    "expression": {"nodeType": "MemberAccess", "memberName": "call"},
                }
            ],
        },
    )
    unsafe = _fn(
        "withdraw",
        {
            "nodeType": "Block",
            "statements": [
                {
                    "nodeType": "FunctionCall",
                    "expression": {"nodeType": "MemberAccess", "memberName": "call"},
                },
                {
                    "nodeType": "Assignment",
                    "leftHandSide": {"nodeType": "Identifier", "name": "totalAssets"},
                    "rightHandSide": {"nodeType": "Literal", "value": "0"},
                },
            ],
        },
    )
    safe_ids = {
        f.metadata["detector_id"] for f in analyze_ported_detectors(_contract([safe])).findings
    }
    unsafe_ids = {
        f.metadata["detector_id"] for f in analyze_ported_detectors(_contract([unsafe])).findings
    }
    assert "external-call-order" not in safe_ids
    assert "external-call-order" in unsafe_ids


def test_benchmarked_access_detector_targets_sensitive_control_plane():
    findings = analyze_ported_detectors(
        _contract([_fn("setOwner", {"nodeType": "Block", "statements": []})])
    ).findings
    assert any(f.metadata["detector_id"] == "missing-access-control" for f in findings)
