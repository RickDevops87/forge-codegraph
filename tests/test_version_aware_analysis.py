from __future__ import annotations

from forge_codegraph.analyzers.analysis import analyze_contract
from forge_codegraph.analyzers.buckets import Bucket
from forge_codegraph.compiler_context import CompilerContext, CompilerEvidenceState
from forge_codegraph.domain import ContractFact, FunctionFact, SourceLocation


def _contract(context=None):
    fn = FunctionFact(
        2,
        "send",
        "function",
        "external",
        "nonpayable",
        SourceLocation("src/Vault.sol", 4, 0),
        (),
        {"nodeType": "FunctionDefinition", "body": {"statements": []}},
    )
    return ContractFact(
        1,
        "Vault",
        "src/Vault.sol",
        SourceLocation("src/Vault.sol", 1, 0),
        (fn,),
        (),
        (),
        (),
        {},
        compiler_context=context,
    )


def test_unknown_compiler_context_is_explicit_analysis_gap():
    result = analyze_contract(_contract())

    assert any(g.startswith("semantic-context:") for g in result.gaps)
    assert not any("0.8.0" in f.version_note for f in result.findings)


def test_ambiguous_compiler_context_is_not_silently_resolved():
    context = CompilerContext(
        compiler_version="0.7.6,0.8.24",
        state=CompilerEvidenceState.AMBIGUOUS,
    )
    result = analyze_contract(_contract(context))

    assert any("ambiguous" in g for g in result.gaps)


def test_old_compiler_feature_gate_is_not_modern():
    context = CompilerContext.from_version("0.7.6")

    assert context.features.overflow_reverts is False
    assert context.features.unchecked_keyword is False


def test_version_context_is_preserved_on_findings():
    context = CompilerContext.from_version("0.7.6")
    fn = FunctionFact(
        3,
        "setOwner",
        "function",
        "external",
        "nonpayable",
        SourceLocation("src/Vault.sol", 8, 0),
        (),
        {"nodeType": "FunctionDefinition", "body": {"statements": []}},
    )
    contract = ContractFact(
        1,
        "Vault",
        "src/Vault.sol",
        SourceLocation("src/Vault.sol", 1, 0),
        (fn,),
        (),
        (),
        (),
        {},
        compiler_context=context,
    )
    result = analyze_contract(contract)
    finding = next(f for f in result.findings if f.bucket is Bucket.WHO)

    assert finding.metadata["compiler_version"] == "0.7.6"
    assert finding.metadata["compiler_state"] == "verified"
