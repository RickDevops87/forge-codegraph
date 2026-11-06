from __future__ import annotations

from dataclasses import replace

from forge_codegraph.analyzers.buckets import Bucket, Severity
from forge_codegraph.audit import run_full_audit
from forge_codegraph.compiler_context import CompilerContext, CompilerEvidenceState
from forge_codegraph.domain import ContractFact, FunctionFact, SourceLocation


def _contract(*functions: dict[str, object]) -> ContractFact:
    return ContractFact(
        ast_id=1,
        name="AuditTarget",
        source_path="AuditTarget.sol",
        location=SourceLocation("AuditTarget.sol", 1, 1),
        functions=tuple(
            FunctionFact(
                ast_id=index,
                name=str(function["name"]),
                kind="function",
                visibility="external",
                mutability="nonpayable",
                location=SourceLocation("AuditTarget.sol", index + 1, 1),
                modifiers=(),
                ast=dict(function.get("ast", {})),
            )
            for index, function in enumerate(functions, start=2)
        ),
        variables=(),
        modifiers=(),
        abi=(),
        storage_layout={},
        compiler_context=CompilerContext(
            compiler_version="0.8.20",
            state=CompilerEvidenceState.VERIFIED,
        ),
    )


def test_full_audit_has_no_severity_filter():
    result = run_full_audit(
        [_contract({"name": "deposit", "ast": {"nodeType": "Block", "statements": []}})]
    )
    assert result.coverage.severity_policy == "all-severities"
    assert set(result.coverage.findings_by_severity) == {item.value for item in Severity}
    assert set(result.coverage.findings_by_bucket) == {item.value for item in Bucket}


def test_full_audit_preserves_compiler_context_gaps():
    result = run_full_audit([replace(_contract(), compiler_context=None)])
    assert not result.coverage.complete
    assert result.coverage.compiler_context_failures == 1
    assert any(gap.startswith("semantic-context:") for gap in result.gaps)
