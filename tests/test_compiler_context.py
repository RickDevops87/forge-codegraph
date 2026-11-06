from __future__ import annotations

from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.compiler_context import CompilerContext, CompilerEvidenceState


def test_verified_build_info_is_distinct_from_pragma_range(target, build_info):
    bundle = CompilerArtifactAdapter(target, [build_info]).load()
    context = CompilerContext.from_bundle(bundle, target)

    assert context.state is CompilerEvidenceState.VERIFIED
    assert context.compiler_version == "0.8.24"
    assert context.pragma_constraints["src/Fixture.sol"] == "^0.8.24"


def test_old_compiler_does_not_inherit_checked_arithmetic():
    context = CompilerContext.from_version("0.7.6")

    assert context.features.overflow_reverts is False
    assert context.features.unchecked_keyword is False


def test_modern_compiler_features_are_version_gated():
    context = CompilerContext.from_version("0.8.24")

    assert context.features.overflow_reverts is True
    assert context.features.custom_errors is True
    assert context.features.transient_storage is True
    assert context.features.eof_format is False
