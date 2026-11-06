# Forge CodeGraph Security Engine Qualification — 2026-08-21

## Status

**Qualification phase: NOT YET CLEARED FOR LIVE BOUNTY CLAIMS.**

The compiler-context implementation and regression/benchmark infrastructure are
now in place. The detector corpus is still a qualification corpus; passing the
repository test suite is not the same as validating every security detector.

## Implemented controls

- Compiler context is attached to compiler-derived `ContractFact` instances.
- Exact compiler version is separated from source pragma constraints.
- Optimizer and EVM-target settings are preserved in the compiler context.
- Compiler evidence state supports verified, resolved, declared-only, ambiguous,
  and unknown states.
- Unknown and ambiguous compiler context produces a `semantic-context` gap.
- Findings carry compiler version and compiler evidence state metadata.
- The previous silent 0.8.x fallback in version-aware analyzers was removed.
- Audit Copilot benchmark cases are represented as positive/negative controls.
- Historical failure classification includes compiler-context failures.
- Qualification metrics distinguish false positives, false negatives, and
  unsupported cases.
- Promotion requires controls, compiler requirements, regressions, and clean
  metrics; detector count is not a qualification criterion.

## Verification

The focused compiler-context, version-aware analysis, benchmark-corpus,
historical-regression, and qualification-metric tests pass. The complete pytest
suite also passes, and repository Ruff and mypy checks are green.

## Remaining gate before bounty testing

1. Build/attach authoritative compiler metadata for the qualification fixtures
   that currently have source-only provenance.
2. Run each benchmark detector against its positive and negative controls.
3. Record detector-by-detector TP/FP/FN/unsupported and evidence completeness.
4. Reconstruct the actual historical Forge bounty misses where evidence permits;
   unresolved cases must remain explicitly unresolved.
5. Promote only detectors that pass their controls and regression requirements.
6. Then use the qualified engine against real smart-contract bounty targets,
   with runtime/PoC validation kept separate from static candidate generation.
