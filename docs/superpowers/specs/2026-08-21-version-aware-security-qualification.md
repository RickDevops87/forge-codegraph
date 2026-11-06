# Forge CodeGraph Version-Aware Security Qualification

## Goal

Make compiler context a first-class security-analysis input and turn historical Forge misses into permanent regression evidence before CodeGraph is used against live smart-contract bounty targets.

## Design

CodeGraph will resolve and preserve compiler provenance before security detectors run. The analysis model will distinguish declared pragma constraints from resolved compiler configuration and verified compiler provenance, and it will expose uncertainty instead of silently assuming modern Solidity semantics. Security detectors will consume a version-aware analysis context, while findings and coverage gaps retain the compiler context that justified the conclusion.

Audit Copilot remains the source of previously benchmarked detector hypotheses. Ported detectors are qualification candidates until they pass positive and negative controls. Historical bounty/review misses become regression fixtures with a root-cause classification, expected outcome, provenance, and reproducibility requirements.

## Compiler-context rules

1. Never equate a pragma such as `^0.8.0` with an exact compiler version.
2. Prefer verified build-info compiler output over source-only inference.
3. Preserve optimizer and EVM-target settings because compiler semantics and generated behavior can depend on them.
4. If compiler context required by a detector is unknown or ambiguous, the detector must emit an explicit coverage/semantic-context gap rather than inventing certainty.
5. A finding is never confirmed solely because an AI model is confident in it.

## Required evidence states

- `VERIFIED`: exact compiler/build context is established from authoritative build evidence.
- `RESOLVED`: project configuration resolves an exact compiler but deployed-build provenance is not independently verified.
- `DECLARED_ONLY`: only pragma constraints are known.
- `AMBIGUOUS`: multiple incompatible compiler contexts apply or source/build mappings conflict.
- `UNKNOWN`: compiler context cannot be established.

## Security qualification

The qualification corpus must cover WHO, HOW MUCH, and WHEN with both positive and negative controls. Detector metrics must record true positives, false positives, false negatives, unsupported cases, evidence completeness, reproducibility, and semantic-context failures.

## Historical failure loop

Each known miss is recorded as a fixture containing:

- source or imutable source reference
- compiler context
- original analysis/conclusion
- actual vulnerability outcome
- miss reason
- expected detector/evidence behavior
- regression test

## Promotion rule

A detector may move from ported qualification into the core detector layer only after its benchmark positive controls, negative controls, evidence requirements, compiler-context requirements, and regression tests pass. No detector-count metric is a qualification criterion by itself.