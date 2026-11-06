# Forge CodeGraph Architecture Boundaries

## Authoritative graph

Forge CodeGraph is a neutral, compiler-backed factual model of a codebase. Its
authoritative records are source identities, compiler or structural evidence,
deterministically derived relationships, explicit uncertainty, and run
provenance. A missing or unresolved fact remains a gap; it must never be
silently guessed.

The graph may store deterministic derived relationships when their derivation
kind and supporting evidence are retained. It does not store claims that code
is vulnerable, safe, malicious, or exploitable.

## Investigation systems

Red-team analysis, blue-team analysis, AI-assisted reasoning, detector
catalogues, reporting, and remediation workflows are systems *above* the
graph. They consume bounded graph queries and may produce hypotheses,
findings, explanations, or recommendations.

Those systems must not write speculative or judgemental records back into the
authoritative graph. If a conclusion needs to cite graph data, it cites the
specific graph snapshot, query contract, and evidence that supported it.

## Consequence

Graph correctness is measured by factuality, provenance, determinism, and
queryability. Investigation quality is measured separately by the quality and
verification of its conclusions. This keeps detector growth and adversarial
work optional extensions rather than prerequisites for a trustworthy graph.
