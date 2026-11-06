# Finding Proof Gates

A candidate is report-ready only when its claim can be independently reproduced or otherwise proven with concrete evidence.

## Required Evidence
- Stable finding ID and exact source location.
- Exact target commit and scope.
- Reachable exploit/precondition path through the mapped system.
- Counterevidence considered and documented.
- Proof appropriate to the claim: runnable PoC/fork test when execution is needed, or equally concrete non-execution evidence where the property is directly provable.
- Expected versus observed result.
- Impact demonstrated, not merely imagined.
- Likelihood supported by realistic attacker capabilities and preconditions.
- Reproduction command/environment and relevant artifacts.

## States
- Confirmed: proof supports the claim.
- Refuted: evidence disproves the hypothesized exploit/property.
- Unresolved: evidence is insufficient or contradictory.
- Skipped: proof cannot currently be performed for an explicit reason.

Static detector confidence or model confidence never substitutes for these states.
