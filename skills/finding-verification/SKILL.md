---
name: finding-verification
description: Use when a security candidate must be proven, refuted, or kept unresolved before severity assignment, reporting, bounty submission, or mitigation advice.
compatibility: Forge security projects requiring evidence-backed findings
metadata:
  owner: forge
  version: "1.0.0"
---

# Finding Verification

## Overview

Evidence is not a finding. Convert a candidate into a defensible result by verifying identity, scope, reachability, counterevidence, proof, impact, and reproducibility.

## Verification Gate

For each candidate:

1. Pin finding identity, exact source location, target commit, and scope.
2. State exploit preconditions and trace a reachable path through the mapped system.
3. Search for counterevidence: guards, upstream/downstream checks, invariants, trusted-role assumptions, deployment constraints, or impossible state.
4. Build the smallest safe proof appropriate to the claim. Use a local test/fork when execution is required.
5. Record expected and observed results plus exact reproduction command/environment.
6. Demonstrate impact before assigning severity; support likelihood from reachability and realistic preconditions.
7. Test mitigation advice where feasible.

Read [proof gates](references/proof-gates.md) when deciding whether evidence is sufficient.

Validate a finding record before representing it as report-ready:

```bash
python skills/finding-verification/scripts/validate_finding.py finding.json
```

A failed validator means the record is not report-ready; it does not mean the candidate is false.
