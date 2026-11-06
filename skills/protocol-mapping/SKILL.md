---
name: protocol-mapping
description: Use when an unfamiliar smart-contract system must be scoped and mapped before vulnerability analysis, especially when dependencies, roles, value flows, or deployment assumptions are not yet explicit.
compatibility: Forge security projects reviewing Solidity or EVM protocols
metadata:
  owner: forge
  version: "1.0.0"
---

# Protocol Mapping

## Overview

Apply the Map-First Gate: understand the complete in-scope system and its trust/value topology before judging isolated code.

## Required Output

Record, at minimum: exact commit and scope; compiler/build context; contracts and inheritance/dependencies; actors and privileges; assets/value flows; state-changing entry points; external calls/protocols; oracle/AMM/token assumptions; proxy/upgrade topology; chain/bridge/off-chain assumptions; invariants; tests/coverage; known issues; previous audits.

Use [the scoping checklist](references/scoping-checklist.md) for intake questions and [the Map-First Gate](references/map-first-gate.md) for the mapping procedure.

Generate a non-mutating first-pass Solidity inventory:

```bash
python skills/protocol-mapping/scripts/scope_inventory.py /path/to/target
```

## Decision Gate

Do not advance because "enough files were read." Advance only when you can trace:

- WHO can invoke or authorize sensitive behavior;
- HOW MUCH value/accounting can move;
- WHEN state is recorded relative to interactions;
- WHERE calls, assets, authority, and trust cross boundaries.

Unresolved topology is a coverage gap, not permission to infer safety.
