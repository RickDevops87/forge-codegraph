# Forge Security Skills Layer Design

**Date:** 2026-09-02
**Status:** Implemented and locally validated
**Project:** forge-codegraph

## Purpose

Add a reusable, standards-compliant security-review skills layer to the root of
`forge-codegraph`. The skills package is agent-facing knowledge: instructions,
scripts, references, and assets that make an LLM or agent competent at specific
security-review tasks without loading the entire corpus into context.

The skills layer does not replace Forge doctrine, CodeGraph analyzers, source
review, or reproducible proof. It teaches agents how to use those capabilities
correctly and when to load deeper material.

## Hard Requirements

1. A skill is a reusable package of expert task knowledge: instructions plus
   optional deterministic scripts, references, and assets.
2. Every skill uses the standard `SKILL.md` package format with YAML frontmatter.
3. Skills are discoverable from the consuming project root under `skills/`.
4. Agents use progressive disclosure:
   - discover metadata first;
   - load the full `SKILL.md` only when its trigger applies;
   - load referenced resources/scripts only when required by the active task.
5. Skill descriptions are discovery triggers, not workflow summaries.
6. Directory names are lowercase hyphenated names and match `name` metadata.
7. Skills must be reusable across Forge projects; CodeGraph is the first consumer.
8. Deterministic gates that can be enforced by scripts should be scripts, not
   prose-only rules.
9. No skill may weaken CodeGraph's existing security model or represent static
   candidates as confirmed vulnerabilities.
10. Finding confirmation still requires exact scope/commit review, source review,
    counterevidence, and reproducible safe proof.

## Project Layout

```text
forge-codegraph/
├── skills/
│   ├── security-review/
│   │   ├── SKILL.md
│   │   ├── references/
│   │   ├── scripts/
│   │   └── assets/
│   ├── protocol-mapping/
│   │   ├── SKILL.md
│   │   ├── references/
│   │   └── scripts/
│   ├── vulnerability-identification/
│   │   ├── SKILL.md
│   │   ├── references/
│   │   └── scripts/
│   ├── finding-verification/
│   │   ├── SKILL.md
│   │   ├── references/
│   │   └── scripts/
│   ├── security-reporting/
│   │   ├── SKILL.md
│   │   └── assets/
│   └── mitigation-review/
│       ├── SKILL.md
│       └── references/
└── ...existing CodeGraph project...
```

## Skill Responsibilities

### security-review

Orchestrates an end-to-end protocol security review. It owns phase transitions,
completion gates, and progressive loading of the specialist skills.

Lifecycle:

```text
Determine scope / nSLOC / complexity
        ↓
Initial Review
  Scoping + Mapping
        ↓
  Reconnaissance
        ↓
  Vulnerability Identification
        ↓
  Verification / PoC
        ↓
  Initial Report
        ↓
Protocol Fixes
        ↓
Mitigation Review
  Reconnaissance
        ↓
  Retesting
        ↓
  Final Report
```

The skill must state that an audit is a security-review process, not a guarantee
that code is bug-free.

### protocol-mapping

Implements the Map-First Gate. It establishes enough context to reason about the
whole in-scope system before judging isolated lines.

Required mapping data includes:

- repository and exact commit;
- in-scope and out-of-scope contracts;
- nSLOC and complexity indicators;
- Solidity/compiler/build context;
- contract/dependency/inheritance topology;
- actors, roles, privileges, and trust assumptions;
- assets and value flows;
- state-changing entry points;
- external calls and external protocols;
- oracles and AMMs;
- token standards and token-behaviour assumptions;
- upgradeability/proxy topology;
- chain/multichain/bridge assumptions;
- off-chain actors such as keepers;
- invariants;
- test/coverage state;
- known issues and previous audits.

### vulnerability-identification

Teaches hunting methods and bug-family reasoning. It must use context-driven
activation rather than blindly loading every attack family.

Primary method families:

- manual source review;
- static analysis;
- stateless fuzzing;
- stateful fuzzing and invariant testing;
- differential testing;
- mutation testing;
- local/fork execution where authorized;
- symbolic execution/formal verification where useful;
- historical-case comparison;
- Forge WHO / HOW MUCH / WHEN / WHERE reasoning.

Bug-family references include:

- access control and privilege escalation;
- secrets/private-data assumptions;
- reentrancy and callback reentrancy;
- DoS and liveness failures;
- randomness;
- arithmetic, rounding, precision, and accounting;
- ETH handling;
- token integration: ERC20 quirks, ERC777 callbacks, fee-on-transfer, rebasing,
  blacklists/pauses, unusual return values;
- protocol invariant violations;
- upgradeability, initializer, storage-layout, delegatecall, and upgrade authority;
- oracle/price manipulation and flash-loan-assisted manipulation;
- signatures, nonce/domain/chain binding, replay, bridge message validation;
- approvals and minting authority;
- EVM/opcode/assembly/low-level-call compatibility;
- MEV, frontrunning, sandwichability, and slippage;
- governance and flash-loan voting;
- compiler-version-specific semantics and historical compiler hazards.

Context activation examples:

```text
ERC777 accepted        -> callback/reentrancy checks
fee-on-transfer token  -> accounting/balance-delta checks
rebasing token         -> share/balance invariant checks
external oracle        -> freshness/manipulation/dependency checks
upgradeable system     -> initializer/storage-layout/admin/upgrade checks
signature flow         -> nonce/domain/chain/replay checks
bridge/multichain      -> message/replay/domain/opcode/finality checks
AMM                    -> invariant/slippage/MEV checks
governance             -> voting-power/flash-loan/upgrade-governance checks
```

### finding-verification

Converts a candidate into a proven, refuted, unresolved, or skipped result. It
must preserve CodeGraph's rule that evidence is not automatically a finding.

Required gates:

1. exact finding identity and source location;
2. exact target commit/scope;
3. reachability/exploit preconditions;
4. counterevidence review;
5. safe reproducible PoC when proof requires execution;
6. expected versus observed result;
7. impact demonstration;
8. severity only after impact and likelihood are supported;
9. mitigation tested where a fix is proposed.

No PoC/proof path means the candidate remains unconfirmed unless the class is
provable by other concrete evidence.

### security-reporting

Produces initial and final security-review reports. Initial reports separate
confirmed vulnerability findings from informational/non-critical and gas/code
quality observations.

Finding structure:

```text
Title: root cause + impact
Description
Impact
Proof of Concept / concrete evidence
Recommended Mitigation
```

Critical/High/Medium/Low severity uses supported impact and likelihood.
Informational/non-critical and gas-efficiency observations are not represented
as exploitable vulnerabilities.

### mitigation-review

Reviews protocol fixes against the original findings. It does not simply trust
that a patch exists.

For each original finding, determine:

- fixed;
- partially fixed;
- unresolved;
- regression introduced;
- new issue introduced by mitigation.

The final report focuses on mitigation status and evidence from retesting.

## Progressive Disclosure Contract

Level 1 — Discovery:

- Agent inspects `skills/*/SKILL.md` frontmatter only.
- `description` starts with `Use when...` and contains triggering conditions.
- The description must not summarize the workflow.

Level 2 — Skill instructions:

- Agent loads the selected skill's `SKILL.md`.
- `SKILL.md` contains the minimum operational workflow and decision gates.

Level 3 — Deep resources:

- Agent loads a referenced bug-family note, script, template, or other asset only
  when the active context requires it.

The package must avoid forcing all vulnerability references into every review.

## Executable Helpers

Initial deterministic helpers:

### `protocol-mapping/scripts/scope_inventory.py`

Given a project root, emits a JSON inventory of Solidity files, basic nSLOC,
pragma declarations, and obvious test/config paths without modifying the target.

### `security-review/scripts/validate_review_state.py`

Validates a JSON review-state document before advancing phases. At minimum it
checks that scope, commit, compiler context, mapped contracts, actors/roles,
external dependencies, known issues, and invariants are recorded before the
vulnerability-identification phase.

### `vulnerability-identification/scripts/select_references.py`

Given a JSON protocol-context document, selects the minimal relevant bug-family
reference files for the active review. It implements context-driven progressive
disclosure without claiming that unselected families are impossible.

### `finding-verification/scripts/validate_finding.py`

Validates that a candidate record contains finding identity, source location,
scope/commit, hypothesis, proof status, impact, and observed evidence before it
can be represented as confirmed/report-ready.

These scripts are validation helpers. They do not execute exploits, submit
reports, contact external services, or mutate target source.

## CodeGraph Security Boundary

The skills layer is agent-facing and must respect `SECURITY-MODEL.md`:

- CodeGraph graph evidence remains observation/candidate material.
- Static severity is not confirmation.
- Skills may direct an authorized operator/agent to perform safe external proof,
  but do not add exploit execution to CodeGraph's core engine.
- No skill may write target source, wallet material, secrets, or external systems.
- Exact provenance and evidence gaps remain visible.
- Full company audits preserve all severities and coverage gaps.

## Source Material

The first version incorporates techniques from the local Cyfrin security/audit
training corpus plus established Forge doctrine. Source material is transformed
into operational guidance; the package must not simply copy course prose.

Core imported concepts include:

- three-phase security-review lifecycle;
- scoping, reconnaissance, vulnerability identification, reporting;
- mitigation retesting;
- Tincho-style context-first/manual review;
- static analysis;
- fuzzing/stateful fuzzing/invariants;
- differential and mutation testing;
- formal/symbolic techniques;
- access, reentrancy, randomness, arithmetic, token, oracle, proxy, signature,
  bridge, MEV, and governance bug families;
- reproducible PoC and tested mitigation expectations.

## Validation Requirements

Before the package is considered usable:

1. Every skill directory has a valid root `SKILL.md`.
2. Every `name` matches its directory.
3. Every description begins with `Use when` and is trigger-focused.
4. Relative links in every `SKILL.md` resolve.
5. Referenced scripts exist and are executable with `--help` or documented input.
6. Validator scripts have tests covering valid and invalid states.
7. The package can be discovered by enumerating only skill frontmatter.
8. A discovery test proves unrelated skills can be ignored without loading their
   full body.
9. No generated file modifies or weakens CodeGraph engine behavior.
10. Existing CodeGraph tests remain unaffected by the skills-only addition.

## Non-Goals

- Replacing CodeGraph analyzers with LLM instructions.
- Turning CodeGraph into an exploit runner.
- Treating scanner/model output as reportable truth.
- Encoding bounty-platform-specific rules into generic skills.
- Loading the whole vulnerability corpus for every target.
- Copying the experimental audit harness into Forge tooling.
