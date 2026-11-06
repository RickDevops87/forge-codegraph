# Forge CodeGraph — Architecture Gaps

**Phase:** 0 (inspect only)  
**Inventory date:** 2026-08-26  
**Repository:** `/home/makitu/forge-codegraph`

Gaps are measured against the **frozen architecture** in the Engineering Handover & Execution Directive v1.0 (26 August 2026). This is an inventory, not a redesign proposal enacted in code.

---

## Gap severity legend

| Tag | Meaning |
|---|---|
| **BLOCKER** | Prevents a named phase gate |
| **PARTIAL** | Exists in reduced form |
| **DOC-DRIFT** | Docs/code disagree |
| **LEGACY** | Naming/path debt |
| **FUTURE** | Correctly deferred; still a gap vs final system |

---

## 1. Phase alignment matrix

| Directive phase | Intent | Current state | Gap tag |
|---|---|---|---|
| Phase 0 | Inventory | This deliverable | — |
| Phase 1 | Canonical identity | Module name done; package/CLI/workspace still `sol-*` | **LEGACY** / Phase 1 |
| Phase 2 | Fresh Solidity repo ingestion | Requires external CodeGraph DB + prebuilt build-info; producer missing | **BLOCKER** |
| Phase 3 | Solidity/EVM graph foundation (nodes/edges + provenance) | Security nodes from compiler AST + mirrored CodeGraph; incomplete node set; structural graph not first-party | **BLOCKER** / **PARTIAL** |
| Phase 4 | Execution/state/value/security relationships | Subset implemented (`reads_state`, `writes_state`, `guarded_by`, `requires_role`, `external_call`, `delegatecalls_to`) | **PARTIAL** |
| Phase 5 | Bounded graph query engine | Spec only in `docs/future-auditor-query-contract.md` | **BLOCKER** |
| Phase 6 | Complete audit model + coverage | Buckets + severities + gaps; no full category ledger / WHAT–QUALITY model | **PARTIAL** |
| Phase 7–8 | AI auditor loop | None | **FUTURE** |
| Phase 9 | Finding model (Observation→Validated) | Candidate findings with confidence/validation; weaker than specified structure | **PARTIAL** |
| Phase 10 | Coverage ledger | Run coverage + audit completeness helper only | **BLOCKER** (vs Phase 10) |
| Phase 11–13 | Red/Blue/correlation/validation | None | **FUTURE** |

---

## 2. Critical architectural mismatches

### 2.1 Graph authority vs enrichment architecture — **BLOCKER**

**Frozen principle:** The graph is deterministic and evidence-grounded; Forge produces an authoritative Solidity/EVM graph.

**Current reality:** Forge is an **enrichment sidecar** that *imports* structural facts from an upstream CodeGraph index and *enriches* with compiler AST analyzers. Upstream structural production is outside the repository and **unavailable** on this host.

**Implication:** Phase 2 cannot be satisfied by configuration alone. Fresh-ingestion capability must be designed and authorized; resurrecting deleted `/home/makitu/codegraph` automatically is forbidden by the directive.

### 2.2 No first-party Solidity ingestion — **BLOCKER** for Phase 2

Missing:

- Repository discovery (Foundry/`src`/`lib`/remappings)
- Compilation orchestration or controlled solc invocation
- First-party structural extraction for contracts/interfaces/libraries/imports/inheritance/calls (unless compiler AST alone is declared sufficient — **architectural decision; do not assume**)
- Negative-path suite for malformed Solidity, missing compiler, unresolved imports, etc.

Existing `CompilerArtifactAdapter` is a strong building block **after** artifacts exist; it is not ingestion.

### 2.3 Incomplete authoritative node set — **PARTIAL** vs Phase 3

Directive minimum nodes include Repository, File, Contract, Interface, Library, Function, Modifier, StateVariable, Struct, Enum, Event, Error, Parameter, ReturnValue.

Current security graph materializes a smaller set focused on contracts/functions/state/modifiers/roles/external targets/ABI selectors (plus reserved future categories). Struct/Enum/Event/Error/Parameter/ReturnValue as first-class authoritative nodes with CONTAINS/DECLARES semantics are not established as Phase 3 requires.

Mirrored CodeGraph nodes preserve upstream kinds but are **imported evidence**, not Forge-authored structural authority.

### 2.4 Incomplete relationship set & aspirational enums — **PARTIAL** vs Phase 3–4

**Emitted today:** `reads_state`, `writes_state`, `guarded_by`, `requires_role`, `external_call`, `delegatecalls_to`.

**Declared but not emitted:** `transfers_native`, `transfers_token`, `approves_spender`, `mints`, `burns`, `uses_oracle`, `upgrades_to`, `initializes`, `shares_storage_with`, `frontend_calls`, `signs_payload`, `reachable_from`.

**Directive Phase 3 structural relationships** (CONTAINS, IMPORTS, INHERITS, IMPLEMENTS, DECLARES, CALLS, READS, WRITES, USES, OVERRIDES, GUARDS) are not modeled as a first-party structural layer with those semantics.

**DOC-DRIFT:** README claims value-flow and upgrade edges; code does not emit `transfers_*` / `upgrades_to`.

### 2.5 No bounded query interface — **BLOCKER** for Phase 5 / AI readiness

No controlled API for callers/callees/state readers/writers/paths/value flows with result limits, cycle guards, or authorization boundaries. Internal SQL exists. Future query names are documentation only.

### 2.6 Audit model breadth — **PARTIAL** vs Phase 6

Present: WHO / HOW MUCH / WHEN (+ STRUCTURE bucket), severities, full-audit “all severities” policy, unimplemented-detector gaps.

Missing vs directive: explicit WHAT / HOW / WHY / WHAT IF / QUALITY categories; architecture/integration/gas/quality/robustness coverage as first-class audited dimensions; measurable “this part unaudited” ledger.

### 2.7 Finding / validation pipeline — **PARTIAL** vs Phases 9 & 13

Present: candidate findings with bucket, severity, confidence, validation_status, location, analyzer, metadata; never auto `manually-confirmed` / `runtime-confirmed`.

Missing: specified finding_id lifecycle (Observation → Hypothesis → Candidate → Validated Finding), structured attack path / preconditions / graph+source evidence packages, validation harness (Foundry/fuzz/symbolic) integration.

### 2.8 Discovery stream isolation — **FUTURE** / absent

Red Team, CodeGraph Auditor, Blue Team, correlation, and validation stages are not present. Current product is a single static pipeline.

### 2.9 AI must not invent graph facts — principle intact so far

No AI write path exists. Risk appears only after Phase 7 if boundaries are not enforced. Query bounding (Phase 5) is the prerequisite control surface.

---

## 3. Identity & packaging gaps — **LEGACY** (Phase 1)

| Surface | Gap |
|---|---|
| `pyproject.toml` name/script | still `sol-codegraph` |
| Workspace path | `.sol-codegraph/` not `.forge-codegraph/` |
| Docs/CLI prog | `sol-codegraph` |
| Dual egg-info | conflicting historical metadata |
| `.gitignore` | tracks `.sol-codegraph/`; no `.forge-codegraph/` |
| Stale pycache | `__version__` can disagree with source until cache refresh |

Module namespace `forge_codegraph` already matches canonical expectation.

---

## 4. Documentation drift — **DOC-DRIFT**

| Location | Drift |
|---|---|
| `docs/schema.md` | Claims schema v2; code is v4 + findings |
| README / DEVELOPMENT | Still “no vulnerability detection”; detectors exist |
| ARCHITECTURE | Upstream `/home/makitu/codegraph` referenced as local producer; path missing |
| coverage-and-limitations | Mostly accurate on analyzer limits; still `sol-codegraph coverage` naming |

---

## 5. Testing gaps vs directive standard

Existing suite is strong for **unit/integration of the enrichment MVP** and some negative cases (dirty git, schema mismatch, migration, unknown compiler context).

Missing relative to Phase 2–5 acceptance:

- Real multi-contract Foundry fixture protocol (interfaces, libraries, inheritance, events, errors, imports) → expected graph golden file
- Negative suite for fresh ingest failures
- Bounded query limit/cycle/explosion tests
- Real Solidity validation beyond single `Fixture.sol` + synthetic CodeGraph
- Regression corpus largely placeholder (1 unresolved historical case)

Green pytest ≠ Phase 2/3 complete.

---

## 6. What is sound enough to carry forward

Do **not** throw away:

1. Evidence / confidence / validation / coverage-gap discipline  
2. Snapshot + scope + run lifecycle + idempotent fact IDs  
3. Compiler artifact parsing and compiler-context gate  
4. Existing AST analyzers as seeds for Phase 4 relationships  
5. Security finding candidate separation from confirmed vulnerability  
6. Isolation of upstream SQL inside one adapter (even if upstream becomes optional)

---

## 7. Architectural concerns requiring Rick + Forge Primary AI (no unilateral change)

1. **Structural authority source:** After upstream CodeGraph deletion, is compiler AST (+ remappings/source walk) sufficient for Phase 3 authoritative structure, or is a first-party parser/indexer mandatory?
2. **Role of `CodeGraphAdapter`:** Compatibility import forever, temporary bridge, or delete after first-party ingestion?
3. **Detectors vs enrichment doctrine:** Security candidates already exist; reconcile with earlier “no vulnerability detection in enrichment layer” docs under the new full-audit mission.
4. **Schema docs vs code:** Schema v4 is live; documentation must catch up in a later authorized phase (not Phase 0 code change).
5. **Scope of Phase 2:** Must ingestion also run Foundry/solc, or only consume user-supplied build-info while producing structural graph itself?

These are **stop-and-report** items. Phase 0 does not decide them.

---

## 8. Recommended next phase (proposal only)

**Next phase proposed:** Phase 1 — Canonical Identity  

Establish `Forge CodeGraph` / `forge-codegraph` / `forge_codegraph` / `.forge-codegraph/` deliberately across package metadata, CLI, workspace paths, docs, and tests — without blind replace, without changing graph architecture, without implementing ingestion.

Phase 2 remains the first **architectural gate** after identity is clean.
