# Forge CodeGraph — Commercial Workflow & Operator GUI Specification

**Status:** Approved baseline (Phase A — Milestone 1)
**Scope:** Wraps the existing compiler-backed deterministic security graph, analyzers, SQLite
provenance, and AES-256-GCM encrypted transcripts inside the mandatory end-to-end workflow for
non-auditor operators and their AI assistants.

## Core Design Principle

The existing `forge-codegraph` graph builder, compiler adapter, analyzer suite, and encrypted
transcript engine remain the single authoritative core. Commercial readiness adds:

1. **Mandatory workflow gates** (never audit dead or unbuilt code),
2. **Pre-audit AI onboarding & calibration** (deep Solidity knowledge + counterevidence traps),
3. **Dual human + AI training** (plain-English operator docs, per-repo training videos, and
   workflow-wired AI skills), and
4. **A guided native desktop app** (Phase B: Tauri v2 + managed local Python sidecar).

---

## Pre-Audit Onboarding & Calibration Gate (Before Touching Customer Code)

1. **Offline Solidity Reference (`docs.soliditylang.org` PDF):**
   - Bundle/download the version-matched official Solidity documentation PDF from
     `https://docs.soliditylang.org/` (versions menu -> PDF).
   - Store under `training/solidity-docs/solidity-<version>.pdf` (tracked via SHA-256).
   - Provides accurate local reference for storage layout, C3 linearization, `delegatecall`/proxies,
     pre-0.8 vs. >=0.8 arithmetic, and ABI encoding.
2. **3 Pinned CodeHawks Calibration Codebases:**
   - **`thunder-loan`** (Cyfrin/CodeHawks Thunder Loan, commit
     `e8ce05f5530ca965165d41547b289604f873fdf6`, Solidity `0.8.20`, Foundry)
   - **`t-swap`** (Cyfrin/CodeHawks T-Swap, Solidity `0.8.20`, Foundry)
   - **`boss-bridge`** (Cyfrin/CodeHawks Boss Bridge, Solidity `0.8.20`, Foundry)
   - Before auditing their own protocol, each company's AI must work through these repos to learn
     developer intent, cross-contract flows, real vulnerabilities, **and** cross-contract
     counterevidence traps (where Contract A appears vulnerable until Contract B kills that
     assumption), producing a verifiable **AI Calibration Scorecard**.
   - Calibration is tracked **once per AI model/config** (via `--calibration-dir` and
     `--model-id`) and reused across customer repositories — not repeated per repo — with upfront
     time/token expectations (~50 minutes / ~335k tokens total across all 3 repos).
3. **Dual Human + AI Training Package:**
   - Per-repo human operator training videos (`training/videos/<slug>-walkthrough.mp4`) played
     directly inside the desktop app.
   - Plain-English operator handbook for non-auditors.
   - Updated `skills/` and unified AI driver playbook wired to the exact CLI stages.

---

## 4-Stage Audit Execution Pipeline

### Stage 1 — Mandatory Pre-Audit Build & Test Gate (`forge-codegraph preflight`)
- Auto-detects **Foundry** (`foundry.toml`) or **Hardhat** (`hardhat.config.{js,ts,cjs,mjs}`),
  with explicit `--toolchain foundry|hardhat` override when a repo ships both.
- Runs compile/build **and** the target protocol's test suite first.
- Fails closed on missing toolchain, build failure, test failure, or commit drift.
- Writes a SHA-256-sealed receipt to `<workspace>/.forge-codegraph/preflight/latest.json`
  (mode `0600`) bound to the source root and exact Git commit SHA.

### Stage 2 — Mandatory CodeGraph Snapshot, Graph, Gaps & Findings Export
- Runs `fresh-ingest --compiler <solc> --require-preflight` and `analyze` / `audit`.
- Builds the deterministic SQLite security graph in `<workspace>/.forge-codegraph/`, runs all
  10 analyzers (including 15 ported Web3 vulnerability detectors, `all-severities`), and preserves
  explicit coverage gaps.
- Exports structured JSON + Markdown via `forge-codegraph export-report`
  (`codegraph-findings-and-gaps.json` and `codegraph-report.md`).

### Stage 3 — Mandatory Embedded Model Assessment *(Phase A — Milestone 2)*
- Runs any **customer-selectable** local Ollama embedding model (`--model <model-id>` or
  `FORGE_CODEGRAPH_EMBEDDING_MODEL`, with `embeddinggemma` as Forge's tested default and setup
  included in Guided Onboarding) across every in-scope function, explicit coverage gap, and the
  indexed Solidity reference/vulnerability corpus to surface risks static detectors may have missed.
- Records the exact requested model ID, resolved model digest, live-provider flag, and embedded
  chunk count in the receipt (zero silent fallback to non-live embeddings).
- Outputs structured hotspot evidence for Stage 4 Pass 2 synthesis.

### Stage 4 — Dual-Pass LLM Audit, PoC, Mitigation & Human Validation *(Phase A — Milestone 2)*
- **Pass 1 (Parallel / Independent):** LLM performs an independent audit of the codebase while
  Stage 2 runs (transcripts AES-256-GCM encrypted locally).
- **Pass 2 (Combined Re-Audit):** LLM receives Pass 1 notes + Stage 2 CodeGraph report + Stage 3
  embedded assessment + Solidity reference context, re-audits the protocol, and outputs per
  finding:
  1. Documented finding (root cause, severity hypothesis, exact source spans),
  2. Runnable **Foundry or Hardhat PoC** test, and
  3. **Mitigation code implementation** (concrete patch).
- **Human Validation Gate:** Operator manually runs each PoC to mark each finding **`validated`**
  or **`disproved`**, optionally applies the mitigation in an isolated copy/branch, and re-runs
  both the exploit PoC and the full protocol test suite to verify the fix holds without
  regressions.

---

## Phase B — Native Desktop Operator GUI (Tauri v2)

Cross-platform native desktop binary (Linux, macOS, Windows) launching `forge-codegraph` as a
managed local JSON sidecar with zero terminal required for non-technical buyers:

1. **Onboarding & Calibration Hub:** Solidity PDF status, embedded HTML5 training video player
   per calibration repo, and live AI Calibration Scorecard gate.
2. **Stage 1 Panel:** Pick protocol folder -> auto-detected Foundry/Hardhat -> **Run Build & Test**.
3. **Stage 2 Panel:** **Run CodeGraph** -> interactive contract/function/edge walkthrough,
   findings table, and explicit coverage gaps.
4. **Stage 3 Panel:** **Select Embedding Model & Run Stage 3** (`embeddinggemma` default or customer choice) -> missed-risk hotspot view.
5. **Stage 4A Panel:** **Activate LLM First Audit** -> parallel progress & encrypted receipt.
6. **Stage 4B Panel:** **Gather All Evidence & Run Final LLM Review** -> consolidated dossier.
7. **Stage 4C Workbench:** Per-finding **Run PoC**, **Mark Validated / Disproved**, side-by-side
   **Mitigation Diff**, **Apply Mitigation (Isolated Copy)**, and **Verify Fix**.

*(Note: Packaging/sidecar bundling targets non-technical end users; final installer matrix is
validated during Phase B/C alongside a real cloud qualification run on Thunder Loan.)*
