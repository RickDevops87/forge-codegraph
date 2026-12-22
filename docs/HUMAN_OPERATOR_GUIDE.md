# Forge CodeGraph — Human Operator Guide (Non-Auditor Handbook)

This guide explains how to run a complete, defensible smart-contract security review using
**Forge CodeGraph** even if you are not a full-time Web3 security auditor.

## Golden Rule

**Tools and AI find evidence and draft tests — humans verify every finding.**
Never ship or fix code solely because an AI said a bug exists, and never assume a protocol is safe
just because a scanner reported zero findings.

---

## Before Auditing Your Own Protocol (Pre-Audit Onboarding)

1. **Install the offline Solidity documentation PDF:**
   - Visit `https://docs.soliditylang.org/`, open the versions menu (bottom right), and download the
     PDF matching your compiler version.
   - Save it under `training/solidity-docs/solidity-<version>.pdf`.
   - Why this matters: it gives your AI assistant accurate, compiler-level Solidity rules
     (storage layout, proxy upgrades, pre-0.8 vs. >=0.8 math, ABI encoding) before touching code.
2. **Watch the 3 short training videos & calibrate your AI on CodeHawks repos:**
   - **Thunder Loan** (`training/videos/thunder-loan-walkthrough.mp4`)
   - **T-Swap** (`training/videos/t-swap-walkthrough.mp4`)
   - **Boss Bridge** (`training/videos/boss-bridge-walkthrough.mp4`)
   - Each training run proves your AI can catch real bugs **and** reject false alarms when a second
     contract protects the first.
   - Only once all 3 repos and the Solidity PDF show **ready** on the Calibration Scorecard is a
     production audit unlocked.
   - Calibration runs **once per AI model/config** (about ~50 minutes / ~335k tokens total) and is
     reused across repositories when you pass the shared `--calibration-dir` and `--model-id`.

---

## Step-by-Step Audit Walkthrough (The 4 Stages)

### Stage 1 — Build, Compile & Test Your Codebase First (Mandatory)
- **Why:** Auditing code that doesn't compile or pass its own tests is auditing dead code.
- **What happens:** Forge auto-detects **Foundry** (`foundry.toml`) or **Hardhat**
  (`hardhat.config.*`), compiles the contracts, and runs the protocol's existing tests.
- **What to look for:** Green **`passed`** status bound to your exact Git commit. Stop and fix the
  build/test baseline if Stage 1 fails.

### Stage 2 — Build the Security Graph & Read Findings + Gaps
- **What happens:** Forge snapshots the verified code, compiles with pinned `solc`, maps every
  contract/function/state variable/external call into a local SQLite graph, runs all 10 static
  analyzers (15 Web3 detectors across every severity), and exports a plain-English report.
- **What to look for:**
  - **Candidate Findings:** items flagged by deterministic rules (always verify before acting).
  - **Explicit Coverage Gaps:** places where static analysis *could not* prove safety
    (for example, calls to external protocols or dynamic targets). Gaps are not "safe" — they tell
    you and your AI where to look hardest.

### Stage 3 — Run the Embedded Model (Customer-Selectable; `embeddinggemma` Default)
- **What happens:** Your chosen local Ollama embedding model (`--model <model-id>` or
  `FORGE_CODEGRAPH_EMBEDDING_MODEL`; Forge's tested default is `embeddinggemma`, and custom model
  setup is included in Guided Onboarding) compares every source section and every Stage 2 coverage
  gap against known Web3 vulnerability patterns. The report records the exact model name, resolved
  digest, live flag, and embedded chunk count.
- **What to look for:** Hotspots marked **`no (review)`** under "Flagged by CodeGraph?" — those
  are high-signal places the static rules may have missed.

### Stage 4 — Dual-Pass LLM Audit, PoCs, Mitigations & Your Final Sign-Off
1. **Pass 1 (Independent Audit):** Activate your LLM to audit the protocol independently while
   Stage 2 runs (transcripts are encrypted locally).
2. **Pass 2 (Combined Final Review):** Forge bundles Stage 1 + Stage 2 + Stage 3 + Pass 1 + the
   Solidity reference status and hands the full package to the LLM. For every real issue, the LLM
   produces:
   - a plain-English explanation of root cause and impact,
   - a runnable **Foundry or Hardhat Proof-of-Concept (PoC)** test, and
   - a concrete **mitigation code patch**.
3. **Your Manual Reproduction Check (Required):**
   - Run the PoC inside an **isolated temporary copy** (your real repo is never modified).
   - If the exploit reproduces, mark the finding **`validated`**.
   - If the exploit is impossible because of guards in another contract or invalid assumptions, mark
     it **`disproved`** with a short note explaining why.
4. **Verify Every Mitigation Patch:**
   - Apply the patch inside an isolated copy, **re-run the exploit PoC** (it must now be blocked),
     and **re-run the entire protocol test suite** (all existing tests must still pass).
   - Treat every fix like new code — review the diff before merging into your real branch.
