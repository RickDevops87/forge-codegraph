# Forge CodeGraph — AI Agent Driver Playbook

Follow this exact contract when driving `forge-codegraph` on behalf of a human operator.

## Non-Negotiable Rules

1. **Never audit dead/unbuilt code.** Stage 1 (`preflight`) must pass on the exact commit before
   ingesting or auditing.
2. **Never claim a bug is validated from static analysis, similarity scores, or LLM reasoning
   alone.** Validation requires a runnable PoC reproduced in an isolated copy plus explicit human
   adjudication (`validated` / `disproved`).
3. **Map cross-contract counterevidence before reporting.** If Contract A appears vulnerable,
   trace callers, modifiers, proxies, tokens, and external contracts (Contract B) that may kill
   the assumption.
4. **Never mutate the customer's source directory.** PoC execution and mitigation verification run
   strictly inside temporary isolated copies managed by `forge-codegraph workflow`.
5. **Ground Solidity semantics in the offline `docs.soliditylang.org` PDF** matching the target
   compiler version (pre-0.8 vs. >=0.8 math, storage layout, C3 inheritance, `delegatecall`, ABI).

## Pre-Audit Calibration Gate

Check readiness before touching customer code:

```bash
forge-codegraph --source <repo> --workspace <ws> --json calibrate status \
  --calibration-dir <shared-dir> --model-id <model>
```

Calibration is tracked **once per AI model/configuration** (~50 min / ~335k tokens total across
`thunder-loan`, `t-swap`, and `boss-bridge`) and reused across customer repositories.

If `production_audit_unlocked` is `false`:
1. Confirm the offline Solidity PDF exists via `calibrate solidity-docs --docs-dir <dir>`.
2. Complete all 3 CodeHawks calibration repos (`thunder-loan`, `t-swap`, `boss-bridge`) — mapping
   developer intent, real bugs, and cross-contract counterevidence traps — and record each result
   via `calibrate record --calibration-dir <shared-dir> --model-id <model> ...`.

## 4-Stage Execution Commands

### Stage 1 — Mandatory Build & Test Gate
```bash
forge-codegraph --source <repo> --workspace <ws> --json preflight --toolchain auto
```

### Stage 2 — CodeGraph Snapshot, Graph, Gaps & Export
If you pass `--scope-path <dir>` to `fresh-ingest`, pass the **exact same** `--scope-path` flag(s)
to `analyze` (otherwise `analyze` fails closed with `inputs changed`).
```bash
forge-codegraph --source <repo> --workspace <ws> --json fresh-ingest --compiler solc --require-preflight
forge-codegraph --source <repo> --workspace <ws> --json analyze
forge-codegraph --source <repo> --workspace <ws> --json export-report
```

### Stage 3 — Mandatory Embedded Model Hotspot Assessment
The embedding model is customer-selectable via `--model <model-id>` or
`FORGE_CODEGRAPH_EMBEDDING_MODEL` (`embeddinggemma` is the tested default; custom setup is included
in Guided Onboarding). Do not accept non-live fallback receipts — confirm `is_live_embedding: true`
and record the exact `resolved_model` digest and `chunks_embedded_count`.
```bash
forge-codegraph --source <repo> --workspace <ws> --json embedded-assess --model <model-id>
```

### Stage 4 — Dual-Pass Audit, Synthesis, PoC & Mitigation Verification
1. **Pass 1 (independent, parallel with Stage 2):** audit the codebase without seeing Stage 2/3
   outputs and persist:
   ```bash
   forge-codegraph --source <repo> --workspace <ws> --json workflow record-pass1 \
     --model-id <model> --summary-file pass1-summary.md --candidates-file pass1-candidates.json
   ```
2. **Pass 2 (combined re-audit):** assemble all evidence:
   ```bash
   forge-codegraph --source <repo> --workspace <ws> --json workflow build-pass2-bundle
   ```
   Read `pass2-synthesis-bundle.json`, re-audit every CodeGraph finding, coverage gap, Stage 3
   `missed_by_codegraph` hotspot, and Pass 1 hypothesis, and register each candidate with a
   runnable PoC and mitigation patch:
   ```bash
   forge-codegraph --source <repo> --workspace <ws> --json workflow register-finding \
     --finding-id F-001 --title "..." --severity high --contract Vault \
     --file-path src/Vault.sol --line 42 --root-cause "..." --impact "..." \
     --poc-file poc_F001.t.sol --mitigation-target-file src/Vault.sol \
     --mitigation-file Vault_patched.sol --model-id <model>
   ```
3. **Run PoC & Verify Mitigation (isolated copy):**
   ```bash
   forge-codegraph --source <repo> --workspace <ws> --json workflow run-poc --finding-id F-001
   forge-codegraph --source <repo> --workspace <ws> --json workflow verify-mitigation --finding-id F-001
   ```
4. **Hand off to human operator** for manual reproduction and final adjudication:
   ```bash
   forge-codegraph --source <repo> --workspace <ws> --json workflow adjudicate \
     --finding-id F-001 --operator <name> --decision validated --rationale "..."
   ```
