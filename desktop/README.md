# Forge CodeGraph — Operator Workbench (Tauri v2)

Cross-platform native desktop GUI for non-auditor operators guiding the full
**Forge CodeGraph** workflow (Linux, macOS, and Windows) with zero terminal
required during an audit.

## Architecture

- **Frontend:** React 19 + TypeScript (`strict`) + Vite 6 + Vitest
- **Native Shell:** Tauri v2 (Rust) using strict argv-only `std::process::Command`
  calls (no shell interpolation) and native folder pickers (`tauri-plugin-dialog`)
- **Backend Sidecar:** Calls the existing `forge-codegraph --json` CLI contract in
  this resolution order:
  1. `FORGE_CODEGRAPH_BIN` environment variable (explicit override)
  2. Sibling bundled binary (`forge-codegraph` / `forge-codegraph.exe`)
  3. `forge-codegraph` on `PATH`
  4. `python3 -m forge_codegraph.cli` / `python -m forge_codegraph.cli`

## Guided Panels

0. **Calibration Hub:** offline Solidity PDF status, once-per-model 3-repo
   CodeHawks scorecard with time/token estimates (~50 min / ~335k tokens),
   embedded HTML5 training video player with script fallback.
1. **Stage 1 — Build & Test Gate:** Foundry/Hardhat auto-detect and sealed
   SHA-256 baseline receipt.
2. **Stage 2 — CodeGraph & Gaps:** `fresh-ingest --require-preflight`,
   `analyze` (passing identical `--scope-path` flags), `export-report`,
   filterable coverage gaps, and bounded read-only graph queries.
3. **Stage 3 — Embedded Model:** customer-selectable local Ollama model
   (`embeddinggemma` tested default), live-provider & SHA-256 digest verification
   badge, and deduplicated missed-risk hotspots (`Hits` column).
4. **Stage 4 — Dual-Pass & PoCs:** Pass 1 recorder, Pass 2 synthesis bundler,
   finding registration, isolated-copy PoC execution, isolated-copy mitigation
   verification, and mandatory human `validated` / `disproved` adjudication.

## Prerequisites (Cross-Platform)

- Node.js 20+ (22 LTS recommended) & npm
- Rust stable toolchain (`cargo`, `rustc`) + Tauri v2 OS prerequisites:
  - **Linux:** `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `librsvg2-dev`, `libssl-dev`, `pkg-config`
  - **macOS:** Xcode Command Line Tools
  - **Windows:** MSVC Build Tools + WebView2 Runtime

## Commands

```bash
cd desktop
npm install
npm run typecheck
npm test
npm run build
npm run tauri dev      # Launch live native desktop window
npm run tauri build    # Build OS-native release installer/binary
```

Opening `dist/` or running `npm run dev` in a regular browser automatically enters
**Browser Preview Mode**, seeded with real Phase C Thunder Loan qualification data.
