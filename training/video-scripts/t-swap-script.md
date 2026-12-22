# Training Video Script 2 — T-Swap (CodeHawks Calibration)

**Target Audience:** Non-auditor protocol operators & security owners
**Target Output File:** `training/videos/t-swap-walkthrough.mp4`
**Estimated Length:** 5–7 minutes

## Scene 1 — What T-Swap Teaches (0:00–0:50)
- Explain why AMM math and token-behavior assumptions trip up naive scanners and uncalibrated AIs.

## Scene 2 — Stage 1: Auto-Detected Toolchain Gate (0:50–1:50)
- Show Stage 1 detecting `foundry.toml`, running compile + tests, and locking the commit hash.

## Scene 3 — Stage 2 & Stage 3: Mapping Value Flows & Weird ERC-20 Risks (1:50–3:45)
- Walk through `TSwapPool` state writers and external token transfers in the graph viewer.
- Run `embeddinggemma` to flag AMM invariant drift, fee accounting, and fee-on-transfer token
  assumptions across unflagged gaps.

## Scene 4 — Stage 4: Proving vs. Disproving Claims (3:45–6:15)
- Compare a real swap accounting bug (PoC runs and proves economic loss) against a false positive
  killed by slippage/balance checks elsewhere in the call flow.
- Show **Apply Mitigation (Isolated Copy)** + **Verify Fix**, then log T-Swap on the Calibration
  Scorecard.
