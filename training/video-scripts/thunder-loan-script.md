# Training Video Script 1 — Thunder Loan (CodeHawks Calibration)

**Target Audience:** Non-auditor protocol operators & security owners
**Target Output File:** `training/videos/thunder-loan-walkthrough.mp4`
**Estimated Length:** 6–8 minutes

## Scene 1 — Why Calibration Matters (0:00–1:00)
- Show the Onboarding Hub with the offline `docs.soliditylang.org` PDF badge and the 3 CodeHawks
  calibration cards.
- Explain in plain English: before letting an AI audit your live protocol, it proves it can map
  real multi-contract code, catch subtle accounting bugs, and avoid false alarms.

## Scene 2 — Stage 1: Foundry Build & Test Gate (1:00–2:15)
- Click **Run Build & Test** on Thunder Loan (`e8ce05f5530ca965165d41547b289604f873fdf6`).
- Show the baseline passing (`9 passed, 0 failed`). Explain: *if a project doesn't compile and
  pass its own tests, we stop right here — auditing dead code wastes time and creates wrong advice.*

## Scene 3 — Stage 2: CodeGraph Walkthrough & Coverage Gaps (2:15–3:45)
- Click **Run CodeGraph**. Highlight: 35 contracts mapped, 2,811 security edges, **68 explicit
  coverage gaps**, and **0 deterministic detector findings**.
- Key lesson: *Zero scanner alerts does NOT mean safe!* Zoom into the gaps around
  `ThunderLoan -> AssetToken` and the TSwap oracle.

## Scene 4 — Stage 3: `embeddinggemma` Hotspot Pass (3:45–4:45)
- Click **Instruct `embeddinggemma` to Proceed**.
- Show flash-loan deposit-as-repayment, UUPS upgrade storage collision, and spot-price oracle
  patterns lighting up right inside the uncovered gaps.

## Scene 5 — Stage 4: Dual-Pass LLM, PoCs & Human Validation (4:45–7:30)
- Walk through how Pass 1 + Stage 2 + Stage 3 combine into Pass 2:
  - Example A (Real Bug): **Deposit-as-repayment** and **UUPS storage collision** (`0.3%` -> `100%`
    fee) — click **Run PoC** to watch the exploit succeed in an isolated copy.
  - Example B (Counterevidence Trap): Show a tempting claim that gets killed when you trace the
    guard in the connected contract — mark it **`Disproved`**.
  - Apply the LLM's mitigation patch in the isolated copy and click **Verify Fix** (exploit fails,
    original 9 tests pass).
- Record Thunder Loan as calibrated on the AI Calibration Scorecard.
