# Training Video Script 3 — Boss Bridge (CodeHawks Calibration)

**Target Audience:** Non-auditor protocol operators & security owners
**Target Output File:** `training/videos/boss-bridge-walkthrough.mp4`
**Estimated Length:** 5–7 minutes

## Scene 1 — Trust Boundaries & Signatures (0:00–0:50)
- Introduce cross-chain bridge risks: signature replay, arbitrary external calls, and excessive
  vault approvals.

## Scene 2 — Stage 1 & Stage 2: Mapping External Calls (0:50–2:30)
- Run Stage 1 preflight, then inspect `external-calls` and `privileged-functions` in CodeGraph.
- Point out explicit gaps around arbitrary target + calldata parameters.

## Scene 3 — Stage 3: Embedded Hotspot Review (2:30–3:30)
- Run `embeddinggemma` and highlight `access-control-replay` and `arbitrary-external-call`
  hotspots flagged for Pass 2 review.

## Scene 4 — Stage 4: PoC, Mitigation & Final Sign-Off (3:30–6:00)
- Reproduce a signature-replay or arbitrary-call PoC in an isolated copy.
- Show how cross-contract validation checks kill false-positive claims on protected paths.
- Apply the mitigation patch, verify the exploit fails and protocol tests stay green, and complete
  the 3/3 **AI Calibration Scorecard** to unlock customer protocol audits.
