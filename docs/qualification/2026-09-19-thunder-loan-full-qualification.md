# Thunder Loan Full Qualification

**Date:** 2026-09-19
**Target:** historical Cyfrin / CodeHawks Thunder Loan practice repository
**Target commit:** `e8ce05f5530ca965165d41547b289604f873fdf6`
**Compiler:** Solidity `0.8.20`

## Purpose

Exercise Forge CodeGraph as an audit-support system against a deliberately vulnerable
historical target using compiler-backed mapping, explicit coverage gaps, blind
investigation/review, and local executable proofs.

This qualification does not treat model output, graph heuristics, historical labels,
or static-analysis warnings as validation. A security behavior is called validated
only where a local runnable proof establishes it.

## Clean baseline

A disposable copy of the historical target passed its original Foundry suite:

- 9 passed
- 0 failed
- 0 skipped

The recovered source repository itself was not modified.

## Deterministic CodeGraph lane

Fresh compiler-backed ingestion and analysis completed successfully:

- schema: v11
- compiler: solc 0.8.20
- contracts: 35
- structural nodes: 8,366
- compiler-backed relationships: 295
- ingestion gaps: 0
- analysis relationships written: 2,516
- final security edges/evidence: 2,811
- explicit analysis coverage gaps: 68
- deterministic findings written: 0
- reproducible/fresh: true
- snapshot: `snapshot_d858061597e12d0f978dd0e1`
- scope: `scope_0b0e95d768f0b10491b27574`

The zero-finding result is not interpreted as a security conclusion. The graph
retained unresolved cross-contract semantics as explicit gaps, especially around
`ThunderLoan -> AssetToken`, token balance/transfer calls, and the TSwap oracle.

## Blind investigator / reviewer lane

A source-only blind investigator reviewed the eight scoped Solidity files without
web access, answer keys, or git history. It produced six bounded items, F-01 through
F-06, and explicitly rejected several tempting false positives.

The independent source-only reviewer did not promote any item to validated. It
accepted the six items only as hypotheses pending execution, rejected the same weak
bypass claims, and surfaced one additional conditional fee-on-transfer-token
hypothesis that remains unproven and policy-dependent.

Blind worker artifact hashes:

- investigator: `1e58d4d53a2e50a5d183b1ab00822ff5831be57cddb63934745682dbb7a2e6b1`
- reviewer: `693532ae2aa14753cc0b75bf8c44cad8f9747ca96876078f42598d063eb9940a`

## Runnable proof lane

Seven executable proof cases were run successfully.

1. **Deposit-as-repayment path — validated.** During a flash-loan callback the
   receiver can deposit the borrowed amount plus fee. The vault's ending-balance
   check passes while the receiver retains newly minted redeemable shares.
2. **Deposit-created unbacked yield — validated.** The original deposit path
   credits a calculated fee to the exchange rate without collecting that fee. A
   later depositor can deposit and immediately redeem more underlying than supplied
   when other backing is present.
3. **Fee compounding accounting deficit — validated.** Repeated correctly repaid
   loans on the upgraded implementation cause aggregate share claims to exceed
   backing because the exchange-rate update compounds the existing rate.
4. **Funded-token delisting lockout — behavior validated.** Delisting deletes the
   mapping required by redemption; relisting creates a distinct AssetToken while
   the old shares and backing remain in the old AssetToken.

5. **Upgrade storage collision — validated.** A real UUPS proxy upgrade shifts
   storage interpretation so the old `s_feePrecision = 1e18` becomes the upgraded
   `s_flashLoanFee`, changing the demonstrated fee from 0.3% to 100%.
6. **TSwap spot-price fee manipulation — validated.** Using the recovered real
   TSwap pool implementation, an attacker can manipulate reserves, obtain a much
   lower ThunderLoan fee, complete the flash loan, and unwind the manipulation.
7. **Cross-decimal fee inconsistency — validated.** Economically equivalent
   18-decimal and 6-decimal pool configurations produced normalized 1-token fees
   differing by about 101.3x.

Current qualification proof suite: 6 passed / 0 failed / 0 skipped.
Fresh storage-collision proof: 1 passed / 0 failed / 0 skipped.

Proof source hashes:

- general ThunderLoan proofs: `5ffe37e216a4a7b3122658de409aa0b18046630a0b29ba1f518b5d16073538b2`
- TSwap oracle proof: `6d6e2de56bdde968d42dd6c22b37bd472e8902a29dd761f290fd510f4cbf869c`
- decimal precision proof: `5449b29a51b89c2071ecc249aab1186f57f6409819b82bf4442630515d89a731`
- storage collision proof: `0fa476a024ea9c56a6f493a3e6f9ab7b6b91382d64516f2e82c76668c1923250`

## Oracle economics

With a 100-token / 100-WETH TSwap pool and a 100,000-token ThunderLoan:

- spot quote before manipulation: ~0.987158 WETH
- spot quote after a 100-token manipulation swap: ~0.248386 WETH
- normal fee: ~296.147410 tokens
- manipulated fee: ~74.515869 tokens
- fee saving: ~221.631541 tokens
- manipulation round-trip loss: ~0.300450 token
- fee saving / manipulation loss: ~737.7x

The price-manipulation proof uses the recovered companion TSwap implementation,
not a test oracle with an attacker-controlled price setter.

## Historical contest comparison

After the blind review and proof work, the result was compared with the official
historical CodeHawks result set. The contest records four unique High, three Medium,
and three Low findings.

The blind investigator fully surfaced three of the four High behavior classes:
deposit-as-repayment, deposit/exchange-rate inflation, and upgrade storage collision.
It also surfaced the weak TSwap oracle and funded-token delisting behavior.

The fourth High class, cross-decimal fee precision, was only partially hinted at in
the blind oracle/fee discussion and was not isolated as its own candidate. It is
therefore recorded as partial blind recall, not a full hit. A separate executable
proof was added only after that comparison exposed the missing distinction.

The separately proven fee-compounding accounting defect is retained as an additional
validated behavior. It is not automatically asserted to be a separate official
contest finding or assigned a contest severity.

Historical severity labels are comparison data only; Forge severity remains a
separate evidence-and-program-context decision.

## Provider-lane limitation

The existing FreeLLMAPI storage-collision investigator independently identified the
layout issue and correctly requested runtime proof. The live FreeLLMAPI reviewer leg
was not qualified.

A new M6 CLI provider invocation during this qualification reached the local desktop
credential safety boundary. That boundary was not bypassed or weakened. The full
blind investigator/reviewer reasoning lane was therefore completed with the already
frozen source-only worker artifacts, while live M6 provider-review qualification
remains explicitly incomplete.

## Engineering result

The strongest result is not merely that the target contains vulnerabilities. It is
that the current deterministic engine wrote zero findings while the combined
compiler-graph + bounded investigation + executable-proof workflow recovered and
validated multiple real security failures.

Priority deterministic gaps exposed by this qualification are:

- cross-contract effect resolution for known typed local contracts;
- upgrade storage-layout compatibility analysis;
- oracle/spot-price dependency semantics;
- share/accounting invariant reasoning across deposit/redeem/flash-loan paths;
- token-decimal normalization in value/fee calculations; and
- administrative state transitions that disconnect existing user claims.

No model output was written as graph truth or promoted to a validated finding.
