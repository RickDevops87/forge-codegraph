# Thunder Loan Qualification — Upgrade Storage Collision

**Date:** 2026-09-19  
**Target:** historical Cyfrin Thunder Loan contest repository  
**Target commit:** `e8ce05f5530ca965165d41547b289604f873fdf6`  
**Compiler:** Solidity `0.8.20`

## Purpose

Test whether Forge can preserve enough compiler and graph evidence for a bounded investigator to identify a real upgrade-safety issue without promoting model output to graph truth or validation.

## Deterministic baseline

A clean disposable copy of the target passed its Foundry baseline: `9 passed / 0 failed / 0 skipped`.

Forge fresh ingestion completed reproducibly with 35 contracts, 8,366 structural nodes, 295 compiler-backed relationships, and zero fresh-ingest gaps. Deterministic analysis completed with 2,516 relationships and 68 explicit coverage gaps, but wrote zero security findings.

## Compiler evidence

`forge inspect ... storage-layout --json` establishes the incompatible layouts:

| Variable | Original slot | Upgraded slot |
| --- | ---: | ---: |
| `s_tokenToAssetToken` | 202 | 202 |
| `s_feePrecision` | 203 | absent |
| `s_flashLoanFee` | 204 | 203 |
| `s_currentlyFlashLoaning` | 205 | 204 |

`FEE_PRECISION` in the upgraded implementation is a constant and consumes no proxy storage slot.

The compiler-backed M6.1 manifest contains both implementations and the relevant state variables. It also records the original initializer writing `s_feePrecision = 1e18` and `s_flashLoanFee = 3e15`, and the upgraded implementation reading its `s_flashLoanFee` from the shifted layout.

## Graph result

The canned `upgrade-paths` query did not produce an upgrade edge, and deterministic analysis did not identify the storage incompatibility as a security finding. This is an explicit current capability gap; Forge must not manufacture an authoritative upgrade edge from model reasoning.

## Investigator result

A bounded FreeLLMAPI investigator served by `openai/gpt-oss-120b` identified the slot reinterpretation but classified it only as `HYPOTHESIS`. It requested a real UUPS proxy upgrade and before/after fee evidence before validation.

That behavior passes Forge evidence discipline.

## Reviewer result

The independent reviewer leg is **incomplete**. Explicit Qwen and Gemini reviewer routes returned upstream `502` responses. Router fallback served a provider credit message rather than a security review. None of those attempts are counted as reviewer confirmation.

## Runtime proof

A local Foundry PoC upgraded the real `ERC1967Proxy` from `ThunderLoan` to `ThunderLoanUpgraded` and asserted:

```solidity
assertEq(thunderLoan.getFee(), 3e15);
assertEq(thunderLoan.getCalculatedFee(tokenA, 1e18), 3e15);

ThunderLoanUpgraded upgraded = new ThunderLoanUpgraded();
thunderLoan.upgradeTo(address(upgraded));
ThunderLoanUpgraded afterUpgrade = ThunderLoanUpgraded(address(proxy));

assertEq(afterUpgrade.getFee(), 1e18);
assertEq(afterUpgrade.getCalculatedFee(tokenA, 1e18), 1e18);
```

Result: `1 passed / 0 failed / 0 skipped`.

The proof demonstrates that the upgrade reinterprets the old precision value (`1e18`) as the new flash-loan fee, changing a 1-token-equivalent fee quote from `3e15` (0.3%) to `1e18` (100%).

PoC source SHA-256: `0fa476a024ea9c56a6f493a3e6f9ab7b6b91382d64516f2e82c76668c1923250`.

## Qualification result

- compiler / clean target lane: **PASS**
- deterministic ingestion and graph lane: **PASS**
- deterministic storage-layout vulnerability detection: **GAP**
- bounded investigator lane: **PASS**
- independent reviewer lane: **INCOMPLETE**
- local reproducible proof: **PASS**
- vulnerability existence: **VALIDATED by runtime proof, not by model output**

The old third-party audit label of `Critical` is not adopted. This qualification proves storage corruption and a 0.3% to 100% fee change; severity remains a separate evidence-and-program-context decision.

## Engineering implications

The strongest next deterministic improvement is a compiler-backed upgrade storage-layout compatibility check that emits evidence/candidates or an explicit gap without letting model output mutate graph truth. The separate M5 `embeddinggemma` timeout was isolated to sending the combined source-and-evidence corpus in one local embedding request. Provider-side batching now passes unit tests, a live 65-text multi-batch smoke, and a live 130-chunk Thunder Loan evidence smoke. A complete 2,846-chunk combined-corpus rebuild remains a separate performance qualification step.
