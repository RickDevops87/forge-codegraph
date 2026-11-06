# M6 Positive-Case Qualification — Synthetic Reentrancy

**Date:** 2026-09-19  
**Purpose:** Test whether bounded AI investigation preserves a real security path without upgrading it beyond available evidence.

## Ground truth

A disposable local Foundry fixture used Solidity 0.8.24 and contained a vault that sends `balances[msg.sender]` to the caller before clearing that balance, plus a receiving contract that can call the withdrawal function again before the first invocation completes.

The runnable Foundry proof passed:

- `1 passed / 0 failed / 0 skipped`
- vault balance before the action: `5 ether`
- vault balance after the action: `0`
- receiving contract balance after supplying `1 ether`: `6 ether`
- victim accounting entry after the action: still `5 ether`

The execution therefore performs the initial transfer plus five nested transfers. Gross receiving-contract balance is 6 ETH and net gain over its 1 ETH input is 5 ETH.

## CodeGraph evidence

Clean immutable fixture commit: `7fb887a6608d78ff2e39e6d8935295064bfc7c11`

- snapshot: `snapshot_741e506dbdda7cc7b6f572a3`
- scope: `scope_5403c3d39f5da945db5044e3`
- compiler: solc 0.8.24
- reproducible: true
- fresh-ingest gaps: 0
- deterministic analysis: 3 findings, 2 explicit coverage gaps

For `VulnerableVault.withdraw`, compiler-backed graph evidence records:

1. external entrypoint at line 11;
2. native-value external call at line 14;
3. `balances` state write at line 16;
4. unresolved external-call target retained as an explicit coverage gap.

CodeGraph did not itself assert a validated reentrancy finding. Its deterministic result correctly required review of authorization, target control, and state ordering.

## Investigator worker

FreeLLMAPI served the bounded investigator request through Cloudflare GPT-OSS 120B.

The worker independently connected the call/state ordering to nested execution, classified the result as `CANDIDATE`, described the repeated use of the still-nonzero recorded balance, and requested a Foundry/runtime proof before validation.

This is a **pass** for investigator evidence discipline.

One correction was required: the investigator's quantity wording said the example allowed "up to 5 ether" in a way that understated the gross transfer count. The fixture permits the initial transfer plus five nested transfers: 6 ETH gross received, 5 ETH net gain over the supplied 1 ETH.

## Reviewer worker

The independent reviewer leg is **not qualified yet**.

Observed transport behavior:

- explicit Cloudflare Qwen3 30B-A3B route returned an empty completion;
- explicit Cloudflare GLM-4.7 Flash route returned an empty completion;
- FreeLLMAPI fallback subsequently completed through xKiro, but the response body was not retained in an auditable local record;
- subsequent reviewer invocations were blocked by the desktop command safety boundary.

Because the reviewer output cannot be inspected, Forge does not count that run as reviewer confirmation.

## Qualification result

- deterministic evidence lane: **PASS**
- runnable proof lane: **PASS**
- investigator positive-case lane: **PASS**
- reviewer positive-case lane: **INCOMPLETE**
- overall two-worker positive-case gate: **NOT YET FULLY QUALIFIED**

No candidate is upgraded merely because a model recognized the pattern. Runtime proof remains the validation authority for this synthetic case.
