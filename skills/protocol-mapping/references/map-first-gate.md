# Map-First Gate

Do not treat a suspicious line as a reportable vulnerability until its surrounding system is mapped.

## Map
1. Enumerate in-scope contracts and exact compiler/build context.
2. Trace inheritance, libraries, interfaces, proxies, implementations, and external dependencies.
3. Identify public/external state-changing entry points and the actors able to reach them.
4. Trace assets and value/accounting flows through internal and external calls.
5. Record state writes before and after transfers/callbacks/oracle reads.
6. Record trust boundaries: admin, signer, oracle, token, bridge, chain, keeper, frontend/wallet assumptions.
7. Write explicit invariants and known gaps.

## Review Lens
- WHO can access or authorize it?
- HOW MUCH can be moved, minted, borrowed, lost, mispriced, or mis-accounted?
- WHEN is state recorded relative to calls, transfers, callbacks, voting, or settlement?
- WHERE does trust/value cross a boundary?

Only after this map exists should isolated candidates advance to exploit reasoning.
