# Scoping Checklist

Record answers before deep vulnerability review.

## Identity and Scope
- Repository URL/path and exact commit.
- In-scope and out-of-scope contracts/files.
- nSLOC, complexity indicators, language/compiler versions, optimizer/via-IR/build settings.
- Chains, rollups, forks, deployment addresses, proxy/implementation relationships.

## Architecture and Trust
- Contract/dependency/inheritance graph.
- Actors, roles, privileges, multisigs, admins, guardians, keepers, off-chain services.
- Assets, custody, accounting units, mint/burn authority, withdrawal/deposit paths.
- External protocols, AMMs, oracles, bridges, callbacks, precompiles.

## Token Assumptions
- ERC20/721/777 or other standards.
- Fee-on-transfer, rebasing, blacklist/pause, unusual return values, decimals, callback behavior.

## Security Context
- Protocol invariants and economic assumptions.
- Test/coverage commands and state.
- Known issues and accepted risks.
- Previous audits, incident history, monitoring/incident-response assumptions.

An empty answer must mean “confirmed none/not applicable,” not “not investigated.”
