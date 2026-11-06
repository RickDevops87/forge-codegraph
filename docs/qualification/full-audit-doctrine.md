# Full-Audit Doctrine

Forge CodeGraph audits are not bounty-triage scans. A company audit must inspect the complete registered attack surface and report findings from informational through critical.

## Required behaviour

- Never apply a minimum-severity filter during a full audit.
- Run every registered analyzer for every in-scope contract.
- Preserve informational, low, medium, high, and critical findings.
- Report compiler-context and unsupported-analysis gaps alongside findings.
- Never treat an empty high/critical result as a clean audit.
- Separate static candidates from manually or runtime-confirmed findings.
- Preserve source location, evidence source, compiler context, and provenance.
- Keep negative controls and historical misses in the regression corpus.

## Completion gate

A full audit is complete only when all registered detector classes have run, compiler context is established or explicitly unresolved, and coverage gaps are visible in the result. Unimplemented benchmark detectors are therefore reported as gaps rather than silently ignored.

## Severity policy

`all-severities` is the only default policy for company audits. Bounty triage may use severity filters later, but that is a separate workflow and must never alter the underlying full-audit result.
