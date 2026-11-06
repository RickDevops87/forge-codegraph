# Mitigation Status

Use one status per original finding after retesting.

- **Fixed:** root cause is removed and original proof plus relevant regression/invariant tests no longer demonstrate the issue.
- **Partially fixed:** one path is blocked but the root cause, equivalent path, or material impact remains.
- **Unresolved:** mitigation is absent, ineffective, unverifiable, or evidence is insufficient.
- **Regression introduced:** the patch breaks a previously valid security/property guarantee or creates a regression in the same area.
- **New issue introduced:** changed code creates a distinct vulnerability requiring its own finding.

Always record mitigation commit, changed files, retest command, observed result, and remaining assumptions.
