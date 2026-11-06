---
name: mitigation-review
description: Use when a protocol has supplied fixes for previously reported security findings and those changes must be independently retested for resolution, partial fixes, regressions, or new issues.
compatibility: Forge security projects reviewing remediation commits
metadata:
  owner: forge
  version: "1.0.0"
---

# Mitigation Review

## Overview

Treat every mitigation as new unaudited code until the original exploit path and the changed attack surface have been reviewed again.

## Procedure

1. Pin the original finding, original commit, mitigation commit, and changed files.
2. Reconstruct the original exploit/reproduction and expected vulnerable behavior.
3. Review the patch and adjacent call/state/value paths; do not inspect only the changed line.
4. Rerun the original proof and relevant regression/invariant tests.
5. Attempt bypasses introduced by the mitigation.
6. Classify the result using [mitigation statuses](references/mitigation-status.md).
7. Send the evidence to `security-reporting` for the final mitigation report.

A patch that stops one PoC but leaves the root cause reachable is only partially fixed. A mitigation that creates a separate exploitable path is a new finding, not a successful fix.
