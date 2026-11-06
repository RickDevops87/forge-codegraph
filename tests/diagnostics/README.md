# Diagnostic scripts

This directory contains historical, runnable troubleshooting scripts.  They
are intentionally separate from the automated pytest suite: their filenames
do not begin with `test_`, and they may print exploratory information or
exercise one implementation detail at a time.

Run one from the repository root with the project virtual environment:

```bash
.venv/bin/python tests/diagnostics/structural_analyzer.py
```

Use `tests/test_*.py` for release-gate tests.  A diagnostic script is useful
for reproducing or narrowing a problem, but its successful execution does not
qualify a milestone.  Promote a discovered regression into a focused pytest
test before treating it as an enforced contract.
