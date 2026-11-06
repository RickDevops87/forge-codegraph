#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

REQUIRED_NONEMPTY = (
    "repository",
    "commit",
    "scope",
    "compiler_context",
    "mapped_contracts",
    "actors_roles",
    "invariants",
)
REQUIRED_PRESENT = ("external_dependencies", "known_issues")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate mapped review-state JSON before vulnerability identification."
    )
    parser.add_argument("state", type=Path)
    parser.add_argument(
        "--phase",
        default="vulnerability-identification",
        choices=["vulnerability-identification"],
    )
    args = parser.parse_args()
    data = json.loads(args.state.read_text(encoding="utf-8"))

    missing = [
        key
        for key in REQUIRED_NONEMPTY
        if key not in data or data[key] in (None, "", [], {})
    ]
    missing.extend(key for key in REQUIRED_PRESENT if key not in data)
    output = {"valid": not missing, "phase": args.phase, "missing": missing}
    print(json.dumps(output, indent=2))
    return 0 if not missing else 1


if __name__ == "__main__":
    raise SystemExit(main())
