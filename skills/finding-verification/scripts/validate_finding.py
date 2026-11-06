#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path

REQUIRED = (
    "finding_id",
    "source_location",
    "commit",
    "scope",
    "hypothesis",
    "proof_status",
    "expected_result",
    "observed_result",
    "impact",
    "likelihood",
    "counterevidence",
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate evidence for a confirmed/report-ready security finding."
    )
    parser.add_argument("finding", type=Path)
    args = parser.parse_args()
    data = json.loads(args.finding.read_text(encoding="utf-8"))

    missing = [
        key for key in REQUIRED if key not in data or data[key] in (None, "", [], {})
    ]
    if data.get("proof_status") == "confirmed" and not data.get("proof"):
        missing.append("proof")

    report_ready = data.get("proof_status") == "confirmed" and not missing
    output = {
        "report_ready": report_ready,
        "proof_status": data.get("proof_status"),
        "missing": sorted(set(missing)),
    }
    print(json.dumps(output, indent=2))
    return 0 if report_ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
