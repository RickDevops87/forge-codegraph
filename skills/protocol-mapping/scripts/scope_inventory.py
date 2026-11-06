#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

SKIP = {".git", ".venv", "node_modules", "out", "cache", "artifacts", "build"}
CONFIGS = {
    "foundry.toml",
    "hardhat.config.js",
    "hardhat.config.ts",
    "brownie-config.yaml",
    "ape-config.yaml",
    "wake.toml",
    "pyproject.toml",
}
PRAGMA = re.compile(r"pragma\s+solidity\s+([^;]+);")


def nsloc(text: str) -> int:
    count = 0
    block_comment = False
    for raw in text.splitlines():
        line = raw.strip()
        if block_comment:
            if "*/" not in line:
                continue
            block_comment = False
            line = line.split("*/", 1)[1].strip()
        if line.startswith("/*"):
            if "*/" in line[2:]:
                line = line.split("*/", 1)[1].strip()
            else:
                block_comment = True
                continue
        if not line or line.startswith("//"):
            continue
        count += 1
    return count


def git_commit(root: Path) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        text=True,
        capture_output=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Emit a non-mutating Solidity scope inventory as JSON."
    )
    parser.add_argument("project_root", type=Path)
    args = parser.parse_args()
    root = args.project_root.resolve()
    if not root.is_dir():
        parser.error("project_root must be an existing directory")

    solidity_files: list[dict[str, object]] = []
    config_paths: list[str] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in SKIP for part in relative.parts):
            continue
        if path.is_file() and path.name in CONFIGS:
            config_paths.append(relative.as_posix())
        if path.is_file() and path.suffix == ".sol":
            text = path.read_text(encoding="utf-8", errors="replace")
            solidity_files.append(
                {
                    "path": relative.as_posix(),
                    "nsloc": nsloc(text),
                    "pragmas": PRAGMA.findall(text),
                }
            )

    payload = {
        "project_root": str(root),
        "git_commit": git_commit(root),
        "solidity_file_count": len(solidity_files),
        "solidity_nsloc": sum(int(item["nsloc"]) for item in solidity_files),
        "solidity_files": solidity_files,
        "config_paths": config_paths,
    }
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
