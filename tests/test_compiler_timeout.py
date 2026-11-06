from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest


def _slow_compiler(tmp_path: Path, delay: float = 0.2) -> Path:
    compiler = Path.home() / ".solc-select/artifacts/solc-0.8.24/solc-0.8.24"
    if not compiler.is_file():
        pytest.skip("install real compiler with solc-select install 0.8.24")
    wrapper = tmp_path / "slow-solc"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        f"REAL={str(compiler)!r}\n"
        'if [[ "${1:-}" == "--version" ]]; then exec "$REAL" "$@"; fi\n'
        f"sleep {delay}\n"
        'exec "$REAL" "$@"\n'
    )
    os.chmod(wrapper, 0o755)
    return wrapper


def _command(target: Path, compiler: Path, timeout: str) -> list[str]:
    return [
        sys.executable,
        "-m",
        "forge_codegraph.cli",
        "--source",
        str(target),
        "--workspace",
        str(target),
        "fresh-ingest",
        "--compiler",
        str(compiler),
        "--compiler-timeout",
        timeout,
    ]


def test_fresh_ingest_cli_timeout_remains_bounded_and_configurable(
    tmp_path: Path, target: Path
) -> None:
    compiler = _slow_compiler(tmp_path)

    timed_out = subprocess.run(
        _command(target, compiler, "0.05"),
        check=False,
        capture_output=True,
        text=True,
    )
    assert timed_out.returncode != 0
    assert "compiler timed out" in timed_out.stderr

    completed = subprocess.run(
        _command(target, compiler, "2.0"),
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr


def test_fresh_ingest_cli_rejects_nonpositive_compiler_timeout(
    tmp_path: Path, target: Path
) -> None:
    compiler = _slow_compiler(tmp_path, delay=0)
    completed = subprocess.run(
        _command(target, compiler, "0"),
        check=False,
        capture_output=True,
        text=True,
    )

    assert completed.returncode == 2
    assert "compiler timeout must be greater than zero" in completed.stderr
