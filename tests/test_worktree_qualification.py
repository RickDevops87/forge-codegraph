from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_child_python_imports_the_current_checkout_source() -> None:
    completed = subprocess.run(
        [sys.executable, "-c", "import forge_codegraph; print(forge_codegraph.__file__)"],
        check=True,
        capture_output=True,
        text=True,
    )

    imported = Path(completed.stdout.strip()).resolve()
    expected_source = Path(__file__).parents[1] / "src"

    assert imported.is_relative_to(expected_source)
