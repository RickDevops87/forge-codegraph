from __future__ import annotations

import json
from pathlib import Path

import pytest

from forge_codegraph.fresh import (
    CompilationError,
    UnsupportedCompilerVersionError,
    compile_repository,
    discover_repository,
)


@pytest.mark.parametrize("pragma", [">=0.5.0", ">=0.6.2 <0.9.0", ">=0.4.22 <0.9.0", "^0.8.0"])
def test_compiler_accepts_compatible_pragma_ranges(tmp_path: Path, pragma: str) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Example.sol").write_text(f"pragma solidity {pragma}; contract Example {{}}")

    build = compile_repository(discover_repository(tmp_path), tmp_path / "build")

    output = json.loads(build.build_info_path.read_text())["output"]
    assert "Example" in output["contracts"]["src/Example.sol"]


@pytest.mark.parametrize("pragma", ["^0.7.0", "^0.9.0", ">=0.4.0 <0.8.0"])
def test_incompatible_pragmas_preserve_compiler_evidence(tmp_path: Path, pragma: str) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Example.sol").write_text(f"pragma solidity {pragma}; contract Example {{}}")

    with pytest.raises(UnsupportedCompilerVersionError, match="unsupported Solidity pragma") as exc:
        compile_repository(discover_repository(tmp_path), tmp_path / "build")

    assert exc.value.evidence_path is not None
    evidence = json.loads(exc.value.evidence_path.read_text())
    assert any(str(error.get("errorCode")) == "5333" for error in evidence["errors"])
    assert evidence["errors"][0]["sourceLocation"]["file"] == "src/Example.sol"


def test_commented_pragmas_do_not_restrict_compilation(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Example.sol").write_text(
        "// pragma solidity ^0.9.0;\n"
        "/* pragma solidity ^0.7.0; */\n"
        "pragma solidity ^0.8.0; contract Example {}"
    )

    compile_repository(discover_repository(tmp_path), tmp_path / "build")


def test_compatible_pragma_does_not_hide_syntax_errors(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Broken.sol").write_text("pragma solidity >=0.5.0; contract Broken {")

    with pytest.raises(CompilationError) as exc:
        compile_repository(discover_repository(tmp_path), tmp_path / "build")

    assert type(exc.value) is CompilationError
    assert exc.value.evidence_path is not None
    evidence = json.loads(exc.value.evidence_path.read_text())
    assert all(str(error.get("errorCode")) != "5333" for error in evidence["errors"])
