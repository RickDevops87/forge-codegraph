from __future__ import annotations

import json
from pathlib import Path

import pytest

from forge_codegraph.fresh import CompilationError, compile_repository, discover_repository


def test_repeated_names_compile_without_fresh_declaration_semantics(tmp_path: Path) -> None:
    source = tmp_path / "src"
    dependency = tmp_path / "lib"
    source.mkdir()
    dependency.mkdir()
    (source / "First.sol").write_text("pragma solidity ^0.8.24; contract Shared {}")
    (dependency / "Second.sol").write_text("pragma solidity ^0.8.24; contract Shared {}")
    (source / "Consumer.sol").write_text(
        'pragma solidity ^0.8.24; import {Shared as First} from "./First.sol"; '
        'import {Shared as Second} from "../lib/Second.sol"; '
        "contract Consumer { First public first; Second public second; }"
    )

    repo = discover_repository(tmp_path)

    assert not hasattr(repo, "declarations")
    build = compile_repository(repo, tmp_path / "build")
    contracts = json.loads(build.build_info_path.read_text())["output"]["contracts"]
    assert "Shared" in contracts["src/First.sol"]
    assert "Shared" in contracts["lib/Second.sol"]
    assert "Consumer" in contracts["src/Consumer.sol"]


def test_compiler_rejects_conflicting_unaliased_imports(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    for name in ("First", "Second"):
        (source / f"{name}.sol").write_text("pragma solidity ^0.8.24; contract Shared {}")
    (source / "Consumer.sol").write_text(
        'pragma solidity ^0.8.24; import "./First.sol"; import "./Second.sol"; contract Consumer {}'
    )

    repo = discover_repository(tmp_path)
    with pytest.raises(CompilationError, match="solc reported errors") as exc:
        compile_repository(repo, tmp_path / "build")

    assert exc.value.evidence_path is not None
    evidence = json.loads(exc.value.evidence_path.read_text())
    assert any("Identifier already declared" in error["message"] for error in evidence["errors"])


def test_fresh_repository_does_not_publish_declarations(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "Example.sol").write_text(
        "pragma solidity ^0.8.24;\ncontract Example {}\n", encoding="utf-8"
    )

    assert not hasattr(discover_repository(tmp_path), "declarations")
