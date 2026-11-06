from __future__ import annotations

import json
from pathlib import Path

import pytest

from forge_codegraph.fresh import UnresolvedImportError, compile_repository, discover_repository


@pytest.mark.parametrize("library_root", ["lib", "vendor", "src/vendor"])
def test_only_imported_dependencies_enter_compiler_inputs(
    tmp_path: Path, library_root: str
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "test").mkdir()
    dependency = tmp_path / library_root / "pkg"
    dependency.mkdir(parents=True)
    shared = tmp_path / "shared"
    shared.mkdir()
    (tmp_path / "foundry.toml").write_text(
        f'[profile.default]\nlibs = ["{library_root}"]\n'
        f'remappings = ["@pkg/={library_root}/pkg/", "@shared/=shared/"]\n'
    )
    (tmp_path / "src/Entry.sol").write_text(
        'pragma solidity ^0.8.24; import {Dependency} from "@pkg/Dependency.sol"; '
        "contract Entry is Dependency {}"
    )
    (tmp_path / "test/Harness.sol").write_text("pragma solidity ^0.8.24; contract Harness {}")
    (dependency / "Dependency.sol").write_text(
        'pragma solidity ^0.8.24; import {Shared} from "@shared/Shared.sol"; '
        "contract Dependency is Shared {}"
    )
    (shared / "Shared.sol").write_text("pragma solidity ^0.8.24; contract Shared {}")
    (dependency / "Unrelated.sol").write_text(
        'pragma solidity ^0.4.0; import "./Missing.sol"; contract Unrelated {}'
    )

    repo = discover_repository(tmp_path)

    assert set(repo.source_files) == {
        "src/Entry.sol",
        "test/Harness.sol",
        f"{library_root}/pkg/Dependency.sol",
        "shared/Shared.sol",
    }
    assert repo.imports == tuple(
        sorted(
            (
                ("src/Entry.sol", "@pkg/Dependency.sol", f"{library_root}/pkg/Dependency.sol"),
                (f"{library_root}/pkg/Dependency.sol", "@shared/Shared.sol", "shared/Shared.sol"),
            )
        )
    )
    build = compile_repository(repo, tmp_path / "build")
    compiler_input = json.loads(build.standard_json_path.read_text())
    assert set(compiler_input["sources"]) == set(repo.source_files)
    contracts = json.loads(build.build_info_path.read_text())["output"]["contracts"]
    assert "Entry" in contracts["src/Entry.sol"]
    assert "Shared" in contracts["shared/Shared.sol"]


def test_import_cycles_are_collected_once(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "lib").mkdir()
    (tmp_path / "src/Entry.sol").write_text(
        'pragma solidity ^0.8.24; import "../lib/A.sol"; contract Entry {}'
    )
    (tmp_path / "lib/A.sol").write_text('pragma solidity ^0.8.24; import "./B.sol"; contract A {}')
    (tmp_path / "lib/B.sol").write_text('pragma solidity ^0.8.24; import "./A.sol"; contract B {}')

    repo = discover_repository(tmp_path)

    assert repo.source_files == ("lib/A.sol", "lib/B.sol", "src/Entry.sol")
    assert len(repo.imports) == 3
    compile_repository(repo, tmp_path / "build")


def test_missing_transitive_dependency_still_fails(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "lib").mkdir()
    (tmp_path / "src/Entry.sol").write_text('import "../lib/Dependency.sol";')
    (tmp_path / "lib/Dependency.sol").write_text('import "./Missing.sol";')

    with pytest.raises(UnresolvedImportError, match="from lib/Dependency.sol"):
        discover_repository(tmp_path)
