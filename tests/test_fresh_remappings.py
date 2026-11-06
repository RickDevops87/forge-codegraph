from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from forge_codegraph import fresh


def test_foundry_effective_remappings_reach_compiler_inputs(tmp_path: Path) -> None:
    forge = shutil.which("forge") or str(Path.home() / ".foundry/bin/forge")
    if not Path(forge).is_file():
        pytest.skip("local Foundry installation required")
    (tmp_path / "foundry.toml").write_text('[profile.default]\nlibs = ["lib"]\n')
    source = tmp_path / "src"
    source.mkdir()
    dependency = tmp_path / "lib/forge-std/src"
    dependency.mkdir(parents=True)
    (source / "Entry.sol").write_text(
        'pragma solidity ^0.8.24; import {Script} from "forge-std/Script.sol"; '
        "contract Entry is Script {}"
    )
    (dependency / "Script.sol").write_text("pragma solidity ^0.8.24; contract Script {}")

    repo = fresh.discover_repository(tmp_path)

    assert "forge-std/=lib/forge-std/src/" in repo.remappings
    assert repo.source_files == ("lib/forge-std/src/Script.sol", "src/Entry.sol")
    build = fresh.compile_repository(repo, tmp_path / "build")
    compiler_input = json.loads(build.standard_json_path.read_text())
    assert compiler_input["settings"]["remappings"] == list(repo.remappings)
    contracts = json.loads(build.build_info_path.read_text())["output"]["contracts"]
    assert "Entry" in contracts["src/Entry.sol"]


@pytest.mark.parametrize(
    ("imported", "remappings", "expected"),
    [
        (
            "@pkg/Dependency.sol",
            ["@pkg/=lib/general/", "src/:@pkg/=lib/scoped/"],
            "lib/scoped/Dependency.sol",
        ),
        (
            "@pkg/Dependency.sol",
            ["src/Entry.sol:@pkg/=lib/scoped/", "src/:@pkg/=lib/general/"],
            "lib/scoped/Dependency.sol",
        ),
        (
            "@pkg/special/Dependency.sol",
            ["@pkg/=lib/general/", "@pkg/special/=lib/specific/"],
            "lib/specific/Dependency.sol",
        ),
        (
            "@pkg/Dependency.sol",
            ["@pkg/=lib/z-first/", "@pkg/=lib/a-last/"],
            "lib/a-last/Dependency.sol",
        ),
        (
            "./Dependency.sol",
            ["src/Dependency.sol=lib/mapped.sol"],
            "lib/mapped.sol",
        ),
        (
            "@pkg/Dependency.sol",
            ["@pkg/=lib/Prefix"],
            "lib/PrefixDependency.sol",
        ),
        (
            "@pkg/lib/Dependency.sol",
            ["@pkg/="],
            "lib/Dependency.sol",
        ),
        (
            "@pkg/Dependency.sol",
            ["@pkg/=./lib//exact/"],
            "./lib//exact/Dependency.sol",
        ),
    ],
)
def test_discovery_and_compiler_agree_on_remapping(
    tmp_path: Path, imported: str, remappings: list[str], expected: str
) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "Entry.sol").write_text(
        f'pragma solidity ^0.8.24; import {{Dependency}} from "{imported}"; '
        "contract Entry is Dependency {}"
    )
    dependency = tmp_path / expected
    dependency.parent.mkdir(parents=True, exist_ok=True)
    dependency.write_text("pragma solidity ^0.8.24; contract Dependency {}")
    (tmp_path / "remappings.txt").write_text("\n".join(remappings) + "\n")

    repo = fresh.discover_repository(tmp_path)

    assert repo.imports == (("src/Entry.sol", imported, expected),)
    build = fresh.compile_repository(repo, tmp_path / "build")
    output = json.loads(build.build_info_path.read_text())["output"]
    assert set(output["sources"]) == {"src/Entry.sol", expected}
    assert "Dependency" in output["contracts"][expected]


def test_explicit_remappings_work_without_foundry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fresh, "_forge_executable", lambda: None, raising=False)
    (tmp_path / "src").mkdir()
    (tmp_path / "lib/pkg").mkdir(parents=True)
    (tmp_path / "foundry.toml").write_text('[profile.default]\nremappings = ["@pkg/=lib/pkg/"]\n')
    (tmp_path / "src/Entry.sol").write_text('import "@pkg/Dependency.sol";')
    (tmp_path / "lib/pkg/Dependency.sol").write_text("contract Dependency {}")

    assert fresh.discover_repository(tmp_path).imports == (
        ("src/Entry.sol", "@pkg/Dependency.sol", "lib/pkg/Dependency.sol"),
    )


@pytest.mark.parametrize(
    ("command", "message"),
    [
        ("echo broken-config >&2\nexit 7\n", "Foundry remapping discovery failed"),
        ("echo malformed-output\n", "invalid import remapping"),
    ],
)
def test_failed_foundry_discovery_does_not_silently_fall_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, message: str
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Entry.sol").write_text("contract Entry {}")
    (tmp_path / "foundry.toml").write_text("[profile.default]\n")
    forge = tmp_path / "failing-forge"
    forge.write_text("#!/bin/sh\n" + command)
    forge.chmod(0o755)
    monkeypatch.setattr(fresh, "_forge_executable", lambda: str(forge))

    with pytest.raises(fresh.DiscoveryError, match=message):
        fresh.discover_repository(tmp_path)


def test_commented_imports_do_not_enter_the_source_graph(tmp_path: Path) -> None:
    source = tmp_path / "src"
    source.mkdir()
    (source / "Entry.sol").write_text(
        "pragma solidity ^0.8.24;\n"
        '// import "./Missing.sol";\n'
        '/* import {Missing} from "./AlsoMissing.sol"; */\n'
        'import /* dependency */ {Dependency} from "./Dependency.sol";\n'
        "contract Entry is Dependency {}\n"
    )
    (source / "Dependency.sol").write_text("pragma solidity ^0.8.24; contract Dependency {}")

    repo = fresh.discover_repository(tmp_path)

    assert repo.imports == (("src/Entry.sol", "./Dependency.sol", "src/Dependency.sol"),)
    fresh.compile_repository(repo, tmp_path / "build")
