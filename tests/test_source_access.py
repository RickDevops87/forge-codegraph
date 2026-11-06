from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from forge_codegraph.db import SecurityGraph
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.source_access import (
    SourceAccessError,
    SourceManifestService,
    SourceReadService,
)


@pytest.fixture
def source_boundary(target: Path, codegraph_db: Path, build_info: Path):
    app = ForgeCodeGraph(target)
    ingest = app.ingest(codegraph_db, [build_info])
    graph = SecurityGraph(app.db_path)
    return app, graph, str(ingest["snapshot_id"]), str(ingest["scope_id"])


def test_manifest_is_deterministic_and_compiler_backed(source_boundary) -> None:
    _app, graph, snapshot_id, scope_id = source_boundary
    service = SourceManifestService(graph, snapshot_id=snapshot_id, scope_id=scope_id)

    first = service.manifest()
    second = service.manifest()

    assert first == second
    assert first.snapshot_id == snapshot_id
    assert first.scope_id == scope_id
    assert first.files == tuple(sorted(first.files))
    assert first.entries == tuple(sorted(first.entries, key=lambda item: item.stable_key))
    function = next(
        item for item in first.entries if item.category == "function" and item.name == "setValue"
    )
    assert isinstance(function.ast_id, int)
    assert isinstance(function.start_offset, int)
    assert isinstance(function.end_offset, int)
    assert function.end_offset > function.start_offset
    source_bytes = (Path(graph.path).parents[2] / "src/Fixture.sol").read_bytes()
    expected_hash = hashlib.sha256(source_bytes).hexdigest()
    assert function.file_hash == expected_hash


def test_read_file_preserves_exact_utf8_and_hash(source_boundary) -> None:
    _app, graph, snapshot_id, scope_id = source_boundary
    raw = (Path(graph.path).parents[2] / "src/Fixture.sol").read_bytes()

    read = SourceReadService(graph, snapshot_id=snapshot_id, scope_id=scope_id).read_file(
        "src/Fixture.sol"
    )

    assert read.text.encode("utf-8") == raw
    assert read.file_hash == hashlib.sha256(raw).hexdigest()
    assert read.start_offset == 0
    assert read.end_offset == len(raw)
    assert read.start_line == 1


def test_read_range_verifies_exact_compiler_ast_span(source_boundary) -> None:
    _app, graph, snapshot_id, scope_id = source_boundary
    manifest = SourceManifestService(graph, snapshot_id=snapshot_id, scope_id=scope_id).manifest()
    function = next(
        item for item in manifest.entries if item.category == "function" and item.name == "setValue"
    )
    assert function.start_offset is not None
    assert function.end_offset is not None
    assert function.ast_id is not None
    raw = (Path(graph.path).parents[2] / "src/Fixture.sol").read_bytes()

    read = SourceReadService(graph, snapshot_id=snapshot_id, scope_id=scope_id).read_range(
        "src/Fixture.sol",
        function.start_offset,
        function.end_offset,
        ast_id=function.ast_id,
    )

    assert read.text.encode("utf-8") == raw[function.start_offset : function.end_offset]
    assert read.ast_id == function.ast_id


@pytest.mark.parametrize("file_path", ("../Fixture.sol", "/etc/passwd", "src/Unknown.sol"))
def test_source_read_rejects_unsafe_or_unknown_paths(source_boundary, file_path: str) -> None:
    _app, graph, snapshot_id, scope_id = source_boundary
    service = SourceReadService(graph, snapshot_id=snapshot_id, scope_id=scope_id)

    with pytest.raises(SourceAccessError):
        service.read_file(file_path)


def test_source_read_rejects_out_of_scope_file(source_boundary) -> None:
    _app, graph, snapshot_id, scope_id = source_boundary
    graph.execute(
        "UPDATE snapshot_files SET in_scope=0 WHERE snapshot_id=? AND file_path=?",
        (snapshot_id, "src/Fixture.sol"),
    )

    with pytest.raises(SourceAccessError, match="outside scope"):
        SourceReadService(graph, snapshot_id=snapshot_id, scope_id=scope_id).read_file(
            "src/Fixture.sol"
        )


def test_source_manifest_rejects_wrong_scope(source_boundary) -> None:
    _app, graph, snapshot_id, _scope_id = source_boundary

    with pytest.raises(SourceAccessError, match="snapshot and scope"):
        SourceManifestService(graph, snapshot_id=snapshot_id, scope_id="other-scope").manifest()


@pytest.mark.parametrize("start,end", ((-1, 1), (5, 4), (0, 10**9)))
def test_source_read_rejects_invalid_ranges(source_boundary, start: int, end: int) -> None:
    _app, graph, snapshot_id, scope_id = source_boundary

    with pytest.raises(SourceAccessError, match="range"):
        SourceReadService(graph, snapshot_id=snapshot_id, scope_id=scope_id).read_range(
            "src/Fixture.sol", start, end
        )


def test_source_read_enforces_whole_file_cap(source_boundary) -> None:
    _app, graph, snapshot_id, scope_id = source_boundary

    with pytest.raises(SourceAccessError, match="character limit"):
        SourceReadService(graph, snapshot_id=snapshot_id, scope_id=scope_id).read_file(
            "src/Fixture.sol", max_characters=10
        )


def test_source_read_rejects_snapshot_tamper(source_boundary) -> None:
    _app, graph, snapshot_id, scope_id = source_boundary
    source = Path(graph.path).parents[2] / "src/Fixture.sol"
    source.write_text(source.read_text() + "\n// tampered after snapshot\n", encoding="utf-8")

    with pytest.raises(SourceAccessError, match="hash mismatch"):
        SourceReadService(graph, snapshot_id=snapshot_id, scope_id=scope_id).read_file(
            "src/Fixture.sol"
        )


def test_service_facades_require_explicit_boundary(source_boundary) -> None:
    app, _graph, snapshot_id, scope_id = source_boundary

    manifest = app.source_manifest(snapshot_id=snapshot_id, scope_id=scope_id)
    read = app.source_read(snapshot_id=snapshot_id, scope_id=scope_id, file_path="src/Fixture.sol")

    assert manifest.snapshot_id == snapshot_id
    assert read.scope_id == scope_id


def test_fresh_manifest_excludes_non_work_item_ast_nodes_from_entries_and_gaps(
    tmp_path: Path,
) -> None:
    source = Path(__file__).parent / "fixtures" / "phase2_repo"
    target = tmp_path / "phase2_repo"
    shutil.copytree(source, target)
    app = ForgeCodeGraph(target, target)
    ingest = app.ingest_fresh()
    graph = SecurityGraph(app.db_path)
    manifest = SourceManifestService(
        graph, snapshot_id=str(ingest["snapshot_id"]), scope_id=str(ingest["scope_id"])
    ).manifest()

    unsupported_keys = {
        str(row[0])
        for row in graph.query(
            "SELECT stable_key FROM security_nodes "
            "WHERE category IN ('parameter','return_value','event','error')"
        )
    }
    assert unsupported_keys
    manifest_keys = {entry.stable_key for entry in manifest.entries}
    assert manifest_keys.isdisjoint(unsupported_keys)
    assert all(not any(key in gap for key in unsupported_keys) for gap in manifest.gaps)


def test_source_manifest_excludes_out_of_scope_dependency_gaps(tmp_path: Path) -> None:
    source = tmp_path / "src"
    dependency = tmp_path / "lib/dep"
    source.mkdir()
    dependency.mkdir(parents=True)
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\nlibs = ["lib"]\nremappings = ["@dep/=lib/dep/"]\n',
        encoding="utf-8",
    )
    (source / "Entry.sol").write_text(
        'pragma solidity ^0.8.24; import "@dep/AbstractBase.sol"; '
        "contract Entry is AbstractBase {}",
        encoding="utf-8",
    )
    (dependency / "AbstractBase.sol").write_text(
        "pragma solidity ^0.8.24; abstract contract AbstractBase {}",
        encoding="utf-8",
    )
    app = ForgeCodeGraph(tmp_path, tmp_path, scope_paths=("src",))
    ingest = app.ingest_fresh()
    graph = SecurityGraph(app.db_path)
    manifest = SourceManifestService(
        graph, snapshot_id=str(ingest["snapshot_id"]), scope_id=str(ingest["scope_id"])
    ).manifest()

    assert any(gap.startswith("src/Entry.sol:Entry:") for gap in manifest.gaps)
    assert not any(gap.startswith("lib/dep/") for gap in manifest.gaps)
