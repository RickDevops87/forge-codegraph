from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path

import pytest

from forge_codegraph.snapshot import (
    DirtySourceError,
    SnapshotError,
    SourceKind,
    SourceSnapshot,
)


def test_clean_git_snapshot_has_commit_and_no_dirty_digest(target: Path) -> None:
    snapshot = SourceSnapshot.capture(target)

    assert snapshot.source_kind is SourceKind.GIT
    assert snapshot.commit_hash
    assert snapshot.dirty_digest is None
    assert snapshot.files["src/Fixture.sol"]


def test_dirty_git_snapshot_is_rejected_by_default(target: Path) -> None:
    (target / "src" / "Fixture.sol").write_text("contract Changed {}")

    with pytest.raises(DirtySourceError, match="--allow-dirty"):
        SourceSnapshot.capture(target)


def test_dirty_digest_changes_for_two_states_at_same_commit(target: Path) -> None:
    source = target / "src" / "Fixture.sol"
    source.write_text("contract ChangedOnce {}")
    first = SourceSnapshot.capture(target, allow_dirty=True)
    source.write_text("contract ChangedTwice {}")
    second = SourceSnapshot.capture(target, allow_dirty=True)

    assert first.commit_hash == second.commit_hash
    assert first.dirty_digest
    assert first.dirty_digest != second.dirty_digest
    assert first.id != second.id


def test_untracked_file_content_is_part_of_dirty_digest(target: Path) -> None:
    untracked = target / "src" / "New.sol"
    untracked.write_text("contract First {}")
    first = SourceSnapshot.capture(target, allow_dirty=True)
    untracked.write_text("contract Second {}")
    second = SourceSnapshot.capture(target, allow_dirty=True)

    assert first.dirty_digest != second.dirty_digest


def test_forge_codegraph_sidecar_is_not_treated_as_source_dirty_state(target: Path) -> None:
    (target / ".gitignore").write_text(".codegraph/\nout/\n")
    subprocess.run(["git", "add", ".gitignore"], cwd=target, check=True)
    subprocess.run(
        ["git", "commit", "-m", "do not ignore sidecar"],
        cwd=target,
        check=True,
        capture_output=True,
    )
    sidecar = target / ".forge-codegraph" / "graph"
    sidecar.mkdir(parents=True)
    (sidecar / "security.db").write_bytes(b"forge-codegraph-owned")

    snapshot = SourceSnapshot.capture(target)

    assert snapshot.dirty_digest is None
    assert all(not path.startswith(".forge-codegraph/") for path in snapshot.files)


def test_non_git_directory_snapshot_has_nullable_commit(tmp_path: Path) -> None:
    source = tmp_path / "export"
    source.mkdir()
    (source / "Contract.sol").write_text("contract Contract {}")

    snapshot = SourceSnapshot.capture(source)

    assert snapshot.source_kind is SourceKind.DIRECTORY
    assert snapshot.commit_hash is None
    assert snapshot.dirty_digest is None
    assert snapshot.files == {
        "Contract.sol": "4504e14ad0caa280f9a9b4d578342bb7330dc72e75eb3b30dc201d565ced8967"
    }


def test_standard_json_snapshot_hashes_embedded_sources(tmp_path: Path) -> None:
    source = tmp_path / "input.json"
    source.write_text(
        json.dumps(
            {
                "language": "Solidity",
                "sources": {
                    "src/A.sol": {"content": "contract A {}"},
                    "src/B.sol": {"content": "contract B {}"},
                },
            }
        )
    )

    snapshot = SourceSnapshot.capture(source, source_kind=SourceKind.STANDARD_JSON)

    assert set(snapshot.files) == {"src/A.sol", "src/B.sol"}
    assert snapshot.commit_hash is None


def test_single_file_snapshot_uses_file_manifest_identity(tmp_path: Path) -> None:
    source = tmp_path / "Standalone.sol"
    source.write_text("contract Standalone {}")

    snapshot = SourceSnapshot.capture(source)

    assert snapshot.source_kind is SourceKind.SINGLE_FILE
    assert snapshot.commit_hash is None
    assert set(snapshot.files) == {"Standalone.sol"}


def test_archive_snapshot_hashes_members_without_extraction(tmp_path: Path) -> None:
    source = tmp_path / "source.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("contracts/A.sol", "contract A {}")
        archive.writestr("../escape.sol", "contract Escape {}")

    with pytest.raises(SnapshotError, match="unsafe archive member"):
        SourceSnapshot.capture(source, source_kind=SourceKind.ARCHIVE)


def test_archive_and_explorer_export_source_kinds_are_supported(tmp_path: Path) -> None:
    archive_path = tmp_path / "safe.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("contracts/A.sol", "contract A {}")
    explorer = tmp_path / "explorer"
    explorer.mkdir()
    (explorer / "A.sol").write_text("contract A {}")

    archive_snapshot = SourceSnapshot.capture(archive_path, source_kind=SourceKind.ARCHIVE)
    explorer_snapshot = SourceSnapshot.capture(explorer, source_kind=SourceKind.EXPLORER_EXPORT)

    assert set(archive_snapshot.files) == {"contracts/A.sol"}
    assert explorer_snapshot.source_kind is SourceKind.EXPLORER_EXPORT


def test_git_identity_failure_is_fail_closed(target: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    original = subprocess.run

    def fail_rev_parse(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        command = args[0]
        if isinstance(command, list) and command[:2] == ["git", "rev-parse"]:
            raise subprocess.TimeoutExpired(command, 5)
        return original(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(subprocess, "run", fail_rev_parse)

    with pytest.raises(SnapshotError, match="git identity"):
        SourceSnapshot.capture(target)
