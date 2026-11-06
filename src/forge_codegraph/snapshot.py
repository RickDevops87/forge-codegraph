from __future__ import annotations

import fnmatch
import hashlib
import json
import subprocess
import tarfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import IO


class SnapshotError(RuntimeError):
    """The source identity could not be established safely."""


class DirtySourceError(SnapshotError):
    """A Git source has local changes but dirty snapshots were not allowed."""


class SourceKind(StrEnum):
    GIT = "git"
    DIRECTORY = "directory"
    ARCHIVE = "archive"
    SINGLE_FILE = "single-file"
    EXPLORER_EXPORT = "explorer-export"
    STANDARD_JSON = "standard-json"


_EXCLUDED_PARTS = {".git", ".forge-codegraph", ".codegraph", "out", "cache", "__pycache__"}
_ARCHIVE_SUFFIXES = {".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz"}
_GIT_SOURCE_PATHSPEC = (
    ".",
    ":(exclude).forge-codegraph/**",
    ":(exclude).codegraph/**",
    ":(exclude)out/**",
    ":(exclude)cache/**",
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_hash(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return _sha256(encoded)


def _safe_relative(path: str) -> str:
    normalized = PurePosixPath(path.replace("\\", "/"))
    if normalized.is_absolute() or ".." in normalized.parts:
        raise SnapshotError(f"unsafe archive member path: {path}")
    clean = normalized.as_posix()
    if not clean or clean == ".":
        raise SnapshotError(f"unsafe archive member path: {path}")
    return clean


def _included(path: str) -> bool:
    return not any(part in _EXCLUDED_PARTS for part in PurePosixPath(path).parts)


def _matches_scope(path: str, scope_paths: tuple[str, ...]) -> bool:
    if not scope_paths:
        return True
    return any(
        path == pattern.rstrip("/")
        or path.startswith(f"{pattern.rstrip('/')}/")
        or fnmatch.fnmatchcase(path, pattern)
        for pattern in scope_paths
    )


def _git(root: Path, *arguments: str, timeout: float = 10.0) -> bytes:
    command = ["git", *arguments]
    try:
        completed = subprocess.run(
            command,
            cwd=root,
            check=True,
            capture_output=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise SnapshotError(
            f"git identity command failed closed: {' '.join(command)}: {error}"
        ) from error
    return completed.stdout


def _git_root_or_none(source: Path) -> Path | None:
    base = source if source.is_dir() else source.parent
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=base,
            check=False,
            capture_output=True,
            timeout=10.0,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SnapshotError(f"git identity detection failed closed: {error}") from error
    if completed.returncode == 0:
        return Path(completed.stdout.decode().strip())
    stderr = completed.stderr.decode(errors="replace").lower()
    if "not a git repository" in stderr:
        return None
    raise SnapshotError(
        f"git identity detection failed closed with exit {completed.returncode}: {stderr.strip()}"
    )


def _detect_kind(source: Path) -> SourceKind:
    if _git_root_or_none(source) is not None:
        return SourceKind.GIT
    if source.is_dir():
        return SourceKind.DIRECTORY
    suffixes = set(source.suffixes)
    if suffixes & _ARCHIVE_SUFFIXES:
        return SourceKind.ARCHIVE
    if source.suffix.lower() == ".json":
        try:
            raw = json.loads(source.read_text())
        except (OSError, json.JSONDecodeError):
            pass
        else:
            if isinstance(raw, dict) and isinstance(raw.get("sources"), dict):
                return SourceKind.STANDARD_JSON
    return SourceKind.SINGLE_FILE


def _hash_directory(root: Path, scope_paths: tuple[str, ...]) -> dict[str, str]:
    files: dict[str, str] = {}
    for candidate in sorted(path for path in root.rglob("*") if path.is_file()):
        relative = candidate.relative_to(root).as_posix()
        if _included(relative) and _matches_scope(relative, scope_paths):
            files[relative] = _sha256(candidate.read_bytes())
    return files


def _hash_git(root: Path, scope_paths: tuple[str, ...]) -> dict[str, str]:
    raw_paths = _git(
        root,
        "ls-files",
        "--cached",
        "--others",
        "--exclude-standard",
        "-z",
    )
    files: dict[str, str] = {}
    for raw_path in raw_paths.split(b"\0"):
        if not raw_path:
            continue
        relative = raw_path.decode("utf-8", errors="surrogateescape")
        candidate = root / relative
        if candidate.is_file() and _included(relative) and _matches_scope(relative, scope_paths):
            files[relative] = _sha256(candidate.read_bytes())
    return dict(sorted(files.items()))


def _hash_standard_json(source: Path, scope_paths: tuple[str, ...]) -> dict[str, str]:
    try:
        raw = json.loads(source.read_text())
    except (OSError, json.JSONDecodeError) as error:
        raise SnapshotError(f"invalid standard JSON source: {source}: {error}") from error
    sources = raw.get("sources") if isinstance(raw, dict) else None
    if not isinstance(sources, dict):
        raise SnapshotError(f"standard JSON source has no sources object: {source}")
    files: dict[str, str] = {}
    for path, entry in sorted(sources.items()):
        if not isinstance(path, str) or not isinstance(entry, dict):
            raise SnapshotError("standard JSON sources must map paths to objects")
        content = entry.get("content")
        if not isinstance(content, str):
            raise SnapshotError(f"standard JSON source has no embedded content: {path}")
        normalized = _safe_relative(path)
        if _matches_scope(normalized, scope_paths):
            files[normalized] = _sha256(content.encode())
    return files


def _hash_stream(
    members: list[tuple[str, IO[bytes]]], scope_paths: tuple[str, ...]
) -> dict[str, str]:
    files: dict[str, str] = {}
    for path, stream in members:
        normalized = _safe_relative(path)
        if _included(normalized) and _matches_scope(normalized, scope_paths):
            files[normalized] = _sha256(stream.read())
    return dict(sorted(files.items()))


def _hash_archive(source: Path, scope_paths: tuple[str, ...]) -> dict[str, str]:
    try:
        if zipfile.is_zipfile(source):
            with zipfile.ZipFile(source) as archive:
                zip_members = [
                    (member.filename, archive.open(member))
                    for member in archive.infolist()
                    if not member.is_dir()
                ]
                return _hash_stream(zip_members, scope_paths)
        if tarfile.is_tarfile(source):
            with tarfile.open(source) as archive:
                tar_members: list[tuple[str, IO[bytes]]] = []
                for member in archive.getmembers():
                    if not member.isfile():
                        continue
                    stream = archive.extractfile(member)
                    if stream is not None:
                        tar_members.append((member.name, stream))
                return _hash_stream(tar_members, scope_paths)
    except (OSError, tarfile.TarError, zipfile.BadZipFile) as error:
        raise SnapshotError(f"could not read source archive {source}: {error}") from error
    raise SnapshotError(f"unsupported or invalid source archive: {source}")


def _dirty_digest(root: Path) -> str | None:
    status = _git(root, "status", "--porcelain=v1", "-z", "--", *_GIT_SOURCE_PATHSPEC)
    if not status:
        return None
    staged = _git(
        root,
        "diff",
        "--cached",
        "--binary",
        "--no-ext-diff",
        "--",
        *_GIT_SOURCE_PATHSPEC,
    )
    unstaged = _git(
        root,
        "diff",
        "--binary",
        "--no-ext-diff",
        "--",
        *_GIT_SOURCE_PATHSPEC,
    )
    untracked_paths = _git(
        root,
        "ls-files",
        "--others",
        "--exclude-standard",
        "-z",
        "--",
        *_GIT_SOURCE_PATHSPEC,
    ).split(b"\0")
    untracked: list[tuple[str, str]] = []
    for raw_path in untracked_paths:
        if not raw_path:
            continue
        path = raw_path.decode("utf-8", errors="surrogateescape")
        candidate = root / path
        if candidate.is_file():
            untracked.append((path, _sha256(candidate.read_bytes())))
    return _canonical_hash(
        {
            "status": status.hex(),
            "staged": _sha256(staged),
            "unstaged": _sha256(unstaged),
            "untracked": sorted(untracked),
        }
    )


@dataclass(frozen=True)
class ScopeManifest:
    paths: tuple[str, ...]
    files: tuple[str, ...]
    metadata: dict[str, str]
    hash: str

    @classmethod
    def create(
        cls,
        paths: tuple[str, ...],
        files: dict[str, str],
        metadata: dict[str, str] | None = None,
    ) -> ScopeManifest:
        normalized = tuple(sorted({_safe_relative(path) for path in paths}))
        selected = tuple(sorted(path for path in files if _matches_scope(path, normalized)))
        normalized_metadata = dict(sorted((metadata or {}).items()))
        return cls(
            paths=normalized,
            files=selected,
            metadata=normalized_metadata,
            hash=_canonical_hash(
                {
                    "paths": normalized,
                    "files": selected,
                    "metadata": normalized_metadata,
                }
            ),
        )


@dataclass(frozen=True)
class SourceSnapshot:
    id: str
    engagement_id: str
    source_kind: SourceKind
    origin: str
    root: str
    files: dict[str, str]
    source_manifest_hash: str
    scope: ScopeManifest
    commit_hash: str | None
    dirty_digest: str | None
    compiler_artifact_hashes: dict[str, str]
    codegraph_boundary_hashes: dict[str, str]
    remote: str | None
    acquired_at: str

    @classmethod
    def capture(
        cls,
        source: Path,
        *,
        source_kind: SourceKind | str | None = None,
        allow_dirty: bool = False,
        scope_paths: tuple[str, ...] = (),
        compiler_artifact_hashes: dict[str, str] | None = None,
        codegraph_boundary_hashes: dict[str, str] | None = None,
        engagement_id: str | None = None,
        scope_metadata: dict[str, str] | None = None,
    ) -> SourceSnapshot:
        source = source.expanduser().resolve()
        if not source.exists():
            raise SnapshotError(f"source does not exist: {source}")
        kind = _detect_kind(source) if source_kind is None else SourceKind(source_kind)
        commit_hash: str | None = None
        dirty_digest: str | None = None
        remote: str | None = None

        if kind is SourceKind.GIT:
            base = source if source.is_dir() else source.parent
            root = Path(_git(base, "rev-parse", "--show-toplevel").decode().strip())
            commit_hash = _git(root, "rev-parse", "HEAD").decode().strip()
            if not commit_hash:
                raise SnapshotError("git identity returned an empty commit hash")
            dirty_digest = _dirty_digest(root)
            if dirty_digest is not None and not allow_dirty:
                raise DirtySourceError(
                    "Git source has local changes; pass --allow-dirty to capture them"
                )
            try:
                remote_value = _git(root, "remote", "get-url", "origin").decode().strip()
            except SnapshotError:
                remote_value = ""
            remote = remote_value or None
            files = _hash_git(root, scope_paths=())
        elif kind in {SourceKind.DIRECTORY, SourceKind.EXPLORER_EXPORT}:
            if not source.is_dir():
                raise SnapshotError(f"{kind.value} source must be a directory: {source}")
            root = source
            files = _hash_directory(root, scope_paths=())
        elif kind is SourceKind.ARCHIVE:
            if not source.is_file():
                raise SnapshotError(f"archive source must be a file: {source}")
            root = source.parent
            files = _hash_archive(source, scope_paths=())
        elif kind is SourceKind.STANDARD_JSON:
            root = source.parent
            files = _hash_standard_json(source, scope_paths=())
        else:
            if not source.is_file():
                raise SnapshotError(f"single-file source must be a file: {source}")
            root = source.parent
            files = {source.name: _sha256(source.read_bytes())}

        engagement = engagement_id or f"engagement_{_sha256(str(source).encode())[:24]}"
        scope = ScopeManifest.create(scope_paths, files, scope_metadata)
        source_manifest_hash = _canonical_hash(files)
        compiler_hashes = dict(sorted((compiler_artifact_hashes or {}).items()))
        codegraph_hashes = dict(sorted((codegraph_boundary_hashes or {}).items()))
        identity = {
            "kind": kind.value,
            "engagement_id": engagement,
            "origin": str(source),
            "source_manifest_hash": source_manifest_hash,
            "scope_manifest_hash": scope.hash,
            "commit_hash": commit_hash,
            "dirty_digest": dirty_digest,
            "compiler_artifact_hashes": compiler_hashes,
            "codegraph_boundary_hashes": codegraph_hashes,
        }
        return cls(
            id=f"snapshot_{_canonical_hash(identity)[:24]}",
            engagement_id=engagement,
            source_kind=kind,
            origin=str(source),
            root=str(root),
            files=files,
            source_manifest_hash=source_manifest_hash,
            scope=scope,
            commit_hash=commit_hash,
            dirty_digest=dirty_digest,
            compiler_artifact_hashes=compiler_hashes,
            codegraph_boundary_hashes=codegraph_hashes,
            remote=remote,
            acquired_at=datetime.now(UTC).isoformat(),
        )
