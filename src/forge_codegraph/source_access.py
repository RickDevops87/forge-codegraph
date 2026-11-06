from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from forge_codegraph.adapters.compiler import ArtifactError, CompilerArtifactAdapter
from forge_codegraph.db import SecurityGraph


class SourceAccessError(ValueError):
    """A source access request violates the fixed snapshot/scope boundary."""


@dataclass(frozen=True)
class SourceManifestEntry:
    stable_key: str
    category: str
    name: str
    file_path: str
    file_hash: str
    compilation_unit_id: str | None
    ast_id: int | None
    start_offset: int | None
    end_offset: int | None
    start_line: int | None
    end_line: int | None
    compiler_kind: str | None = None
    visibility: str | None = None
    state_mutability: str | None = None


@dataclass(frozen=True)
class SourceManifestRelationship:
    source_key: str
    target_key: str | None
    relationship: str
    file_path: str
    line: int | None
    column: int | None


@dataclass(frozen=True)
class SourceManifest:
    snapshot_id: str
    scope_id: str
    files: tuple[str, ...]
    entries: tuple[SourceManifestEntry, ...]
    relationships: tuple[SourceManifestRelationship, ...]
    gaps: tuple[str, ...]
    truncated: bool = False


@dataclass(frozen=True)
class SourceRead:
    snapshot_id: str
    scope_id: str
    file_path: str
    file_hash: str
    text: str
    start_offset: int
    end_offset: int
    start_line: int
    end_line: int
    ast_id: int | None = None


@dataclass(frozen=True)
class _CompilerSpan:
    compilation_unit_id: str
    ast_id: int
    file_path: str
    start_offset: int | None
    end_offset: int | None
    start_line: int | None
    compiler_kind: str | None
    visibility: str | None = None
    state_mutability: str | None = None


class _SourceBoundary:
    def __init__(self, graph: SecurityGraph, snapshot_id: str, scope_id: str) -> None:
        if not snapshot_id or not scope_id:
            raise SourceAccessError("snapshot and scope are required")
        row = graph.query(
            """
            SELECT snapshot.source_root
            FROM scopes AS scope
            JOIN source_snapshots AS snapshot ON snapshot.id=scope.snapshot_id
            WHERE snapshot.id=? AND scope.id=? AND scope.snapshot_id=snapshot.id
            """,
            (snapshot_id, scope_id),
        )
        if not row:
            raise SourceAccessError("snapshot and scope do not match")
        try:
            source_root = Path(str(row[0][0])).expanduser().resolve(strict=True)
        except OSError as exc:
            raise SourceAccessError("snapshot source root is unavailable") from exc
        if not source_root.is_dir():
            raise SourceAccessError("snapshot source root is unavailable")
        self.graph = graph
        self.snapshot_id = snapshot_id
        self.scope_id = scope_id
        self.source_root = source_root

    def file_record(self, file_path: str) -> tuple[Path, str]:
        normalized = self._normalize_file_path(file_path)
        row = self.graph.query(
            """
            SELECT content_hash, in_scope
            FROM snapshot_files
            WHERE snapshot_id=? AND file_path=?
            """,
            (self.snapshot_id, normalized),
        )
        if not row:
            raise SourceAccessError(f"unknown snapshot source file: {normalized}")
        expected_hash, in_scope = row[0]
        if int(in_scope) != 1:
            raise SourceAccessError(f"source file is outside scope: {normalized}")
        candidate = self.source_root.joinpath(*PurePosixPath(normalized).parts)
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise SourceAccessError(f"snapshot source file is unavailable: {normalized}") from exc
        if not resolved.is_file() or not resolved.is_relative_to(self.source_root):
            raise SourceAccessError(f"unsafe source path: {normalized}")
        return resolved, str(expected_hash)

    @staticmethod
    def _normalize_file_path(file_path: str) -> str:
        if not file_path or "\\" in file_path:
            raise SourceAccessError("unsafe source path")
        pure = PurePosixPath(file_path)
        if pure.is_absolute() or ".." in pure.parts or "." in pure.parts:
            raise SourceAccessError("unsafe source path")
        normalized = pure.as_posix()
        if normalized != file_path:
            raise SourceAccessError("unsafe source path")
        return normalized

    def verified_bytes(self, file_path: str) -> tuple[str, bytes, str]:
        normalized = self._normalize_file_path(file_path)
        path, expected_hash = self.file_record(normalized)
        raw = path.read_bytes()
        actual_hash = hashlib.sha256(raw).hexdigest()
        if actual_hash != expected_hash:
            raise SourceAccessError(f"source hash mismatch for {normalized}")
        return normalized, raw, expected_hash

    def in_scope_files(self) -> tuple[tuple[str, str], ...]:
        rows = self.graph.query(
            """
            SELECT file_path, content_hash
            FROM snapshot_files
            WHERE snapshot_id=? AND in_scope=1
            ORDER BY file_path
            """,
            (self.snapshot_id,),
        )
        return tuple((str(path), str(digest)) for path, digest in rows)

    def compiler_spans(self) -> tuple[dict[tuple[str, int], _CompilerSpan], tuple[str, ...]]:
        rows = self.graph.query(
            """
            SELECT id, artifact_path, artifact_hash
            FROM compilation_units
            WHERE snapshot_id=?
            ORDER BY id
            """,
            (self.snapshot_id,),
        )
        if not rows:
            return {}, ("compiler-artifacts-missing",)

        paths: list[Path] = []
        expected_by_path: dict[Path, str] = {}
        for _unit_id, raw_path, expected_hash in rows:
            path = Path(str(raw_path))
            if not path.is_absolute():
                path = self.source_root / path
            try:
                path = path.resolve(strict=True)
            except OSError as exc:
                raise SourceAccessError("compiler artifact is unavailable") from exc
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != str(expected_hash):
                raise SourceAccessError("compiler artifact hash mismatch")
            paths.append(path)
            expected_by_path[path] = str(expected_hash)

        try:
            bundle = CompilerArtifactAdapter(self.source_root, paths).load()
        except (ArtifactError, OSError, ValueError) as exc:
            raise SourceAccessError(f"compiler artifact load failed: {exc}") from exc

        spans: dict[tuple[str, int], _CompilerSpan] = {}
        for contract in bundle.contracts:
            unit_id = contract.compilation_unit_id
            if unit_id is None:
                continue
            self._add_span(
                spans,
                unit_id,
                contract.ast_id,
                contract.source_path,
                contract.location.offset,
                contract.location.length,
                contract.location.line,
                contract.contract_kind,
            )
            for function in contract.functions:
                self._add_span(
                    spans,
                    unit_id,
                    function.ast_id,
                    function.location.file_path,
                    function.location.offset,
                    function.location.length,
                    function.location.line,
                    function.kind,
                    function.visibility,
                    function.mutability,
                )
            for modifier in contract.modifiers:
                self._add_span(
                    spans,
                    unit_id,
                    modifier.ast_id,
                    modifier.location.file_path,
                    modifier.location.offset,
                    modifier.location.length,
                    modifier.location.line,
                    "modifier",
                )
            for variable in contract.variables:
                self._add_span(
                    spans,
                    unit_id,
                    variable.ast_id,
                    variable.location.file_path,
                    variable.location.offset,
                    variable.location.length,
                    variable.location.line,
                    "state_variable",
                    variable.visibility,
                )
        return spans, tuple(sorted(str(gap) for gap in bundle.coverage_gaps))

    @staticmethod
    def _add_span(
        spans: dict[tuple[str, int], _CompilerSpan],
        unit_id: str,
        ast_id: int,
        file_path: str,
        offset: int | None,
        length: int | None,
        line: int | None,
        compiler_kind: str | None,
        visibility: str | None = None,
        state_mutability: str | None = None,
    ) -> None:
        end_offset = None if offset is None or length is None else offset + length
        spans[(unit_id, ast_id)] = _CompilerSpan(
            compilation_unit_id=unit_id,
            ast_id=ast_id,
            file_path=file_path,
            start_offset=offset,
            end_offset=end_offset,
            start_line=line,
            compiler_kind=compiler_kind,
            visibility=visibility,
            state_mutability=state_mutability,
        )


def _compiler_gap_is_scope_relevant(gap: str, file_scope: dict[str, bool]) -> bool:
    for file_path, in_scope in file_scope.items():
        if gap.startswith(f"{file_path}:"):
            return in_scope
    return True


class SourceManifestService:
    """Read compiler-backed source structure for one immutable snapshot/scope."""

    def __init__(self, graph: SecurityGraph, snapshot_id: str, scope_id: str) -> None:
        self._boundary = _SourceBoundary(graph, snapshot_id, scope_id)

    def manifest(self, max_items: int = 1000) -> SourceManifest:
        if not 1 <= max_items <= 5000:
            raise SourceAccessError("max_items must be between 1 and 5000")
        graph = self._boundary.graph
        spans, compiler_gaps = self._boundary.compiler_spans()
        file_hashes = dict(self._boundary.in_scope_files())
        file_scope = {
            str(file_path): int(in_scope) == 1
            for file_path, in_scope in graph.query(
                "SELECT file_path, in_scope FROM snapshot_files WHERE snapshot_id=?",
                (self._boundary.snapshot_id,),
            )
        }
        rows = graph.query(
            """
            SELECT stable_key, category, name, file_path, compilation_unit_id, metadata_json
            FROM security_nodes
            WHERE snapshot_id=? AND scope_id=? AND in_scope=1 AND file_path IS NOT NULL
              AND category IN (
                'contract','interface','library','function','modifier','state_variable'
              )
            ORDER BY stable_key
            """,
            (self._boundary.snapshot_id, self._boundary.scope_id),
        )

        entries: list[SourceManifestEntry] = []
        gaps = [gap for gap in compiler_gaps if _compiler_gap_is_scope_relevant(gap, file_scope)]
        for stable_key, category, name, file_path, unit_id, metadata_json in rows:
            metadata = _json_object(metadata_json)
            ast_id = metadata.get("ast_id")
            if isinstance(ast_id, bool) or not isinstance(ast_id, int):
                continue
            file_path_text = str(file_path)
            file_hash = file_hashes.get(file_path_text)
            if file_hash is None:
                raise SourceAccessError("compiler node is outside the snapshot source scope")
            unit_text = str(unit_id) if unit_id is not None else None
            span = spans.get((unit_text, ast_id)) if unit_text is not None else None
            if span is None or span.file_path != file_path_text:
                gaps.append(f"compiler-span-missing:{stable_key}")
                start_offset = end_offset = start_line = end_line = None
                compiler_kind = visibility = state_mutability = None
            else:
                compiler_kind = span.compiler_kind
                visibility = span.visibility
                state_mutability = span.state_mutability
                start_offset = span.start_offset
                end_offset = span.end_offset
                start_line = span.start_line
                if span.start_offset is not None and span.end_offset is not None:
                    try:
                        end_line = _end_line_for_span(
                            self._boundary,
                            file_path_text,
                            span.start_offset,
                            span.end_offset,
                        )
                    except SourceAccessError:
                        gaps.append(f"compiler-span-invalid:{stable_key}")
                        start_offset = end_offset = start_line = end_line = None
                else:
                    end_line = None
            entries.append(
                SourceManifestEntry(
                    stable_key=str(stable_key),
                    category=str(category),
                    name=str(name),
                    file_path=file_path_text,
                    file_hash=file_hash,
                    compilation_unit_id=unit_text,
                    ast_id=ast_id,
                    start_offset=start_offset,
                    end_offset=end_offset,
                    start_line=start_line,
                    end_line=end_line,
                    compiler_kind=compiler_kind,
                    visibility=visibility,
                    state_mutability=state_mutability,
                )
            )

        relationship_rows = graph.query(
            """
            SELECT source.stable_key, target.stable_key, edge.relationship,
                   edge.file_path, edge.line, edge.column_no
            FROM security_edges AS edge
            JOIN security_nodes AS source ON source.id=edge.source_node_id
            LEFT JOIN security_nodes AS target ON target.id=edge.target_node_id
            WHERE edge.snapshot_id=? AND edge.scope_id=? AND edge.in_scope=1
            ORDER BY source.stable_key, edge.relationship, target.stable_key, edge.id
            """,
            (self._boundary.snapshot_id, self._boundary.scope_id),
        )
        relationships = [
            SourceManifestRelationship(
                source_key=str(source_key),
                target_key=str(target_key) if target_key is not None else None,
                relationship=str(relationship),
                file_path=str(file_path),
                line=int(line) if line is not None else None,
                column=int(column) if column is not None else None,
            )
            for source_key, target_key, relationship, file_path, line, column in relationship_rows
        ]

        truncated = len(entries) > max_items or len(relationships) > max_items
        return SourceManifest(
            snapshot_id=self._boundary.snapshot_id,
            scope_id=self._boundary.scope_id,
            files=tuple(sorted(file_hashes)),
            entries=tuple(entries[:max_items]),
            relationships=tuple(relationships[:max_items]),
            gaps=tuple(sorted(set(gaps))),
            truncated=truncated,
        )


class SourceReadService:
    """Return exact source bytes/text after snapshot, scope, path, and hash checks."""

    _MAX_RANGE_CHARACTERS = 20_000

    def __init__(self, graph: SecurityGraph, snapshot_id: str, scope_id: str) -> None:
        self._boundary = _SourceBoundary(graph, snapshot_id, scope_id)

    def read_file(self, file_path: str, max_characters: int = 20_000) -> SourceRead:
        if max_characters < 1:
            raise SourceAccessError("character limit must be positive")
        normalized, raw, file_hash = self._boundary.verified_bytes(file_path)
        text = _decode_utf8(raw, normalized)
        if len(text) > max_characters:
            raise SourceAccessError("source read exceeds character limit")
        return SourceRead(
            snapshot_id=self._boundary.snapshot_id,
            scope_id=self._boundary.scope_id,
            file_path=normalized,
            file_hash=file_hash,
            text=text,
            start_offset=0,
            end_offset=len(raw),
            start_line=1,
            end_line=_line_for_offset(raw, len(raw)),
        )

    def read_range(
        self,
        file_path: str,
        start_offset: int,
        end_offset: int,
        *,
        ast_id: int | None = None,
    ) -> SourceRead:
        normalized, raw, file_hash = self._boundary.verified_bytes(file_path)
        if (
            start_offset < 0
            or end_offset <= start_offset
            or start_offset > len(raw)
            or end_offset > len(raw)
        ):
            raise SourceAccessError("invalid source range")
        if ast_id is not None:
            self._verify_ast_range(normalized, start_offset, end_offset, ast_id)
        segment = raw[start_offset:end_offset]
        text = _decode_utf8(segment, normalized)
        if len(text) > self._MAX_RANGE_CHARACTERS:
            raise SourceAccessError("source read exceeds character limit")
        return SourceRead(
            snapshot_id=self._boundary.snapshot_id,
            scope_id=self._boundary.scope_id,
            file_path=normalized,
            file_hash=file_hash,
            text=text,
            start_offset=start_offset,
            end_offset=end_offset,
            start_line=_line_for_offset(raw, start_offset),
            end_line=_line_for_offset(raw, end_offset),
            ast_id=ast_id,
        )

    def _verify_ast_range(
        self, file_path: str, start_offset: int, end_offset: int, ast_id: int
    ) -> None:
        manifest = SourceManifestService(
            self._boundary.graph,
            snapshot_id=self._boundary.snapshot_id,
            scope_id=self._boundary.scope_id,
        ).manifest(max_items=5000)
        spans = {
            (entry.start_offset, entry.end_offset)
            for entry in manifest.entries
            if entry.file_path == file_path
            and entry.ast_id == ast_id
            and entry.start_offset is not None
            and entry.end_offset is not None
        }
        if not spans:
            raise SourceAccessError("compiler AST reference is unknown")
        if len(spans) != 1:
            raise SourceAccessError("compiler AST reference is ambiguous")
        if (start_offset, end_offset) not in spans:
            raise SourceAccessError("source range does not match compiler AST reference")


def _json_object(raw: object) -> dict[str, Any]:
    if not isinstance(raw, str):
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def _decode_utf8(raw: bytes, file_path: str) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SourceAccessError(f"source is not UTF-8: {file_path}") from exc


def _line_for_offset(raw: bytes, offset: int) -> int:
    return raw[:offset].count(b"\n") + 1


def _end_line_for_span(
    boundary: _SourceBoundary,
    file_path: str,
    start_offset: int,
    end_offset: int,
) -> int:
    _normalized, raw, _digest = boundary.verified_bytes(file_path)
    if start_offset < 0 or end_offset < start_offset or end_offset > len(raw):
        raise SourceAccessError("compiler source range is invalid")
    return _line_for_offset(raw, end_offset)
