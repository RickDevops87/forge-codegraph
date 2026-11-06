from __future__ import annotations

import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from pathlib import Path

from forge_codegraph.domain import (
    CodeGraphEdge,
    CodeGraphFile,
    CodeGraphNode,
    UnresolvedReference,
)


class IncompatibleCodeGraphSchema(ValueError):
    """The supplied upstream database does not match the supported contract."""


class CodeGraphAdapter:
    REQUIRED: dict[str, set[str]] = {
        "nodes": {
            "id",
            "kind",
            "name",
            "qualified_name",
            "file_path",
            "language",
            "start_line",
            "end_line",
            "start_column",
            "end_column",
            "signature",
        },
        "edges": {"source", "target", "kind", "line", "col", "provenance", "metadata"},
        "files": {"path", "content_hash", "language", "node_count", "errors"},
        "unresolved_refs": {
            "from_node_id",
            "reference_name",
            "reference_kind",
            "file_path",
            "line",
            "col",
            "status",
        },
        "schema_versions": {"version"},
    }

    def __init__(self, path: Path) -> None:
        self.path = path.resolve(strict=True)
        self._temporary_directory = tempfile.TemporaryDirectory(prefix="forge-codegraph-readonly-")
        temporary_root = Path(self._temporary_directory.name)
        query_path = temporary_root / self.path.name
        for candidate in (
            self.path,
            Path(f"{self.path}-wal"),
            Path(f"{self.path}-shm"),
        ):
            if candidate.is_file():
                shutil.copy2(candidate, temporary_root / candidate.name)
        uri = query_path.as_uri() + "?mode=ro"
        self.connection = sqlite3.connect(uri, uri=True)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA query_only=ON")
        try:
            self._validate()
        except Exception:
            self.connection.close()
            self._temporary_directory.cleanup()
            raise
        row = self.connection.execute(
            "SELECT MAX(version) AS version FROM schema_versions"
        ).fetchone()
        self.schema_version = int(row["version"]) if row and row["version"] is not None else 0

    def _validate(self) -> None:
        existing = {
            str(row["name"])
            for row in self.connection.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','view')"
            )
        }
        problems: list[str] = []
        for table, required in self.REQUIRED.items():
            if table not in existing:
                problems.append(f"missing table {table}")
                continue
            columns = {
                str(row["name"]) for row in self.connection.execute(f"PRAGMA table_info({table})")
            }
            missing = sorted(required - columns)
            if missing:
                problems.append(f"missing {table} columns: {', '.join(missing)}")
        if problems:
            raise IncompatibleCodeGraphSchema("; ".join(problems))

    def nodes(self) -> Iterator[CodeGraphNode]:
        sql = """
          SELECT id, kind, name, qualified_name, file_path, language, start_line,
                 end_line, start_column, end_column, signature
          FROM nodes ORDER BY id
        """
        for row in self.connection.execute(sql):
            yield CodeGraphNode(**dict(row))

    def edges(self) -> Iterator[CodeGraphEdge]:
        sql = """
          SELECT source, target, kind, line, col AS column, provenance, metadata
          FROM edges ORDER BY id
        """
        for row in self.connection.execute(sql):
            yield CodeGraphEdge(**dict(row))

    def files(self) -> Iterator[CodeGraphFile]:
        sql = "SELECT path, content_hash, language, node_count, errors FROM files ORDER BY path"
        for row in self.connection.execute(sql):
            yield CodeGraphFile(**dict(row))

    def unresolved_references(self) -> Iterator[UnresolvedReference]:
        sql = """
          SELECT from_node_id, reference_name, reference_kind, file_path,
                 line, col AS column, status
          FROM unresolved_refs ORDER BY id
        """
        for row in self.connection.execute(sql):
            yield UnresolvedReference(**dict(row))

    def __enter__(self) -> CodeGraphAdapter:
        return self

    def __exit__(self, *_args: object) -> None:
        self.connection.close()
        self._temporary_directory.cleanup()
