from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from forge_codegraph.domain import AstNode, ContractFact, JsonObject, SourceLocation


def fact_key(contract: ContractFact, kind: str, identity: int | str) -> str:
    unit = contract.compilation_unit_id or "legacy-unit"
    return f"solc:{unit}:{contract.source_path}:{contract.name}:{kind}:{identity}"


def walk(value: object) -> Iterator[AstNode]:
    if isinstance(value, dict):
        node = value
        if isinstance(node.get("nodeType"), str):
            yield node
        for child in node.values():
            yield from walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk(child)


def referenced_state_ids(value: object, state_ids: set[int]) -> set[int]:
    found: set[int] = set()
    for node in walk(value):
        reference = node.get("referencedDeclaration")
        if isinstance(reference, int) and reference in state_ids:
            found.add(reference)
    return found


def ast_location(node: dict[str, Any]) -> tuple[int | None, int | None]:
    src = node.get("src")
    if not isinstance(src, str):
        return None, None
    parts = src.split(":")
    try:
        return int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        return None, None


def source_location(
    contract: ContractFact,
    node: dict[str, Any],
    fallback: SourceLocation,
) -> SourceLocation:
    offset, length = ast_location(node)
    if offset is None or length is None:
        return fallback
    source_bytes = contract.source_bytes_by_path.get(fallback.file_path, contract.source_bytes)
    if not source_bytes:
        return SourceLocation(fallback.file_path, None, None, offset, length)
    prefix = source_bytes[:offset].decode("utf-8", errors="replace")
    return SourceLocation(
        fallback.file_path,
        prefix.count("\n") + 1,
        len(prefix.rsplit("\n", 1)[-1]),
        offset,
        length,
    )


def location_metadata(location: SourceLocation) -> JsonObject:
    return {
        "file": location.file_path,
        "line": location.line,
        "column": location.column,
        "offset": location.offset,
        "length": location.length,
    }
