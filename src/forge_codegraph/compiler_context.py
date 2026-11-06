from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from forge_codegraph.domain import CompilerBundle


class CompilerEvidenceState(StrEnum):
    VERIFIED = "verified"
    RESOLVED = "resolved"
    DECLARED_ONLY = "declared-only"
    AMBIGUOUS = "ambiguous"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class CompilerFeatures:
    overflow_reverts: bool
    unchecked_keyword: bool
    custom_errors: bool
    user_defined_value_types: bool
    transient_storage: bool
    eof_format: bool


@dataclass(frozen=True)
class CompilerContext:
    compiler_version: str
    pragma_constraints: dict[str, str] = field(default_factory=dict)
    optimizer: dict[str, object] = field(default_factory=dict)
    evm_version: str | None = None
    build_info_paths: tuple[str, ...] = ()
    artifact_hashes: dict[str, str] = field(default_factory=dict)
    state: CompilerEvidenceState = CompilerEvidenceState.UNKNOWN
    gaps: tuple[str, ...] = ()
    features: CompilerFeatures = field(default_factory=lambda: _features_for("0.0.0"))

    @classmethod
    def from_version(cls, version: str) -> CompilerContext:
        return cls(
            compiler_version=version,
            state=CompilerEvidenceState.VERIFIED,
            features=_features_for(version),
        )

    @classmethod
    def from_bundle(cls, bundle: CompilerBundle, target: Path) -> CompilerContext:
        versions = {
            unit.compiler_version
            for unit in bundle.compilation_units
            if unit.compiler_version and unit.compiler_version != "unknown"
        }
        gaps = list(bundle.coverage_gaps)
        if not versions:
            version, state = "unknown", CompilerEvidenceState.UNKNOWN
        elif len(versions) > 1:
            version = ",".join(sorted(versions))
            state = CompilerEvidenceState.AMBIGUOUS
            gaps.append(f"multiple compiler versions apply: {version}")
        else:
            version, state = next(iter(versions)), CompilerEvidenceState.VERIFIED

        unit = bundle.compilation_units[0] if bundle.compilation_units else None
        settings = unit.settings if unit else {}
        optimizer_raw = settings.get("optimizer", {})
        optimizer: dict[str, object] = (
            cast(dict[str, object], dict(optimizer_raw)) if isinstance(optimizer_raw, dict) else {}
        )
        pragma_constraints: dict[str, str] = {}
        for source_path in sorted({c.source_path for c in bundle.contracts}):
            path = target / source_path
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace")
                match = re.search(r"pragma\s+solidity\s+([^;]+);", text)
                if match:
                    pragma_constraints[source_path] = match.group(1).strip()
        if not pragma_constraints:
            gaps.append("no Solidity pragma declarations were observed")
        evm = settings.get("evmVersion")
        return cls(
            compiler_version=version,
            pragma_constraints=pragma_constraints,
            optimizer=optimizer,
            evm_version=str(evm) if evm is not None else None,
            build_info_paths=tuple(str(p) for p in bundle.build_info_paths),
            artifact_hashes=dict(bundle.artifact_hashes),
            state=state,
            gaps=tuple(dict.fromkeys(gaps)),
            features=(
                _features_for(version)
                if state is not CompilerEvidenceState.UNKNOWN
                else _features_for("0.0.0")
            ),
        )


def _version_tuple(raw: str) -> tuple[int, int, int]:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", raw)
    return cast(tuple[int, int, int], tuple(int(x) for x in match.groups())) if match else (0, 0, 0)


def _features_for(version: str) -> CompilerFeatures:
    v = _version_tuple(version)
    return CompilerFeatures(
        overflow_reverts=v >= (0, 8, 0),
        unchecked_keyword=v >= (0, 8, 0),
        custom_errors=v >= (0, 8, 4),
        user_defined_value_types=v >= (0, 8, 8),
        transient_storage=v >= (0, 8, 24),
        eof_format=v >= (0, 8, 27),
    )
