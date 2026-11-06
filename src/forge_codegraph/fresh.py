from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import tomllib
from collections import deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, cast


class FreshIngestionError(RuntimeError):
    """Fresh repository ingestion cannot proceed deterministically."""

    def __init__(self, message: str, *, evidence_path: Path | None = None) -> None:
        super().__init__(message)
        self.evidence_path = evidence_path


class DiscoveryError(FreshIngestionError):
    """The supplied directory is not a supported Solidity repository layout."""


class CompilationError(FreshIngestionError):
    """The controlled local compiler invocation failed."""


class MissingCompilerError(CompilationError):
    """The requested local Solidity compiler executable is unavailable."""


class UnsupportedCompilerVersionError(CompilationError):
    """The repository requests Solidity versions outside the Phase 2 compiler policy."""


class MissingDependencyError(CompilationError):
    """An import remapping points to a dependency that is absent locally."""


class UnresolvedImportError(CompilationError):
    """A Solidity import cannot be resolved from local deterministic inputs."""


@dataclass(frozen=True)
class FreshRepository:
    root: Path
    source_files: tuple[str, ...]
    source_roots: tuple[str, ...]
    import_roots: tuple[str, ...]
    remappings: tuple[str, ...]
    imports: tuple[tuple[str, str, str], ...]
    foundry_toml: Path | None = None
    remappings_file: Path | None = None
    compiler_version: str | None = None
    optimizer_enabled: bool = False
    optimizer_runs: int = 200


@dataclass(frozen=True)
class FreshBuild:
    build_info_path: Path
    standard_json_path: Path
    evidence_path: Path
    compiler_version: str
    compiler_long_version: str


_KNOWN_ROOT_ORDER = ("src", "contracts", "lib", "test", "script")
_EXCLUDED_PARTS = {".git", ".forge-codegraph", ".codegraph", "out", "cache", "__pycache__"}
_IMPORT_RE = re.compile(r"import\s+(?:(?:[^;'\"]+?)\s+from\s+)?[\"']([^\"']+)[\"']", re.S)
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _safe_relative(path: str) -> str:
    raw = path.replace("\\", "/")
    normalized = PurePosixPath(posixpath.normpath(raw))
    if (
        normalized.is_absolute()
        or normalized == PurePosixPath("..")
        or str(normalized).startswith("../")
    ):
        raise DiscoveryError(f"unsafe repository path: {path}")
    value = normalized.as_posix()
    if not value or value == ".":
        raise DiscoveryError(f"unsafe repository path: {path}")
    return value


def _is_included(path: str) -> bool:
    return not any(part in _EXCLUDED_PARTS for part in PurePosixPath(path).parts)


def _load_foundry_config(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise DiscoveryError(f"malformed foundry.toml: {error}") from error
    profile = raw.get("profile", {})
    if isinstance(profile, dict):
        default = profile.get("default", {})
        if isinstance(default, dict):
            return cast(dict[str, Any], default)
    return {}


def _string_setting(config: dict[str, Any], key: str) -> str | None:
    value = config.get(key)
    return value if isinstance(value, str) and value else None


def _bool_setting(config: dict[str, Any], key: str, default: bool) -> bool:
    value = config.get(key)
    return value if isinstance(value, bool) else default


def _int_setting(config: dict[str, Any], key: str, default: int) -> int:
    value = config.get(key)
    return value if isinstance(value, int) else default


def _configured_roots(config: dict[str, Any]) -> tuple[str, ...]:
    roots: list[str] = []
    for key in ("src", "test", "script"):
        value = _string_setting(config, key)
        if value:
            roots.append(_safe_relative(value))
    roots.extend(_library_roots(config))
    return tuple(dict.fromkeys(roots))


def _library_roots(config: dict[str, Any]) -> tuple[str, ...]:
    roots = ["lib"]
    libs = config.get("libs")
    if isinstance(libs, list):
        roots.extend(_safe_relative(item) for item in libs if isinstance(item, str) and item)
    elif isinstance(libs, str) and libs:
        roots.append(_safe_relative(libs))
    return tuple(dict.fromkeys(roots))


def _forge_executable() -> str | None:
    executable = shutil.which("forge")
    if executable is not None:
        return executable
    installed = Path.home() / ".foundry" / "bin" / "forge"
    return str(installed) if installed.is_file() and os.access(installed, os.X_OK) else None


def _read_remappings(path: Path, config: dict[str, Any]) -> tuple[str, ...]:
    forge = _forge_executable() if (path.parent / "foundry.toml").is_file() else None
    if forge is not None:
        try:
            completed = subprocess.run(
                [forge, "remappings", "--root", str(path.parent), "--profile", "default"],
                cwd=path.parent,
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise DiscoveryError(f"Foundry remapping discovery failed: {error}") from error
        if completed.returncode != 0:
            raise DiscoveryError(
                f"Foundry remapping discovery failed (exit {completed.returncode}): "
                f"{completed.stderr.strip()[:1000]}"
            )
        effective = tuple(line.strip() for line in completed.stdout.splitlines() if line.strip())
        for remapping in effective:
            _split_remapping(remapping)
        return effective

    remappings: list[str] = []
    raw_config = config.get("remappings")
    if isinstance(raw_config, list):
        remappings.extend(item for item in raw_config if isinstance(item, str) and "=" in item)
    elif isinstance(raw_config, str) and "=" in raw_config:
        remappings.append(raw_config)
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            clean = line.strip()
            if clean and not clean.startswith("#") and "=" in clean:
                remappings.append(clean)
    return tuple(remappings)


def _ordered_existing_roots(root: Path, configured: tuple[str, ...]) -> tuple[str, ...]:
    candidates: list[str] = []
    for known in _KNOWN_ROOT_ORDER:
        if (root / known).is_dir():
            candidates.append(known)
    for item in configured:
        if (root / item).is_dir():
            candidates.append(item)
    return tuple(dict.fromkeys(candidates))


def _source_files(
    root: Path, roots: tuple[str, ...], *, excluded_roots: tuple[str, ...] = ()
) -> tuple[str, ...]:
    files: set[str] = set()
    for source_root in roots:
        if any(PurePosixPath(source_root).is_relative_to(path) for path in excluded_roots):
            continue
        base = root / source_root
        if not base.is_dir():
            continue
        for candidate in base.rglob("*.sol"):
            relative = candidate.relative_to(root).as_posix()
            if _is_included(relative) and not any(
                PurePosixPath(relative).is_relative_to(path) for path in excluded_roots
            ):
                files.add(relative)
    for candidate in root.glob("*.sol"):
        relative = candidate.relative_to(root).as_posix()
        if _is_included(relative):
            files.add(relative)
    return tuple(sorted(files))


def _strip_solidity_comments(text: str) -> str:
    result: list[str] = []
    index = 0
    quote: str | None = None

    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""

        if quote is not None:
            result.append(char)

            if char == "\\" and index + 1 < len(text):
                index += 1
                result.append(text[index])
            elif char == quote:
                quote = None

            index += 1
            continue

        if char in {'"', "'"}:
            quote = char
            result.append(char)
            index += 1
            continue

        if char == "/" and next_char == "/":
            result.extend((" ", " "))
            index += 2

            while index < len(text) and text[index] != "\n":
                result.append(" ")
                index += 1

            continue

        if char == "/" and next_char == "*":
            result.extend((" ", " "))
            index += 2

            while index < len(text):
                if index + 1 < len(text) and text[index] == "*" and text[index + 1] == "/":
                    result.extend((" ", " "))
                    index += 2
                    break

                result.append("\n" if text[index] == "\n" else " ")
                index += 1

            continue

        result.append(char)
        index += 1

    return "".join(result)


def _split_remapping(remapping: str) -> tuple[str, str, str]:
    pattern, separator, target = remapping.partition("=")
    context, prefix = pattern.rsplit(":", 1) if ":" in pattern else ("", pattern)
    if not separator or not prefix:
        raise DiscoveryError(f"invalid import remapping: {remapping}")
    return context, prefix, target


def _resolve_import(
    root: Path,
    source_file: str,
    imported: str,
    remappings: tuple[str, ...],
    import_roots: tuple[str, ...],
) -> str:
    relative_import = imported.startswith(".")
    if relative_import:
        candidate = PurePosixPath(source_file).parent / imported
        source_unit_name = _safe_relative(candidate.as_posix())
    else:
        source_unit_name = imported

    matches: list[tuple[int, int, int, str]] = []
    for index, remapping in enumerate(remappings):
        context, prefix, target = _split_remapping(remapping)
        if source_file.startswith(context) and source_unit_name.startswith(prefix):
            resolved = target + source_unit_name[len(prefix) :]
            matches.append((len(context), len(prefix), index, resolved))
    if matches:
        resolved = max(matches)[3]
        _safe_relative(resolved)
        if (root / resolved).is_file():
            return resolved
        raise MissingDependencyError(
            f"missing dependency for import {imported} from {source_file}: {resolved}"
        )
    if relative_import:
        if (root / source_unit_name).is_file():
            return source_unit_name
        raise UnresolvedImportError(f"unresolved import {imported} from {source_file}")

    direct = _safe_relative(imported)
    if (root / direct).is_file():
        return direct
    for import_root in import_roots:
        resolved = _safe_relative(f"{import_root.rstrip('/')}/{imported}")
        if (root / resolved).is_file():
            return resolved
    raise UnresolvedImportError(f"unresolved import {imported} from {source_file}")


def _extract_imports(
    root: Path,
    files: tuple[str, ...],
    remappings: tuple[str, ...],
    import_roots: tuple[str, ...],
) -> tuple[tuple[str, str, str], ...]:
    imports: list[tuple[str, str, str]] = []
    for relative in files:
        text = (root / relative).read_text(encoding="utf-8")
        for imported in _IMPORT_RE.findall(_strip_solidity_comments(text)):
            imports.append(
                (
                    relative,
                    imported,
                    _resolve_import(root, relative, imported, remappings, import_roots),
                )
            )
    return tuple(sorted(imports))


def _collect_source_graph(
    root: Path,
    entry_files: tuple[str, ...],
    remappings: tuple[str, ...],
    import_roots: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[tuple[str, str, str], ...]]:
    files = set(entry_files)
    pending = deque(entry_files)
    imports: list[tuple[str, str, str]] = []
    while pending:
        source = pending.popleft()
        source_imports = _extract_imports(root, (source,), remappings, import_roots)
        imports.extend(source_imports)
        for _source, _imported, resolved in source_imports:
            if resolved not in files:
                files.add(resolved)
                pending.append(resolved)
    return tuple(sorted(files)), tuple(sorted(imports))


def discover_repository(root: Path) -> FreshRepository:
    resolved_root = root.expanduser().resolve(strict=True)
    if not resolved_root.is_dir():
        raise DiscoveryError(f"fresh Solidity source must be a directory: {root}")
    foundry_toml = resolved_root / "foundry.toml"
    config = _load_foundry_config(foundry_toml)
    configured = _configured_roots(config)
    source_roots = _ordered_existing_roots(resolved_root, configured)
    files = _source_files(resolved_root, source_roots, excluded_roots=_library_roots(config))
    if not files:
        unsupported = sorted(
            path.relative_to(resolved_root).as_posix()
            for path in resolved_root.rglob("*.sol")
            if _is_included(path.relative_to(resolved_root).as_posix())
        )
        if unsupported:
            raise DiscoveryError(
                "unsupported Solidity repository layout; no recognized source roots "
                f"for files: {', '.join(unsupported)}"
            )
        raise DiscoveryError("no Solidity source files discovered")
    remappings_file = resolved_root / "remappings.txt"
    remappings = _read_remappings(remappings_file, config)
    import_roots = source_roots
    files, imports = _collect_source_graph(resolved_root, files, remappings, import_roots)
    return FreshRepository(
        root=resolved_root,
        source_files=files,
        source_roots=source_roots,
        import_roots=import_roots,
        remappings=remappings,
        imports=imports,
        foundry_toml=foundry_toml if foundry_toml.is_file() else None,
        remappings_file=remappings_file if remappings_file.is_file() else None,
        compiler_version=_string_setting(config, "solc_version"),
        optimizer_enabled=_bool_setting(config, "optimizer", False),
        optimizer_runs=_int_setting(config, "optimizer_runs", 200),
    )


def _version_tuple(raw: str) -> tuple[int, int, int]:
    match = _VERSION_RE.search(raw)
    if match is None:
        return (0, 0, 0)
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def _compiler_version(compiler: str, output_root: Path, root: Path) -> tuple[str, str]:
    command = [compiler, "--version"]
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except FileNotFoundError as error:
        raise MissingCompilerError(f"compiler not found: {compiler}") from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CompilationError(f"compiler version check failed: {error}") from error
    if completed.returncode != 0:
        evidence = _write_failure_evidence(
            output_root,
            command=command,
            root=root,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
        raise CompilationError(
            f"compiler/build failure during version check with exit {completed.returncode}: "
            f"{completed.stderr.strip()}",
            evidence_path=evidence,
        )
    long_version = completed.stdout.strip()
    match = _VERSION_RE.search(long_version)
    if match is None:
        raise CompilationError(f"could not determine compiler version from: {long_version}")
    version = ".".join(match.groups())
    return version, long_version


def _write_failure_evidence(
    output_root: Path,
    *,
    command: list[str],
    root: Path,
    returncode: int | None,
    stdout: str,
    stderr: str,
    errors: list[dict[str, Any]] | None = None,
) -> Path:
    output_root.mkdir(parents=True, exist_ok=True)
    evidence = {
        "command": command,
        "root": str(root),
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "errors": errors or [],
    }
    digest = hashlib.sha256(
        json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()[:16]
    path = output_root / f"failure-{digest}.json"
    path.write_text(json.dumps(evidence, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _standard_json(repo: FreshRepository) -> dict[str, Any]:
    return {
        "language": "Solidity",
        "sources": {
            relative: {"content": (repo.root / relative).read_text(encoding="utf-8")}
            for relative in repo.source_files
        },
        "settings": {
            "optimizer": {
                "enabled": repo.optimizer_enabled,
                "runs": repo.optimizer_runs,
            },
            "remappings": list(repo.remappings),
            "outputSelection": {
                "*": {
                    "": ["ast"],
                    "*": ["abi", "evm.methodIdentifiers", "storageLayout"],
                }
            },
        },
    }


def compile_repository(
    repo: FreshRepository,
    output_root: Path,
    *,
    compiler: str = "solc",
    timeout: float = 30.0,
) -> FreshBuild:
    compiler_version, compiler_long_version = _compiler_version(compiler, output_root, repo.root)
    if _version_tuple(compiler_version) < (0, 6, 0):
        raise UnsupportedCompilerVersionError(
            f"unsupported Solidity compiler {compiler_version}; "
            "fresh ingestion requires solc >=0.6.0"
        )
    output_root.mkdir(parents=True, exist_ok=True)
    standard_json_path = output_root / "standard-json.json"
    build_info_path = output_root / "fresh-build-info.json"
    evidence_path = output_root / "fresh-compile-evidence.json"
    compiler_input = _standard_json(repo)
    standard_json_path.write_text(
        json.dumps(compiler_input, indent=2, sort_keys=True), encoding="utf-8"
    )
    command = [compiler, "--standard-json", "--allow-paths", str(repo.root)]
    try:
        completed = subprocess.run(
            command,
            input=json.dumps(compiler_input, sort_keys=True),
            cwd=repo.root,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except FileNotFoundError as error:
        raise MissingCompilerError(f"compiler not found: {compiler}") from error
    except subprocess.TimeoutExpired as error:
        evidence = _write_failure_evidence(
            output_root,
            command=command,
            root=repo.root,
            returncode=None,
            stdout=error.stdout if isinstance(error.stdout, str) else "",
            stderr=error.stderr if isinstance(error.stderr, str) else "",
        )
        raise CompilationError(
            "compiler/build failure: compiler timed out", evidence_path=evidence
        ) from error
    if completed.returncode != 0:
        evidence = _write_failure_evidence(
            output_root,
            command=command,
            root=repo.root,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
        raise CompilationError(
            f"compiler/build failure with exit {completed.returncode}",
            evidence_path=evidence,
        )
    try:
        compiler_output = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        evidence = _write_failure_evidence(
            output_root,
            command=command,
            root=repo.root,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
        raise CompilationError(
            "compiler/build failure: malformed compiler JSON", evidence_path=evidence
        ) from error
    if not isinstance(compiler_output, dict):
        raise CompilationError("compiler/build failure: compiler output must be an object")
    raw_errors = compiler_output.get("errors", [])
    errors = (
        [error for error in raw_errors if isinstance(error, dict)]
        if isinstance(raw_errors, list)
        else []
    )
    fatal_errors = [error for error in errors if error.get("severity") == "error"]
    if fatal_errors:
        evidence = _write_failure_evidence(
            output_root,
            command=command,
            root=repo.root,
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            errors=fatal_errors,
        )
        version_errors = [error for error in fatal_errors if str(error.get("errorCode")) == "5333"]
        if version_errors:
            detail = version_errors[0].get("formattedMessage", version_errors[0].get("message", ""))
            raise UnsupportedCompilerVersionError(
                f"unsupported Solidity pragma for compiler {compiler_version}: {detail}",
                evidence_path=evidence,
            )
        raise CompilationError("solc reported errors", evidence_path=evidence)
    sources = compiler_output.get("sources")
    contracts = compiler_output.get("contracts")
    if not isinstance(sources, dict) or not isinstance(contracts, dict):
        raise CompilationError("compiler/build failure: output missing sources or contracts")
    missing_ast = [
        path
        for path, source in sources.items()
        if not isinstance(source, dict) or "ast" not in source
    ]
    if missing_ast:
        raise CompilationError(
            "compiler/build failure: output missing AST for " + ", ".join(sorted(missing_ast))
        )
    build_info = {
        "id": "fresh-"
        + hashlib.sha256(
            json.dumps(compiler_input, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()[:24],
        "solcVersion": compiler_version,
        "solcLongVersion": compiler_long_version,
        "input": compiler_input,
        "output": compiler_output,
    }
    build_info_path.write_text(json.dumps(build_info, indent=2, sort_keys=True), encoding="utf-8")
    evidence_path.write_text(
        json.dumps(
            {
                "command": command,
                "root": str(repo.root),
                "returncode": completed.returncode,
                "stderr": completed.stderr,
                "warnings": [error for error in errors if error.get("severity") != "error"],
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return FreshBuild(
        build_info_path=build_info_path,
        standard_json_path=standard_json_path,
        evidence_path=evidence_path,
        compiler_version=compiler_version,
        compiler_long_version=compiler_long_version,
    )
