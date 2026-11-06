from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path, PurePosixPath
from typing import Any, cast

from forge_codegraph.compiler_context import CompilerContext
from forge_codegraph.domain import (
    AstNode,
    BaseContractFact,
    CompilationUnitFact,
    CompilerBundle,
    ContractFact,
    DeclarationFact,
    FunctionFact,
    ImportFact,
    JsonObject,
    ModifierFact,
    ParameterFact,
    SourceFileFact,
    SourceLocation,
    StateVariableFact,
    UsingForFact,
)

_DECLARATION_NODE_KINDS = {
    "StructDefinition": "struct",
    "EnumDefinition": "enum",
    "EventDefinition": "event",
    "ErrorDefinition": "error",
}


class ArtifactError(ValueError):
    """Compiler artifacts are absent, malformed, or unsupported."""


def _object(value: object, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ArtifactError(f"{context} must be an object")
    return cast(dict[str, Any], value)


def _walk_ast(value: object) -> list[AstNode]:
    found: list[AstNode] = []
    if isinstance(value, dict):
        if isinstance(value.get("nodeType"), str):
            found.append(cast(AstNode, value))
        for child in value.values():
            found.extend(_walk_ast(child))
    elif isinstance(value, list):
        for child in value:
            found.extend(_walk_ast(child))
    return found


class CompilerArtifactAdapter:
    def __init__(self, target: Path, build_info_paths: list[Path]) -> None:
        self.target = target.resolve(strict=True)
        self.paths = [path.resolve(strict=True) for path in build_info_paths]
        if not self.paths:
            raise ArtifactError("missing Foundry build-info artifacts")

    def load(self) -> CompilerBundle:
        contracts: list[ContractFact] = []
        hashes: dict[str, str] = {}
        versions: set[str] = set()
        settings: JsonObject = {}
        remappings: set[str] = set()
        gaps: list[str] = []
        compilation_units: list[CompilationUnitFact] = []
        source_files: list[SourceFileFact] = []
        for path in sorted(self.paths):
            artifact_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            hashes[str(path)] = artifact_hash
            try:
                raw = _object(json.loads(path.read_text()), "build-info")
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ArtifactError(f"malformed build-info {path}: {exc}") from exc
            version = raw.get("solcVersion") or raw.get("solcLongVersion")
            if not isinstance(version, str):
                gaps.append(f"{path}: compiler version missing")
                version = "unknown"
            versions.add(version)
            input_data = _object(raw.get("input", {}), "build-info input")
            raw_settings = _object(input_data.get("settings", {}), "compiler settings")
            settings = cast(JsonObject, raw_settings)
            for item in raw_settings.get("remappings", []):
                if isinstance(item, str):
                    remappings.add(item)
            unit_remappings = tuple(
                sorted(item for item in raw_settings.get("remappings", []) if isinstance(item, str))
            )
            unit_id = (
                "unit_"
                + hashlib.sha256(
                    json.dumps(
                        {
                            "path": str(path),
                            "hash": artifact_hash,
                            "version": version,
                            "settings": raw_settings,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode()
                ).hexdigest()[:24]
            )
            compilation_units.append(
                CompilationUnitFact(
                    id=unit_id,
                    artifact_path=path,
                    artifact_hash=artifact_hash,
                    compiler_version=version,
                    settings=cast(JsonObject, raw_settings),
                    remappings=unit_remappings,
                )
            )
            output = _object(raw.get("output", {}), "build-info output")
            sources = _object(output.get("sources", {}), "compiler sources")
            compiled = _object(output.get("contracts", {}), "compiled contracts")
            input_sources = _object(input_data.get("sources", {}), "compiler input sources")
            for raw_path, source_record in sorted(sources.items()):
                source_path = self._normalize_path(str(raw_path))
                source_obj = _object(source_record, f"source {raw_path}")
                ast = source_obj.get("ast")
                if not isinstance(ast, dict):
                    gaps.append(f"{source_path}: compact AST missing")
                    continue
                for node in _walk_ast(ast):
                    if node.get("nodeType") != "ImportDirective":
                        continue
                    imported = node.get("absolutePath")
                    if isinstance(imported, str) and imported not in sources:
                        gaps.append(
                            f"{source_path}: imported source absent from compiler output: "
                            f"{imported}"
                        )
                source_files.append(
                    self._source_file(
                        source_path,
                        cast(AstNode, ast),
                        self._source_bytes(source_path, input_sources),
                        unit_id,
                        artifact_hash,
                        set(sources),
                    )
                )
                contracts.extend(
                    self._parse_source(
                        source_path,
                        cast(AstNode, ast),
                        _object(compiled.get(raw_path, {}), f"contracts {raw_path}"),
                        gaps,
                        unit_id,
                        artifact_hash,
                        input_sources,
                    )
                )
            missing_outputs = sorted(set(input_sources) - set(sources))
            for missing in missing_outputs:
                gaps.append(f"{path}: compiler output missing input source {missing}")
        contracts = self._enrich_inherited_members(contracts, gaps)
        self._record_multi_build_conflicts(contracts, gaps)
        version = ",".join(sorted(versions))
        bundle = CompilerBundle(
            build_info_paths=tuple(sorted(self.paths)),
            compiler_version=version,
            settings=settings,
            remappings=tuple(sorted(remappings)),
            contracts=tuple(contracts),
            artifact_hashes=hashes,
            coverage_gaps=tuple(gaps),
            compilation_units=tuple(compilation_units),
            source_files=tuple(source_files),
        )
        context = CompilerContext.from_bundle(bundle, self.target)
        qualified_contracts = tuple(
            replace(contract, compiler_context=context) for contract in bundle.contracts
        )
        return replace(bundle, contracts=qualified_contracts)

    def _normalize_path(self, value: str) -> str:
        normalized = str(PurePosixPath(value.replace("\\", "/")))
        if normalized.startswith("/") or normalized == ".." or normalized.startswith("../"):
            raise ArtifactError(f"unsafe compiler source path: {value}")
        candidate = (self.target / normalized).resolve()
        if not candidate.is_relative_to(self.target):
            raise ArtifactError(f"compiler source escapes target: {value}")
        return normalized

    def _location(
        self, source_path: str, src: object, source_bytes: bytes | None = None
    ) -> SourceLocation:
        if not isinstance(src, str):
            return SourceLocation(source_path, None, None)
        parts = src.split(":")
        if len(parts) < 2:
            return SourceLocation(source_path, None, None)
        try:
            offset, length = int(parts[0]), int(parts[1])
        except ValueError:
            return SourceLocation(source_path, None, None)
        if source_bytes is None:
            source_file = self.target / source_path
            source_bytes = source_file.read_bytes() if source_file.is_file() else None
        if source_bytes is None:
            return SourceLocation(source_path, None, None, offset, length)
        prefix = source_bytes[:offset].decode("utf-8", errors="replace")
        line = prefix.count("\n") + 1
        column = len(prefix.rsplit("\n", 1)[-1])
        return SourceLocation(source_path, line, column, offset, length)

    def _parameters(
        self, source_path: str, parameter_list: object, source_bytes: bytes
    ) -> tuple[ParameterFact, ...]:
        container = parameter_list if isinstance(parameter_list, dict) else {}
        raw = container.get("parameters", [])
        if not isinstance(raw, list):
            return ()
        facts: list[ParameterFact] = []
        for index, value in enumerate(raw):
            if not isinstance(value, dict):
                continue
            declaration = cast(AstNode, value)
            ast_id = declaration.get("id")
            if not isinstance(ast_id, int):
                continue
            descriptions = declaration.get("typeDescriptions")
            type_name = declaration.get("typeName")
            referenced = (
                type_name.get("referencedDeclaration") if isinstance(type_name, dict) else None
            )
            storage = declaration.get("storageLocation")
            facts.append(
                ParameterFact(
                    ast_id=ast_id,
                    name=str(declaration.get("name", "")),
                    type_string=(
                        str(descriptions.get("typeString", ""))
                        if isinstance(descriptions, dict)
                        else ""
                    ),
                    index=index,
                    location=self._location(source_path, declaration.get("src"), source_bytes),
                    storage_location=str(storage) if isinstance(storage, str) else None,
                    indexed=bool(declaration.get("indexed", False)),
                    referenced_type_id=referenced if isinstance(referenced, int) else None,
                )
            )
        return tuple(facts)

    @staticmethod
    def _canonical_abi_type(type_string: str) -> str | None:
        value = type_string.strip()
        if not value:
            return None
        for suffix in (" storage ref", " storage pointer", " memory", " calldata", " storage"):
            if value.endswith(suffix):
                value = value[: -len(suffix)].rstrip()
                break

        array_suffix = ""
        while value.endswith("]"):
            open_index = value.rfind("[")
            if open_index < 0:
                return None
            extent = value[open_index:]
            if extent != "[]" and not extent[1:-1].isdigit():
                return None
            array_suffix = extent + array_suffix
            value = value[:open_index].rstrip()

        if value == "address payable" or value.startswith("contract "):
            value = "address"
        if value.startswith(("struct ", "enum ", "mapping(", "type(")):
            return None
        if not value or any(character.isspace() for character in value):
            return None
        return value + array_suffix

    @classmethod
    def _canonical_function_identity(
        cls, function: FunctionFact, method_identifiers: dict[str, str]
    ) -> tuple[str | None, str | None]:
        if not function.name or function.kind != "function":
            return None, None
        if function.visibility not in {"public", "external"}:
            return None, None
        parameter_list = function.ast.get("parameters")
        raw_parameters = (
            parameter_list.get("parameters") if isinstance(parameter_list, dict) else None
        )
        if not isinstance(raw_parameters, list) or len(raw_parameters) != len(function.parameters):
            return None, None
        canonical_types: list[str] = []
        for parameter in function.parameters:
            canonical_type = cls._canonical_abi_type(parameter.type_string)
            if canonical_type is None:
                return None, None
            canonical_types.append(canonical_type)
        signature = f"{function.name}({','.join(canonical_types)})"
        selector = method_identifiers.get(signature)
        if selector is None:
            return None, None
        normalized_selector = selector if selector.startswith("0x") else f"0x{selector}"
        return signature, normalized_selector

    def _declaration(
        self,
        source_path: str,
        node: AstNode,
        source_bytes: bytes,
        declaring_contract: str | None,
    ) -> DeclarationFact | None:
        kind = _DECLARATION_NODE_KINDS.get(str(node.get("nodeType")))
        ast_id = node.get("id")
        if kind is None or not isinstance(ast_id, int):
            return None
        members = [
            str(member["name"])
            for member in (node.get("members") or [])
            if isinstance(member, dict) and isinstance(member.get("name"), str)
        ]
        canonical = node.get("canonicalName")
        return DeclarationFact(
            ast_id=ast_id,
            name=str(node.get("name", "")),
            kind=kind,
            location=self._location(source_path, node.get("src"), source_bytes),
            members=tuple(members),
            parameters=self._parameters(source_path, node.get("parameters"), source_bytes),
            declaring_contract=declaring_contract,
            canonical_name=str(canonical) if isinstance(canonical, str) else None,
            anonymous=bool(node.get("anonymous", False)),
        )

    def _source_file(
        self,
        source_path: str,
        ast: AstNode,
        source_bytes: bytes,
        compilation_unit_id: str,
        artifact_hash: str,
        known_sources: set[str],
    ) -> SourceFileFact:
        ast_id = ast.get("id")
        pragmas: list[str] = []
        imports: list[ImportFact] = []
        contract_ast_ids: list[int] = []
        declarations: list[DeclarationFact] = []
        nodes = ast.get("nodes", [])
        for value in nodes if isinstance(nodes, list) else []:
            if not isinstance(value, dict):
                continue
            node = cast(AstNode, value)
            node_type = node.get("nodeType")
            if node_type == "PragmaDirective":
                literals = node.get("literals", [])
                if isinstance(literals, list):
                    pragmas.append("".join(str(item) for item in literals))
            elif node_type == "ImportDirective":
                import_id = node.get("id")
                absolute = node.get("absolutePath")
                if not isinstance(import_id, int) or not isinstance(absolute, str):
                    continue
                resolved = absolute in known_sources
                aliases = [
                    str(alias["foreign"]["name"])
                    for alias in node.get("symbolAliases", []) or []
                    if isinstance(alias, dict)
                    and isinstance(alias.get("foreign"), dict)
                    and isinstance(alias["foreign"].get("name"), str)
                ]
                imports.append(
                    ImportFact(
                        ast_id=import_id,
                        source_path=source_path,
                        absolute_path=absolute,
                        literal=str(node.get("file", absolute)),
                        unit_alias=str(node.get("unitAlias", "")),
                        symbol_aliases=tuple(aliases),
                        location=self._location(source_path, node.get("src"), source_bytes),
                        resolved=resolved,
                    )
                )
            elif node_type == "ContractDefinition":
                contract_id = node.get("id")
                if isinstance(contract_id, int):
                    contract_ast_ids.append(contract_id)
            else:
                declaration = self._declaration(source_path, node, source_bytes, None)
                if declaration is not None:
                    declarations.append(declaration)
        license_value = ast.get("license")
        return SourceFileFact(
            path=source_path,
            ast_id=ast_id if isinstance(ast_id, int) else -1,
            content_hash=hashlib.sha256(source_bytes).hexdigest(),
            license=str(license_value) if isinstance(license_value, str) else None,
            pragmas=tuple(pragmas),
            imports=tuple(imports),
            contract_ast_ids=tuple(contract_ast_ids),
            declarations=tuple(declarations),
            compilation_unit_id=compilation_unit_id,
            artifact_hash=artifact_hash,
        )

    def _source_bytes(self, source_path: str, input_sources: dict[str, Any]) -> bytes:
        input_source = input_sources.get(source_path, {})
        content = input_source.get("content") if isinstance(input_source, dict) else None
        source_file = self.target / source_path
        if source_file.is_file():
            return source_file.read_bytes()
        return content.encode() if isinstance(content, str) else b""

    def _parse_source(
        self,
        source_path: str,
        ast: AstNode,
        compiled: dict[str, Any],
        gaps: list[str],
        compilation_unit_id: str,
        artifact_hash: str,
        input_sources: dict[str, Any],
    ) -> list[ContractFact]:
        results: list[ContractFact] = []
        source_bytes = self._source_bytes(source_path, input_sources)
        nodes = ast.get("nodes", [])
        if not isinstance(nodes, list):
            raise ArtifactError(f"{source_path}: AST nodes must be a list")
        for item in nodes:
            if not isinstance(item, dict) or item.get("nodeType") != "ContractDefinition":
                continue
            node = cast(AstNode, item)
            name = str(node.get("name", ""))
            children = node.get("nodes", [])
            if not isinstance(children, list):
                children = []
            functions: list[FunctionFact] = []
            variables: list[StateVariableFact] = []
            modifiers: list[ModifierFact] = []
            declarations: list[DeclarationFact] = []
            using_for: list[UsingForFact] = []
            base_contracts: list[BaseContractFact] = []
            for specifier_value in node.get("baseContracts", []) or []:
                if not isinstance(specifier_value, dict):
                    continue
                specifier = cast(AstNode, specifier_value)
                base_name = specifier.get("baseName")
                base_name = base_name if isinstance(base_name, dict) else {}
                referenced = base_name.get("referencedDeclaration")
                base_contracts.append(
                    BaseContractFact(
                        name=str(base_name.get("name", "")),
                        ast_id=referenced if isinstance(referenced, int) else None,
                        location=self._location(source_path, specifier.get("src"), source_bytes),
                        has_arguments=bool(specifier.get("arguments")),
                    )
                )
            for child_value in children:
                if not isinstance(child_value, dict):
                    continue
                child = cast(AstNode, child_value)
                node_type = child.get("nodeType")
                if node_type in _DECLARATION_NODE_KINDS:
                    declaration = self._declaration(source_path, child, source_bytes, name)
                    if declaration is not None:
                        declarations.append(declaration)
                if node_type == "UsingForDirective":
                    directive_id = child.get("id")
                    library_name = child.get("libraryName")
                    library_name = library_name if isinstance(library_name, dict) else {}
                    library_reference = library_name.get("referencedDeclaration")
                    type_name = child.get("typeName")
                    descriptions = (
                        type_name.get("typeDescriptions") if isinstance(type_name, dict) else None
                    )
                    if isinstance(directive_id, int):
                        using_for.append(
                            UsingForFact(
                                ast_id=directive_id,
                                library_name=(
                                    str(library_name["name"])
                                    if isinstance(library_name.get("name"), str)
                                    else None
                                ),
                                library_ast_id=(
                                    library_reference
                                    if isinstance(library_reference, int)
                                    else None
                                ),
                                type_string=(
                                    str(descriptions.get("typeString"))
                                    if isinstance(descriptions, dict)
                                    and isinstance(descriptions.get("typeString"), str)
                                    else None
                                ),
                                is_global=bool(child.get("global", False)),
                                location=self._location(
                                    source_path, child.get("src"), source_bytes
                                ),
                            )
                        )
                if node_type == "VariableDeclaration" and child.get("stateVariable"):
                    descriptions = child.get("typeDescriptions")
                    variables.append(
                        StateVariableFact(
                            ast_id=int(child["id"]),
                            name=str(child.get("name", "")),
                            visibility=str(child.get("visibility", "internal")),
                            location=self._location(source_path, child.get("src"), source_bytes),
                            declaring_contract=name,
                            type_string=(
                                str(descriptions.get("typeString"))
                                if isinstance(descriptions, dict)
                                and isinstance(descriptions.get("typeString"), str)
                                else str(child.get("typeString"))
                                if isinstance(child.get("typeString"), str)
                                else None
                            ),
                        )
                    )
                elif node_type == "StructDefinition":
                    namespace = self._erc7201_namespace(child.get("documentation"))
                    if namespace is None:
                        continue
                    members = child.get("members", [])
                    if not isinstance(members, list):
                        continue
                    struct_name = str(child.get("name", "namespace"))
                    for member_value in members:
                        if not isinstance(member_value, dict):
                            continue
                        member = cast(AstNode, member_value)
                        member_id = member.get("id")
                        if not isinstance(member_id, int):
                            continue
                        variables.append(
                            StateVariableFact(
                                ast_id=member_id,
                                name=f"{struct_name}.{member.get('name', '')}",
                                visibility="internal",
                                location=self._location(
                                    source_path, member.get("src"), source_bytes
                                ),
                                storage_namespace=namespace,
                                declaring_contract=name,
                            )
                        )
                elif node_type == "ModifierDefinition":
                    modifiers.append(
                        ModifierFact(
                            ast_id=int(child["id"]),
                            name=str(child.get("name", "")),
                            location=self._location(source_path, child.get("src"), source_bytes),
                            ast=child,
                            parameters=self._parameters(
                                source_path, child.get("parameters"), source_bytes
                            ),
                            base_modifiers=tuple(
                                base
                                for base in (child.get("baseModifiers") or [])
                                if isinstance(base, int)
                            ),
                            is_virtual=bool(child.get("virtual", False)),
                            is_override=child.get("overrides") is not None,
                            declaring_contract=name,
                        )
                    )
                elif node_type == "FunctionDefinition":
                    invocations: list[tuple[str, int | None]] = []
                    for invocation in child.get("modifiers", []):
                        if not isinstance(invocation, dict):
                            continue
                        modifier_name = invocation.get("modifierName", {})
                        if isinstance(modifier_name, dict):
                            reference = modifier_name.get("referencedDeclaration")
                            invocations.append(
                                (
                                    str(modifier_name.get("name", "")),
                                    int(reference) if isinstance(reference, int) else None,
                                )
                            )
                    functions.append(
                        FunctionFact(
                            ast_id=int(child["id"]),
                            name=str(child.get("name", "")),
                            kind=str(child.get("kind", "function")),
                            visibility=str(child.get("visibility", "")),
                            mutability=str(child.get("stateMutability", "")),
                            location=self._location(source_path, child.get("src"), source_bytes),
                            modifiers=tuple(invocations),
                            ast=child,
                            parameters=self._parameters(
                                source_path, child.get("parameters"), source_bytes
                            ),
                            returns=self._parameters(
                                source_path, child.get("returnParameters"), source_bytes
                            ),
                            base_functions=tuple(
                                base
                                for base in (child.get("baseFunctions") or [])
                                if isinstance(base, int)
                            ),
                            is_virtual=bool(child.get("virtual", False)),
                            is_override=child.get("overrides") is not None,
                            declaring_contract=name,
                        )
                    )
            artifact = _object(compiled.get(name, {}), f"compiled contract {name}")
            abi_value = artifact.get("abi", [])
            abi = (
                tuple(cast(JsonObject, entry) for entry in abi_value if isinstance(entry, dict))
                if isinstance(abi_value, list)
                else ()
            )
            layout_value = artifact.get("storageLayout", {})
            layout = cast(JsonObject, layout_value) if isinstance(layout_value, dict) else {}
            evm_value = artifact.get("evm", {})
            evm = evm_value if isinstance(evm_value, dict) else {}
            identifiers_value = evm.get("methodIdentifiers", {})
            method_identifiers = (
                {str(signature): str(selector) for signature, selector in identifiers_value.items()}
                if isinstance(identifiers_value, dict)
                else {}
            )
            enriched_functions: list[FunctionFact] = []
            for function in functions:
                signature, selector = self._canonical_function_identity(
                    function, method_identifiers
                )
                enriched_functions.append(
                    replace(function, canonical_signature=signature, selector=selector)
                )
            functions = enriched_functions
            if not abi:
                gaps.append(f"{source_path}:{name}: ABI missing")
            elif not method_identifiers:
                gaps.append(
                    f"{source_path}:{name}: compiler methodIdentifiers missing; "
                    "selectors not inferred"
                )
            if not layout:
                gaps.append(f"{source_path}:{name}: storage layout missing")
            results.append(
                ContractFact(
                    ast_id=int(node["id"]),
                    name=name,
                    source_path=source_path,
                    location=self._location(source_path, node.get("src"), source_bytes),
                    functions=tuple(functions),
                    variables=tuple(variables),
                    modifiers=tuple(modifiers),
                    abi=abi,
                    storage_layout=layout,
                    compilation_unit_id=compilation_unit_id,
                    artifact_hash=artifact_hash,
                    method_identifiers=method_identifiers,
                    source_bytes=source_bytes,
                    source_bytes_by_path={source_path: source_bytes},
                    linearized_base_contracts=tuple(
                        base
                        for base in node.get("linearizedBaseContracts", [])
                        if isinstance(base, int)
                    ),
                    contract_kind=str(node.get("contractKind", "contract")),
                    is_abstract=bool(node.get("abstract", False)),
                    base_contracts=tuple(base_contracts),
                    declarations=tuple(declarations),
                    using_for=tuple(using_for),
                )
            )
        return results

    @staticmethod
    def _erc7201_namespace(documentation: object) -> str | None:
        if isinstance(documentation, str):
            text = documentation
        elif isinstance(documentation, dict):
            text = str(documentation.get("text", ""))
        else:
            return None
        marker = "@custom:storage-location erc7201:"
        if marker not in text:
            return None
        suffix = text.split(marker, 1)[1].strip()
        return suffix.split()[0] if suffix else "unknown"

    @staticmethod
    def _enrich_inherited_members(
        contracts: list[ContractFact], gaps: list[str]
    ) -> list[ContractFact]:
        by_unit_and_id = {
            (contract.compilation_unit_id, contract.ast_id): contract for contract in contracts
        }
        enriched: list[ContractFact] = []
        for contract in contracts:
            variables = {variable.ast_id: variable for variable in contract.variables}
            modifiers = {modifier.ast_id: modifier for modifier in contract.modifiers}
            source_bytes_by_path = dict(contract.source_bytes_by_path)
            for base_id in contract.linearized_base_contracts:
                if base_id == contract.ast_id:
                    continue
                base = by_unit_and_id.get((contract.compilation_unit_id, base_id))
                if base is None:
                    gaps.append(
                        f"{contract.source_path}:{contract.name}: unresolved inherited "
                        f"contract AST id {base_id}"
                    )
                    continue
                variables.update(
                    {
                        variable.ast_id: variable
                        for variable in base.variables
                        if variable.ast_id not in variables
                    }
                )
                modifiers.update(
                    {
                        modifier.ast_id: modifier
                        for modifier in base.modifiers
                        if modifier.ast_id not in modifiers
                    }
                )
                source_bytes_by_path.update(base.source_bytes_by_path)
            enriched.append(
                replace(
                    contract,
                    variables=tuple(variables.values()),
                    modifiers=tuple(modifiers.values()),
                    source_bytes_by_path=source_bytes_by_path,
                )
            )
        return enriched

    @staticmethod
    def _record_multi_build_conflicts(contracts: list[ContractFact], gaps: list[str]) -> None:
        grouped: dict[tuple[str, str], list[ContractFact]] = {}
        for contract in contracts:
            grouped.setdefault((contract.source_path, contract.name), []).append(contract)
        for (source_path, name), versions in grouped.items():
            if len(versions) < 2:
                continue
            fingerprints = {
                hashlib.sha256(
                    json.dumps(
                        {
                            "abi": contract.abi,
                            "storage": contract.storage_layout,
                            "selectors": contract.method_identifiers,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode()
                ).hexdigest()
                for contract in versions
            }
            if len(fingerprints) > 1:
                units = ", ".join(
                    sorted(contract.compilation_unit_id or "unknown-unit" for contract in versions)
                )
                gaps.append(f"{source_path}:{name}: conflicting compiler outputs across {units}")
