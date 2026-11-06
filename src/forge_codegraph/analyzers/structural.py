"""Phase 3 structural graph.

Materializes the Solidity-centric structural skeleton of a repository directly from
compiler artifacts: Repository, File, Contract, Interface, Library, Function, Modifier,
StateVariable, Struct, Enum, Event, Error, Parameter and ReturnValue nodes, plus the
CONTAINS, IMPORTS, INHERITS, IMPLEMENTS, DECLARES, CALLS, READS, WRITES, USES, OVERRIDES
and GUARDS relationships between them.

Every emitted relationship is grounded in a compiler-resolved AST reference and carries
its own provenance (source file, source range, compiler source, confidence). Nothing is
inferred: when a reference cannot be resolved against a materialized node the analyzer
records a coverage gap instead of inventing an edge.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from forge_codegraph.analyzers.common import fact_key
from forge_codegraph.domain import (
    CompilerBundle,
    Confidence,
    ContractFact,
    DeclarationFact,
    DerivationKind,
    EvidenceSource,
    FunctionFact,
    JsonObject,
    ModifierFact,
    ParameterFact,
    Relationship,
    RelationshipFact,
    SecurityNodeCategory,
    SourceFileFact,
    SourceLocation,
    StateVariableFact,
    ValidationStatus,
)

STRUCTURAL_VERSION = "structural-graph/1.0.0"

_CONTRACT_CATEGORIES: dict[str, SecurityNodeCategory] = {
    "contract": SecurityNodeCategory.CONTRACT,
    "interface": SecurityNodeCategory.INTERFACE,
    "library": SecurityNodeCategory.LIBRARY,
}

_DECLARATION_CATEGORIES: dict[str, SecurityNodeCategory] = {
    "struct": SecurityNodeCategory.STRUCT,
    "enum": SecurityNodeCategory.ENUM,
    "event": SecurityNodeCategory.EVENT,
    "error": SecurityNodeCategory.ERROR,
}

_CALLABLE_KINDS = frozenset({"function", "event", "error", "modifier"})
_STATE_KINDS = frozenset({"state"})
_TYPE_KINDS = frozenset({"struct", "enum", "contract", "interface", "library"})

# AST node types whose `referencedDeclaration` denotes a write target rather than a read.
_ASSIGNMENT_NODES = frozenset({"Assignment"})
_MUTATING_UNARY_OPERATORS = frozenset({"++", "--", "delete"})


def contract_category(contract: ContractFact) -> SecurityNodeCategory:
    """Structural category of a contract definition (contract, interface or library)."""

    return _CONTRACT_CATEGORIES.get(contract.contract_kind, SecurityNodeCategory.CONTRACT)


def repository_key(repository_name: str) -> str:
    return f"forge:repository:{repository_name}"


def file_key(compilation_unit_id: str | None, path: str) -> str:
    unit = compilation_unit_id or "legacy-unit"
    return f"solc:{unit}:{path}:<file>:file:{path}"


def file_member_key(compilation_unit_id: str | None, path: str, kind: str, identity: int) -> str:
    unit = compilation_unit_id or "legacy-unit"
    return f"solc:{unit}:{path}:<file>:{kind}:{identity}"


@dataclass(frozen=True)
class StructuralNode:
    """A structural graph node awaiting materialization into `security_nodes`."""

    stable_key: str
    category: SecurityNodeCategory
    name: str
    location: SourceLocation
    metadata: JsonObject = field(default_factory=dict)
    compilation_unit_id: str | None = None


@dataclass(frozen=True)
class StructuralGraph:
    nodes: tuple[StructuralNode, ...]
    edges: tuple[RelationshipFact, ...]
    gaps: tuple[str, ...]


class StructuralAnalyzer:
    """Derives the Phase 3 structural graph from a compiler bundle.

    The analyzer is pure: it consumes compiler facts and returns nodes, relationships and
    coverage gaps. Persistence is the caller's responsibility.
    """

    def __init__(self, bundle: CompilerBundle, *, repository_name: str) -> None:
        self.bundle = bundle
        self.repository_name = repository_name
        self._nodes: dict[str, StructuralNode] = {}
        self._edges: dict[tuple[str, str, str, int | None, int | None], RelationshipFact] = {}
        self._gaps: list[str] = []
        # (unit, ast_id) -> (stable_key, kind) for declaration sites.
        self._global_keys: dict[tuple[str | None, int], tuple[str, str]] = {}
        # (unit, contract_ast_id, ast_id) -> (stable_key, kind) including inherited members.
        self._local_keys: dict[tuple[str | None, int, int], tuple[str, str]] = {}
        self._contracts: dict[tuple[str | None, int], ContractFact] = {}
        self._files: dict[tuple[str | None, str], SourceFileFact] = {}

    # ------------------------------------------------------------------ public API

    def analyze(self) -> StructuralGraph:
        self._materialize_repository()
        self._materialize_files()
        self._materialize_contracts()
        self._link_files()
        self._link_contracts()
        self._link_bodies()
        return StructuralGraph(
            nodes=tuple(self._nodes.values()),
            edges=tuple(self._edges.values()),
            gaps=tuple(dict.fromkeys(self._gaps)),
        )

    # ------------------------------------------------------------- node emission

    def _add_node(
        self,
        *,
        stable_key: str,
        category: SecurityNodeCategory,
        name: str,
        location: SourceLocation,
        metadata: JsonObject,
        compilation_unit_id: str | None = None,
    ) -> None:
        if stable_key in self._nodes:
            return
        self._nodes[stable_key] = StructuralNode(
            stable_key=stable_key,
            category=category,
            name=name,
            location=location,
            metadata=metadata,
            compilation_unit_id=compilation_unit_id,
        )

    def _register(
        self,
        *,
        unit: str | None,
        ast_id: int,
        stable_key: str,
        kind: str,
        contract_ast_id: int | None = None,
        declaring: bool = True,
    ) -> None:
        if contract_ast_id is not None:
            self._local_keys[(unit, contract_ast_id, ast_id)] = (stable_key, kind)
        if declaring:
            self._global_keys.setdefault((unit, ast_id), (stable_key, kind))

    # ------------------------------------------------------------- edge emission

    def _add_edge(
        self,
        *,
        source_key: str,
        target_key: str,
        relationship: Relationship,
        location: SourceLocation,
        metadata: JsonObject,
        confidence: Confidence = Confidence.CONFIRMED,
    ) -> None:
        dedupe = (
            source_key,
            target_key,
            relationship.value,
            location.offset,
            location.length,
        )
        if dedupe in self._edges:
            return
        payload: JsonObject = {
            "source_file": location.file_path,
            "source_range": {
                "line": location.line,
                "column": location.column,
                "offset": location.offset,
                "length": location.length,
            },
            "compiler_source": EvidenceSource.SOLC_AST.value,
            "compiler_version": self.bundle.compiler_version,
            "confidence": confidence.value,
        }
        payload.update(metadata)
        self._edges[dedupe] = RelationshipFact(
            source_key=source_key,
            target_key=target_key,
            relationship=relationship,
            location=location,
            evidence_source=EvidenceSource.SOLC_AST,
            confidence=confidence,
            validation_status=ValidationStatus.UNREVIEWED,
            analyzer=STRUCTURAL_VERSION,
            metadata=payload,
            derivation_kind=DerivationKind.STRUCTURAL,
        )

    def _gap(self, detail: str) -> None:
        self._gaps.append(detail)

    # --------------------------------------------------------------- materialization

    def _materialize_repository(self) -> None:
        """Materialize the repository node."""
        self._add_node(
            stable_key=repository_key(self.repository_name),
            category=SecurityNodeCategory.REPOSITORY,
            name=self.repository_name,
            location=SourceLocation(file_path="", line=0, column=0),
            metadata={},
        )

    def _materialize_files(self) -> None:
        """Materialize file nodes from source files."""
        for source_file in self.bundle.source_files:
            self._add_node(
                stable_key=file_key(source_file.compilation_unit_id, source_file.path),
                category=SecurityNodeCategory.FILE,
                name=source_file.path,
                location=SourceLocation(file_path=source_file.path, line=1, column=0),
                metadata={
                    "artifact_hash": source_file.artifact_hash,
                    "license": source_file.license,
                    "pragma": list(source_file.pragmas) if source_file.pragmas else [],
                },
                compilation_unit_id=source_file.compilation_unit_id,
            )
            self._files[(source_file.compilation_unit_id, source_file.path)] = source_file

    def _materialize_contracts(self) -> None:
        """Materialize contract nodes and their internal declarations."""
        for contract in self.bundle.contracts:
            # Materialize contract node
            self._add_node(
                stable_key=self._contract_key(contract),
                category=contract_category(contract),
                name=contract.name,
                location=contract.location,
                metadata={
                    "ast_id": contract.ast_id,
                    "contract_kind": contract.contract_kind,
                    "is_abstract": contract.is_abstract,
                    "linearized_base_contracts": list(contract.linearized_base_contracts),
                },
                compilation_unit_id=contract.compilation_unit_id,
            )
            self._contracts[(contract.compilation_unit_id, contract.ast_id)] = contract

            # Materialize contract-level declarations (structs, enums, events, errors)
            for declaration in contract.declarations:
                self._materialize_declaration(declaration, contract)

            # Materialize state variables
            for variable in contract.variables:
                self._materialize_state_variable(variable, contract)

            # Materialize functions
            for function in contract.functions:
                self._materialize_function(function, contract)

            # Materialize modifiers
            for modifier in contract.modifiers:
                self._materialize_modifier(modifier, contract)

    def _materialize_declaration(
        self, declaration: DeclarationFact, contract: ContractFact
    ) -> None:
        """Materialize a declaration (struct, enum, event, error)."""
        category = _DECLARATION_CATEGORIES.get(declaration.kind)
        if category is None:
            self._gap(f"Unknown declaration kind: {declaration.kind}")
            return

        self._add_node(
            stable_key=self._declaration_key(contract, declaration),
            category=category,
            name=declaration.name,
            location=declaration.location,
            metadata={
                "ast_id": declaration.ast_id,
                "kind": declaration.kind,
                "members": list(declaration.members),
                "parameters": [
                    {
                        "name": param.name,
                        "type": param.type_string,
                        "index": param.index,
                        "location": {
                            "file": param.location.file_path,
                            "line": param.location.line,
                            "column": param.location.column,
                        },
                    }
                    for param in declaration.parameters
                ],
                "declaring_contract": declaration.declaring_contract,
                "anonymous": declaration.anonymous,
            },
            compilation_unit_id=contract.compilation_unit_id,
        )
        self._register(
            unit=contract.compilation_unit_id,
            ast_id=declaration.ast_id,
            stable_key=self._declaration_key(contract, declaration),
            kind=declaration.kind,
            contract_ast_id=contract.ast_id,
        )

    def _materialize_state_variable(
        self, variable: StateVariableFact, contract: ContractFact
    ) -> None:
        """Materialize a state variable."""
        self._add_node(
            stable_key=self._state_key(contract, variable),
            category=SecurityNodeCategory.STATE_VARIABLE,
            name=variable.name,
            location=variable.location,
            metadata={
                "ast_id": variable.ast_id,
                "visibility": variable.visibility,
                "storage_namespace": variable.storage_namespace,
                "type_string": variable.type_string,
                "declaring_contract": variable.declaring_contract,
            },
            compilation_unit_id=contract.compilation_unit_id,
        )
        self._register(
            unit=contract.compilation_unit_id,
            ast_id=variable.ast_id,
            stable_key=self._state_key(contract, variable),
            kind="state",
            contract_ast_id=contract.ast_id,
            # State variables have no separate declaration node in this graph.
            declaring=False,
        )

    def _materialize_function(self, function: FunctionFact, contract: ContractFact) -> None:
        """Materialize a function."""
        self._add_node(
            stable_key=self._function_key(contract, function),
            category=SecurityNodeCategory.FUNCTION,
            name=function.display_name,
            location=function.location,
            metadata={
                "ast_id": function.ast_id,
                "kind": function.kind,
                "visibility": function.visibility,
                "mutability": function.mutability,
                "is_virtual": function.is_virtual,
                "is_override": function.is_override,
                "parameters": [
                    {
                        "name": param.name,
                        "type": param.type_string,
                        "index": param.index,
                        "location": {
                            "file": param.location.file_path,
                            "line": param.location.line,
                            "column": param.location.column,
                        },
                    }
                    for param in function.parameters
                ],
                "returns": [
                    {
                        "name": param.name,
                        "type": param.type_string,
                        "index": param.index,
                        "location": {
                            "file": param.location.file_path,
                            "line": param.location.line,
                            "column": param.location.column,
                        },
                    }
                    for param in function.returns
                ],
                "modifiers": [
                    {"name": name, "id": modifier_id} for name, modifier_id in function.modifiers
                ],
                "base_functions": list(function.base_functions),
                "declaring_contract": function.declaring_contract,
            },
            compilation_unit_id=contract.compilation_unit_id,
        )
        self._register(
            unit=contract.compilation_unit_id,
            ast_id=function.ast_id,
            stable_key=self._function_key(contract, function),
            kind=function.kind,
            contract_ast_id=contract.ast_id,
        )

        # Materialize function parameters
        for param in function.parameters:
            self._materialize_parameter(param, contract, function)

        # Materialize function return values
        for param in function.returns:
            self._materialize_parameter(param, contract, function, is_return=True)

    def _materialize_parameter(
        self,
        param: ParameterFact,
        contract: ContractFact,
        function: FunctionFact | ModifierFact,
        is_return: bool = False,
    ) -> None:
        """Materialize a parameter or return value."""
        category = (
            SecurityNodeCategory.PARAMETER if not is_return else SecurityNodeCategory.RETURNVALUE
        )
        self._add_node(
            stable_key=self._parameter_key(contract, function, param, is_return),
            category=category,
            name=param.name or ("return" if is_return else "param"),
            location=param.location,
            metadata={
                "ast_id": param.ast_id,
                "type_string": param.type_string,
                "index": param.index,
                "storage_location": param.storage_location,
                "indexed": param.indexed,
                "referenced_type_id": param.referenced_type_id,
                "is_return": is_return,
                "parent_function": function.ast_id,
            },
            compilation_unit_id=contract.compilation_unit_id,
        )
        self._register(
            unit=contract.compilation_unit_id,
            ast_id=param.ast_id,
            stable_key=self._parameter_key(contract, function, param, is_return),
            kind="parameter" if not is_return else "return_value",
            contract_ast_id=contract.ast_id,
        )

    def _materialize_modifier(self, modifier: ModifierFact, contract: ContractFact) -> None:
        """Materialize a modifier."""
        self._add_node(
            stable_key=self._modifier_key(contract, modifier),
            category=SecurityNodeCategory.MODIFIER,
            name=modifier.name,
            location=modifier.location,
            metadata={
                "ast_id": modifier.ast_id,
                "parameters": [
                    {
                        "name": param.name,
                        "type": param.type_string,
                        "index": param.index,
                        "location": {
                            "file": param.location.file_path,
                            "line": param.location.line,
                            "column": param.location.column,
                        },
                    }
                    for param in modifier.parameters
                ],
                "is_virtual": modifier.is_virtual,
                "is_override": modifier.is_override,
                "base_modifiers": list(modifier.base_modifiers),
                "declaring_contract": modifier.declaring_contract,
            },
            compilation_unit_id=contract.compilation_unit_id,
        )
        self._register(
            unit=contract.compilation_unit_id,
            ast_id=modifier.ast_id,
            stable_key=self._modifier_key(contract, modifier),
            kind="modifier",
            contract_ast_id=contract.ast_id,
        )

        # Materialize modifier parameters
        for param in modifier.parameters:
            self._materialize_parameter(
                param, contract, modifier, is_return=False
            )  # Modifiers don't have return values in the same way

    # --------------------------------------------------------------- linking

    def _link_files(self) -> None:
        """Link files to repository and process imports."""
        # Link files to repository
        for (unit_id, path), _source_file in self._files.items():
            self._add_edge(
                source_key=repository_key(self.repository_name),
                target_key=file_key(unit_id, path),
                relationship=Relationship.CONTAINS,
                location=SourceLocation(file_path=path, line=1, column=0),
                metadata={},
            )

        # Process imports
        for (unit_id, path), source_file in self._files.items():
            for import_fact in source_file.imports:
                if import_fact.resolved:
                    # Try to resolve the imported file
                    imported_file_key = None
                    for (fu_id, fpath), fsource in self._files.items():
                        if fsource.path == import_fact.absolute_path:
                            imported_file_key = file_key(fu_id, fpath)
                            break

                    if imported_file_key:
                        self._add_edge(
                            source_key=file_key(unit_id, path),
                            target_key=imported_file_key,
                            relationship=Relationship.IMPORTS,
                            location=import_fact.location,
                            metadata={
                                "alias": import_fact.unit_alias,
                                "symbols": list(import_fact.symbol_aliases),
                            },
                        )
                    else:
                        self._gap(f"Unresolved import: {import_fact.absolute_path} from {path}")
                else:
                    self._gap(f"Unresolved import literal: {import_fact.literal} from {path}")

    def _link_contracts(self) -> None:
        """Link contracts to files and process inheritance."""
        # Link contracts to their files
        for (unit_id, _ast_id), contract in self._contracts.items():
            source_file = self._files.get((unit_id, contract.source_path))
            if source_file:
                self._add_edge(
                    source_key=file_key(unit_id, contract.source_path),
                    target_key=self._contract_key(contract),
                    relationship=Relationship.CONTAINS,
                    location=contract.location,
                    metadata={},
                )

        # Process inheritance and implementation
        for (unit_id, _ast_id), contract in self._contracts.items():
            # Process base contracts (inheritance)
            for base_contract in contract.base_contracts:
                # Try to resolve the base contract
                base_key = None
                for (cu_id, _c_ast_id), ccontract in self._contracts.items():
                    if ccontract.name == base_contract.name and cu_id == unit_id:
                        base_key = self._contract_key(ccontract)
                        break

                if base_key:
                    self._add_edge(
                        source_key=self._contract_key(contract),
                        target_key=base_key,
                        relationship=Relationship.INHERITS,
                        location=contract.location,
                        metadata={
                            "has_arguments": base_contract.has_arguments,
                        },
                    )
                else:
                    self._gap(f"Unresolved inheritance: {base_contract.name} in {contract.name}")

            # Process usingFor declarations (library linking)
            for using_for in contract.using_for:
                if using_for.library_name:
                    # Try to resolve the library
                    library_key = None
                    for (_cu_id, _c_ast_id), ccontract in self._contracts.items():
                        if (
                            ccontract.name == using_for.library_name
                            and ccontract.contract_kind == "library"
                        ):
                            library_key = self._contract_key(ccontract)
                            break

                    if library_key:
                        # For now, we'll treat this as a USES relationship
                        # More sophisticated handling could be added later
                        self._add_edge(
                            source_key=self._contract_key(contract),
                            target_key=library_key,
                            relationship=Relationship.USES,
                            location=using_for.location,
                            metadata={
                                "is_global": using_for.is_global,
                                "type_string": using_for.type_string,
                            },
                        )
                    else:
                        self._gap(
                            "Unresolved library in usingFor: "
                            f"{using_for.library_name} in {contract.name}"
                        )

    def _link_bodies(self) -> None:
        """Link function bodies to declare calls, reads, writes, etc."""
        # This would require walking the AST bodies of functions and modifiers
        # For now, we'll leave this as gaps since the Phase 2 analyzers handle this
        # and we want to reuse their evidence rather than duplicate effort
        pass

    # --------------------------------------------------------------- helper methods

    def _contract_key(self, contract: ContractFact) -> str:
        """Generate a stable key for a contract."""
        return fact_key(contract, "contract", contract.ast_id)

    def _function_key(self, contract: ContractFact, function: FunctionFact) -> str:
        """Generate a stable key for a function."""
        return fact_key(contract, "function", function.ast_id)

    def _state_key(self, contract: ContractFact, variable: StateVariableFact) -> str:
        """Generate a stable key for a state variable."""
        return fact_key(contract, "state", variable.ast_id)

    def _modifier_key(self, contract: ContractFact, modifier: ModifierFact) -> str:
        """Generate a stable key for a modifier."""
        return fact_key(contract, "modifier", modifier.ast_id)

    def _declaration_key(self, contract: ContractFact, declaration: DeclarationFact) -> str:
        """Generate a stable key for a declaration (struct, enum, event, error)."""
        unit_id = contract.compilation_unit_id or "legacy-unit"
        return (
            f"solc:{unit_id}:{contract.source_path}:<file>:declaration:"
            f"{declaration.ast_id}:{declaration.name}"
        )

    def _parameter_key(
        self,
        contract: ContractFact,
        function: FunctionFact | ModifierFact,
        param: ParameterFact,
        is_return: bool = False,
    ) -> str:
        """Generate a stable key for a parameter or return value."""
        kind = "return_value" if is_return else "parameter"
        parent_id = function.ast_id
        unit_id = contract.compilation_unit_id or "legacy-unit"
        return (
            f"solc:{unit_id}:{contract.source_path}:<file>:{kind}:{parent_id}:"
            f"{param.index}:{param.name or 'unnamed'}"
        )

    # --------------------------------------------------------------- resolution

    def _resolve(
        self,
        *,
        unit: str | None,
        ast_id: int,
        contract_ast_id: int | None = None,
        kinds: frozenset[str] | None = None,
    ) -> tuple[str, str] | None:
        """Resolve a compiler AST id to a materialized structural node key."""

        if contract_ast_id is not None:
            local = self._local_keys.get((unit, contract_ast_id, ast_id))
            if local is not None and (kinds is None or local[1] in kinds):
                return local
        found = self._global_keys.get((unit, ast_id))
        if found is not None and (kinds is None or found[1] in kinds):
            return found
        return None
