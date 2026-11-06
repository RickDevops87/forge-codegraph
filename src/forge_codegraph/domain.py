from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

type JsonValue = None | bool | int | float | str | list[JsonValue] | dict[str, JsonValue]
type JsonObject = dict[str, JsonValue]
type AstNode = dict[str, Any]


class SecurityNodeCategory(StrEnum):
    CONTRACT = "contract"
    FUNCTION = "function"
    STATE_VARIABLE = "state_variable"
    MODIFIER = "modifier"
    ROLE = "role"
    PRIVILEGE = "privilege"
    ASSET = "asset"
    TOKEN = "token"
    ORACLE = "oracle"
    BRIDGE = "bridge"
    EXTERNAL_CONTRACT = "external_contract"
    PROXY = "proxy"
    IMPLEMENTATION = "implementation"
    INITIALIZER = "initializer"
    STORAGE_SLOT = "storage_slot"
    ABI_FUNCTION = "ABI_function"
    FUNCTION_SELECTOR = "function_selector"
    FRONTEND_ACTION = "frontend_action"
    WALLET_METHOD = "wallet_method"
    DEPLOYMENT_ADDRESS = "deployment_address"
    CHAIN = "chain"
    SIGNER = "signer"
    TRUST_BOUNDARY = "trust_boundary"
    # Phase 3 Structural Node Categories
    REPOSITORY = "repository"
    FILE = "file"
    INTERFACE = "interface"
    LIBRARY = "library"
    STRUCT = "struct"
    ENUM = "enum"
    EVENT = "event"
    ERROR = "error"
    PARAMETER = "parameter"
    RETURNVALUE = "return_value"


class Relationship(StrEnum):
    READS_STATE = "reads_state"
    WRITES_STATE = "writes_state"
    GUARDED_BY = "guarded_by"
    REQUIRES_ROLE = "requires_role"
    EXTERNAL_CALL = "external_call"
    DELEGATECALLS_TO = "delegatecalls_to"
    TRANSFERS_NATIVE = "transfers_native"
    TRANSFERS_TOKEN = "transfers_token"
    APPROVES_SPENDER = "approves_spender"
    MINTS = "mints"
    BURNS = "burns"
    USES_ORACLE = "uses_oracle"
    UPGRADES_TO = "upgrades_to"
    INITIALIZES = "initializes"
    SHARES_STORAGE_WITH = "shares_storage_with"
    FRONTEND_CALLS = "frontend_calls"
    SIGNS_PAYLOAD = "signs_payload"
    REACHABLE_FROM = "reachable_from"
    # Phase 3 Structural Relationships
    CONTAINS = "contains"
    IMPORTS = "imports"
    INHERITS = "inherits"
    IMPLEMENTS = "implements"
    DECLARES = "declares"
    CALLS = "calls"
    READS = "reads"
    WRITES = "writes"
    USES = "uses"
    OVERRIDES = "overrides"
    GUARDS = "guards"

    # Phase 4 Execution Relationships
    ENTRYPOINT = "entrypoint"
    INTERNAL_CALL = "internal_call"
    CALLBACK = "callback"

    # Phase 4 State Relationships
    MODIFIES_STATE = "modifies_state"
    STATE_TRANSITION = "state_transition"

    # Phase 4 Value Relationships
    RECEIVES_VALUE = "receives_value"
    TRANSFERS_VALUE = "transfers_value"
    ACCOUNTING_OPERATION = "accounting_operation"

    # Phase 4 Security Relationships
    AUTHORIZES = "authorizes"
    PRIVILEGED_OPERATION = "privileged_operation"
    TRUST_BOUNDARY = "trust_boundary"

    # Phase 4 Upgradeability Relationships
    IMPLEMENTATION = "implementation"
    PROXY = "proxy"
    ADMIN = "admin"


class EvidenceSource(StrEnum):
    CODEGRAPH = "codegraph-tree-sitter"
    SOLC_AST = "solc-ast"
    FOUNDRY_BUILD_INFO = "foundry-build-info"
    STORAGE_LAYOUT = "storage-layout"
    ABI = "abi"
    SLITHER_HINT = "slither-hint"
    MANUAL_CONFIRMATION = "manual-confirmation"
    RUNTIME_EVIDENCE = "runtime-evidence"


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class ValidationStatus(StrEnum):
    UNREVIEWED = "unreviewed"
    NEEDS_REVIEW = "needs-review"
    MANUALLY_CONFIRMED = "manually-confirmed"
    RUNTIME_CONFIRMED = "runtime-confirmed"
    REJECTED = "rejected"
    UNRESOLVED = "unresolved"


class CoverageState(StrEnum):
    UNSEEN = "unseen"
    INSPECTED = "inspected"
    INVESTIGATED = "investigated"


class AssessmentOutcome(StrEnum):
    UNASSESSED = "unassessed"
    NO_ISSUE_IDENTIFIED = "no_issue_identified"


class ReviewState(StrEnum):
    NONE = "none"
    REQUIRES_REVIEW = "requires_review"


class AuditCoverageReferenceKind(StrEnum):
    COVERAGE_GAP = "coverage_gap"
    SECURITY_EDGE = "security_edge"
    EVIDENCE = "evidence"
    SECURITY_FINDING = "security_finding"


@dataclass(frozen=True)
class AuditCoverageReference:
    kind: AuditCoverageReferenceKind
    identifier: str

    def validate(self) -> None:
        if not self.identifier.strip():
            raise ValueError("identifier must be non-blank")


@dataclass(frozen=True)
class AuditCoverageEventRequest:
    subject_stable_key: str
    snapshot_id: str
    scope_id: str
    coverage_state: CoverageState
    assessment_outcome: AssessmentOutcome
    review_state: ReviewState
    review_reason: str | None
    work_summary: str
    actor: str
    references: tuple[AuditCoverageReference, ...] = ()

    def validate(self) -> None:
        for field_name, value in (
            ("subject_stable_key", self.subject_stable_key),
            ("snapshot_id", self.snapshot_id),
            ("scope_id", self.scope_id),
            ("work_summary", self.work_summary),
            ("actor", self.actor),
        ):
            if not value.strip():
                raise ValueError(f"{field_name} must be non-blank")
        if self.coverage_state is CoverageState.UNSEEN:
            raise ValueError("UNSEEN is derived and cannot be recorded")
        if (
            self.assessment_outcome is AssessmentOutcome.NO_ISSUE_IDENTIFIED
            and self.coverage_state is not CoverageState.INVESTIGATED
        ):
            raise ValueError("NO_ISSUE_IDENTIFIED requires INVESTIGATED")
        if self.review_state is ReviewState.REQUIRES_REVIEW and not (
            self.review_reason and self.review_reason.strip()
        ):
            raise ValueError("review_reason is required for REQUIRES_REVIEW")
        for reference in self.references:
            reference.validate()


class DerivationKind(StrEnum):
    COMPILER_DIRECT = "compiler_direct"
    STRUCTURAL = "structural"
    SEMANTIC_DERIVED = "semantic_derived"


@dataclass(frozen=True)
class SourceLocation:
    file_path: str
    line: int | None
    column: int | None
    offset: int | None = None
    length: int | None = None


@dataclass(frozen=True)
class CodeGraphNode:
    id: str
    kind: str
    name: str
    qualified_name: str
    file_path: str
    language: str
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    signature: str | None
    provenance: str = EvidenceSource.CODEGRAPH


@dataclass(frozen=True)
class CodeGraphEdge:
    source: str
    target: str
    kind: str
    line: int | None
    column: int | None
    provenance: str | None
    metadata: str | None


@dataclass(frozen=True)
class CodeGraphFile:
    path: str
    content_hash: str
    language: str
    node_count: int
    errors: str | None


@dataclass(frozen=True)
class UnresolvedReference:
    from_node_id: str
    reference_name: str
    reference_kind: str
    file_path: str
    line: int
    column: int
    status: str


@dataclass(frozen=True)
class ParameterFact:
    """A declared parameter or named/unnamed return value of a callable declaration."""

    ast_id: int
    name: str
    type_string: str
    index: int
    location: SourceLocation
    storage_location: str | None = None
    indexed: bool = False
    referenced_type_id: int | None = None


@dataclass(frozen=True)
class DeclarationFact:
    """A struct, enum, event, or error declaration (contract-level or file-level)."""

    ast_id: int
    name: str
    kind: str
    location: SourceLocation
    members: tuple[str, ...] = ()
    parameters: tuple[ParameterFact, ...] = ()
    declaring_contract: str | None = None
    canonical_name: str | None = None
    anonymous: bool = False


@dataclass(frozen=True)
class BaseContractFact:
    """A direct inheritance specifier as written in the contract header."""

    name: str
    ast_id: int | None
    location: SourceLocation
    has_arguments: bool = False


@dataclass(frozen=True)
class UsingForFact:
    """A `using L for T` directive."""

    ast_id: int
    library_name: str | None
    library_ast_id: int | None
    type_string: str | None
    is_global: bool
    location: SourceLocation


@dataclass(frozen=True)
class ImportFact:
    """An import directive with the compiler-resolved absolute path."""

    ast_id: int
    source_path: str
    absolute_path: str
    literal: str
    unit_alias: str
    symbol_aliases: tuple[str, ...]
    location: SourceLocation
    resolved: bool = True


@dataclass(frozen=True)
class SourceFileFact:
    """A compiled Solidity source unit."""

    path: str
    ast_id: int
    content_hash: str
    license: str | None
    pragmas: tuple[str, ...]
    imports: tuple[ImportFact, ...]
    contract_ast_ids: tuple[int, ...]
    declarations: tuple[DeclarationFact, ...] = ()
    compilation_unit_id: str | None = None
    artifact_hash: str | None = None


@dataclass(frozen=True)
class FunctionFact:
    ast_id: int
    name: str
    kind: str
    visibility: str
    mutability: str
    location: SourceLocation
    modifiers: tuple[tuple[str, int | None], ...]
    ast: AstNode = field(repr=False)
    parameters: tuple[ParameterFact, ...] = ()
    returns: tuple[ParameterFact, ...] = ()
    base_functions: tuple[int, ...] = ()
    is_virtual: bool = False
    is_override: bool = False
    declaring_contract: str | None = None
    canonical_signature: str | None = None
    selector: str | None = None

    @property
    def display_name(self) -> str:
        return self.name or self.kind


@dataclass(frozen=True)
class StateVariableFact:
    ast_id: int
    name: str
    visibility: str
    location: SourceLocation
    storage_namespace: str | None = None
    declaring_contract: str | None = None
    type_string: str | None = None


@dataclass(frozen=True)
class ModifierFact:
    ast_id: int
    name: str
    location: SourceLocation
    ast: AstNode = field(repr=False)
    parameters: tuple[ParameterFact, ...] = ()
    base_modifiers: tuple[int, ...] = ()
    is_virtual: bool = False
    is_override: bool = False
    declaring_contract: str | None = None


@dataclass(frozen=True)
class ContractFact:
    ast_id: int
    name: str
    source_path: str
    location: SourceLocation
    functions: tuple[FunctionFact, ...]
    variables: tuple[StateVariableFact, ...]
    modifiers: tuple[ModifierFact, ...]
    abi: tuple[JsonObject, ...]
    storage_layout: JsonObject
    compilation_unit_id: str | None = None
    artifact_hash: str | None = None
    method_identifiers: dict[str, str] = field(default_factory=dict)
    source_bytes: bytes = field(default=b"", repr=False)
    source_bytes_by_path: dict[str, bytes] = field(default_factory=dict, repr=False)
    linearized_base_contracts: tuple[int, ...] = ()
    compiler_context: Any | None = None
    contract_kind: str = "contract"
    is_abstract: bool = False
    base_contracts: tuple[BaseContractFact, ...] = ()
    declarations: tuple[DeclarationFact, ...] = ()
    using_for: tuple[UsingForFact, ...] = ()

    @property
    def compiler_version(self) -> str | None:
        context = self.compiler_context
        return getattr(context, "compiler_version", None)


@dataclass(frozen=True)
class CompilationUnitFact:
    id: str
    artifact_path: Path
    artifact_hash: str
    compiler_version: str
    settings: JsonObject
    remappings: tuple[str, ...]


@dataclass(frozen=True)
class CompilerBundle:
    build_info_paths: tuple[Path, ...]
    compiler_version: str
    settings: JsonObject
    remappings: tuple[str, ...]
    contracts: tuple[ContractFact, ...]
    artifact_hashes: dict[str, str]
    coverage_gaps: tuple[str, ...]
    compilation_units: tuple[CompilationUnitFact, ...] = ()
    source_files: tuple[SourceFileFact, ...] = ()


@dataclass(frozen=True)
class RelationshipFact:
    source_key: str
    target_key: str | None
    relationship: Relationship
    location: SourceLocation
    evidence_source: EvidenceSource
    confidence: Confidence
    validation_status: ValidationStatus
    analyzer: str
    metadata: JsonObject
    unresolved_target: str | None = None
    derivation_kind: DerivationKind = DerivationKind.SEMANTIC_DERIVED
    evidence_node_ids: tuple[int, ...] = ()


@dataclass(frozen=True)
class GraphNodeRef:
    """A snapshot- and scope-bound node returned by the public query layer."""

    id: str
    stable_key: str
    category: SecurityNodeCategory
    name: str
    file_path: str | None
    line: int | None
    column: int | None


@dataclass(frozen=True)
class GraphEdgeRef:
    """A provenance-bearing relationship returned by the public query layer."""

    id: str
    source: GraphNodeRef
    target: GraphNodeRef | None
    relationship: Relationship
    evidence_source: EvidenceSource
    confidence: Confidence
    validation_status: ValidationStatus
    derivation_kind: DerivationKind
    evidence_node_ids: tuple[int, ...]
    file_path: str
    line: int | None
    column: int | None
    analyzer_version: str


@dataclass(frozen=True)
class GraphPath:
    nodes: tuple[GraphNodeRef, ...]
    edges: tuple[GraphEdgeRef, ...]


@dataclass(frozen=True)
class QueryResult[QueryItem]:
    items: tuple[QueryItem, ...]
    nodes: tuple[GraphNodeRef, ...]
    edges: tuple[GraphEdgeRef, ...]
    truncated: bool = False
