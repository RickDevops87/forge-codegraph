from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path

from forge_codegraph.domain import (
    AssessmentOutcome,
    AuditCoverageEventRequest,
    AuditCoverageReference,
    AuditCoverageReferenceKind,
    CoverageState,
    ReviewState,
)
from forge_codegraph.fresh import discover_repository
from forge_codegraph.investigation import (
    AcceptProposalRequest,
    ClaimReference,
    ClaimReferenceKind,
    EncryptedBodyType,
    InvestigationCreateRequest,
    InvestigationError,
    ProposalKind,
)
from forge_codegraph.investigation_context import ContextManifest
from forge_codegraph.queries import QUERY_OPERATIONS, QueryLimitError
from forge_codegraph.semantic import (
    ChunkConfig,
    CorpusKind,
    OllamaEmbeddingProvider,
    SemanticRetrievalError,
)
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.snapshot import SourceKind


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("compiler timeout must be a number") from error
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("compiler timeout must be greater than zero")
    return parsed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forge-codegraph",
        description="Local evidence-backed Web3 security graph enrichment",
    )
    parser.add_argument("--target", type=Path, help="legacy alias for --source")
    parser.add_argument("--source", type=Path, help="immutable source origin to identify")
    parser.add_argument(
        "--workspace",
        type=Path,
        help="directory holding compiler inputs and the writable .forge-codegraph sidecar",
    )
    parser.add_argument(
        "--source-kind",
        choices=["auto", *[kind.value for kind in SourceKind]],
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="capture a content-addressed dirty Git state instead of rejecting it",
    )
    parser.add_argument(
        "--scope-path",
        action="append",
        default=None,
        help="in-scope path, directory, or glob (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("init")
    ingest = subparsers.add_parser("ingest")
    ingest.add_argument("--codegraph-db", type=Path, required=True)
    ingest.add_argument("--build-info", type=Path, action="append", required=True)
    ingest.add_argument(
        "--source-kind",
        dest="ingest_source_kind",
        choices=["auto", *[kind.value for kind in SourceKind]],
    )
    ingest.add_argument("--dry-run", action="store_true")
    fresh = subparsers.add_parser(
        "fresh-ingest",
        help="discover and compile a fresh Solidity repository without a CodeGraph DB",
    )
    fresh.add_argument("--compiler", default="solc")
    fresh.add_argument("--compiler-timeout", type=_positive_float, default=30.0)
    fresh.add_argument("--dry-run", action="store_true")
    analyze = subparsers.add_parser("analyze", help="run the complete all-severity static analysis")
    analyze.add_argument("--dry-run", action="store_true")
    audit = subparsers.add_parser("audit", help="full audit; alias for all-severity analyze")
    audit.add_argument("--dry-run", action="store_true")
    subparsers.add_parser("status")
    coverage = subparsers.add_parser("coverage")
    coverage_subparsers = coverage.add_subparsers(dest="coverage_command")
    coverage_record = coverage_subparsers.add_parser(
        "record", help="append an explicit audit coverage event"
    )
    coverage_record.add_argument("--subject", required=True)
    coverage_record.add_argument("--snapshot-id", required=True)
    coverage_record.add_argument("--scope-id", required=True)
    coverage_record.add_argument(
        "--state",
        choices=[CoverageState.INSPECTED.value, CoverageState.INVESTIGATED.value],
        required=True,
    )
    coverage_record.add_argument(
        "--assessment",
        choices=[outcome.value for outcome in AssessmentOutcome],
        required=True,
    )
    coverage_record.add_argument(
        "--review", choices=[state.value for state in ReviewState], required=True
    )
    coverage_record.add_argument("--review-reason")
    coverage_record.add_argument("--work-summary", required=True)
    coverage_record.add_argument("--actor", required=True)
    coverage_record.add_argument("--reference", action="append", default=[])
    query = subparsers.add_parser("query", help="run a bounded read-only graph query")
    query.add_argument("--operation", choices=QUERY_OPERATIONS, required=True)
    query.add_argument("--subject", required=True)
    query.add_argument("--target", dest="query_target")
    query.add_argument("--max-depth", type=int, default=4)
    query.add_argument("--max-results", type=int, default=100)
    query.add_argument("--json", dest="query_json", action="store_true")
    semantic = subparsers.add_parser("semantic", help="run bounded local semantic retrieval")
    semantic_subparsers = semantic.add_subparsers(dest="semantic_command", required=True)
    semantic_build = semantic_subparsers.add_parser("build", help="build an immutable local index")
    semantic_status = semantic_subparsers.add_parser("status", help="derive index coherence")
    semantic_query = semantic_subparsers.add_parser(
        "query", help="retrieve attributable candidates"
    )
    semantic_benchmark = semantic_subparsers.add_parser(
        "benchmark", help="benchmark local retrieval"
    )
    for command in (semantic_build, semantic_status, semantic_query, semantic_benchmark):
        command.add_argument("--snapshot-id", required=True)
        command.add_argument("--scope-id", required=True)
        command.add_argument("--model", required=True)
    semantic_build.add_argument("--max-characters", type=int, default=1200)
    semantic_build.add_argument("--overlap-characters", type=int, default=200)
    semantic_build.add_argument(
        "--corpus", action="append", choices=[kind.value for kind in CorpusKind]
    )
    for command in (semantic_status, semantic_query, semantic_benchmark):
        command.add_argument("--index-id", required=True)
    semantic_query.add_argument("--text", required=True)
    semantic_query.add_argument("--max-results", type=int, default=10)
    semantic_benchmark.add_argument("--questions", type=Path, required=True)
    semantic_benchmark.add_argument("--max-results", type=int, default=10)
    investigation = subparsers.add_parser(
        "investigation",
        help="run bounded human-gated AI investigation workflows",
    )
    investigation_subparsers = investigation.add_subparsers(
        dest="investigation_command",
        required=True,
    )
    investigation_create = investigation_subparsers.add_parser("create")
    investigation_create.add_argument("--repository-id", required=True)
    investigation_create.add_argument("--snapshot-id", required=True)
    investigation_create.add_argument("--scope-id", required=True)
    investigation_create.add_argument("--operator", required=True)
    investigation_create.add_argument("--purpose", required=True)
    investigation_invoke = investigation_subparsers.add_parser("invoke")
    investigation_invoke.add_argument("--investigation-id", required=True)
    investigation_invoke.add_argument("--profile", required=True)
    investigation_invoke.add_argument("--profile-config", type=Path, required=True)
    investigation_invoke.add_argument("--model", required=True)
    investigation_invoke.add_argument("--context-manifest", type=Path, required=True)
    investigation_invoke.add_argument("--transcript-key-ref", required=True)
    investigation_status = investigation_subparsers.add_parser("status")
    status_selection = investigation_status.add_mutually_exclusive_group(required=True)
    status_selection.add_argument("--investigation-id")
    status_selection.add_argument("--invocation-id")
    investigation_accept = investigation_subparsers.add_parser("accept")
    investigation_accept.add_argument("--invocation-id", required=True)
    investigation_accept.add_argument("--proposal-hash", required=True)
    investigation_accept.add_argument(
        "--kind",
        choices=[kind.value for kind in ProposalKind],
        required=True,
    )
    investigation_accept.add_argument("--operator", required=True)
    investigation_accept.add_argument("--accepted-text-file", type=Path, required=True)
    investigation_accept.add_argument("--references-file", type=Path)
    investigation_accept.add_argument("--edited", action="store_true")
    investigation_accept.add_argument("--transcript-key-ref", required=True)
    investigation_dismiss = investigation_subparsers.add_parser("dismiss")
    investigation_dismiss.add_argument("--invocation-id", required=True)
    investigation_dismiss.add_argument("--proposal-hash", required=True)
    investigation_dismiss.add_argument("--operator", required=True)
    investigation_reject = investigation_subparsers.add_parser("reject")
    investigation_reject.add_argument("--invocation-id", required=True)
    investigation_reject.add_argument("--proposal-hash", required=True)
    investigation_reject.add_argument("--operator", required=True)
    investigation_reject.add_argument("--rationale-file", type=Path)
    investigation_reject.add_argument("--transcript-key-ref")
    transcript = investigation_subparsers.add_parser("transcript")
    transcript_subparsers = transcript.add_subparsers(
        dest="transcript_command",
        required=True,
    )
    transcript_export = transcript_subparsers.add_parser("export")
    transcript_export.add_argument("--invocation-id", required=True)
    transcript_export.add_argument(
        "--type",
        choices=[
            EncryptedBodyType.RENDERED_PROMPT.value,
            EncryptedBodyType.TOOL_TURN_PROMPT.value,
            EncryptedBodyType.RAW_RESPONSE.value,
        ],
        required=True,
    )
    transcript_export.add_argument("--operator", required=True)
    transcript_export.add_argument("--transcript-key-ref", required=True)
    transcript_export.add_argument("--output", type=Path, required=True)
    return parser


def _print(value: dict[str, object], as_json: bool) -> None:
    if as_json:
        print(json.dumps(value, indent=2, sort_keys=True))
        return
    for key, item in value.items():
        if key == "dirty" and item:
            print("WARNING: DIRTY WORKTREE - results are not reproducible at commit alone")
        if isinstance(item, (dict, list)):
            print(f"{key}: {json.dumps(item, sort_keys=True)}")
        else:
            print(f"{key}: {item}")


def _coverage_references(values: list[str]) -> tuple[AuditCoverageReference, ...]:
    kinds = {
        "gap": AuditCoverageReferenceKind.COVERAGE_GAP,
        "edge": AuditCoverageReferenceKind.SECURITY_EDGE,
        "evidence": AuditCoverageReferenceKind.EVIDENCE,
        "finding": AuditCoverageReferenceKind.SECURITY_FINDING,
    }
    references: list[AuditCoverageReference] = []
    for value in values:
        prefix, separator, identifier = value.partition(":")
        if not separator or prefix not in kinds or not identifier.strip():
            allowed = ", ".join(f"{item}:<id>" for item in kinds)
            raise ValueError(f"invalid coverage reference {value!r}; expected {allowed}")
        references.append(AuditCoverageReference(kind=kinds[prefix], identifier=identifier))
    return tuple(references)


def _claim_references(path: Path | None) -> tuple[ClaimReference, ...]:
    if path is None:
        return ()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise InvestigationError("unable to load claim references") from error
    if not isinstance(raw, list):
        raise InvestigationError("claim references must be a list")
    references: list[ClaimReference] = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"kind", "id"}:
            raise InvestigationError("claim reference fields are invalid")
        kind = item["kind"]
        identifier = item["id"]
        if not isinstance(kind, str) or not isinstance(identifier, str):
            raise InvestigationError("claim reference values must be strings")
        try:
            references.append(ClaimReference(ClaimReferenceKind(kind), identifier))
        except ValueError as error:
            raise InvestigationError("claim reference kind is invalid") from error
    return tuple(references)


def _context_manifest(path: Path) -> ContextManifest:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise InvestigationError("unable to load context manifest") from error
    return ContextManifest.from_json(raw)


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    app = ForgeCodeGraph(
        source=args.source or args.target or Path.cwd(),
        workspace=args.workspace,
        source_kind=(
            None
            if getattr(args, "ingest_source_kind", None) == "auto"
            or (
                getattr(args, "ingest_source_kind", None) is None
                and args.source_kind in {None, "auto"}
            )
            else getattr(args, "ingest_source_kind", None) or args.source_kind
        ),
        allow_dirty=args.allow_dirty,
        scope_paths=tuple(args.scope_path) if args.scope_path is not None else None,
    )
    result: dict[str, object]
    if args.command == "init":
        result = app.init()
    elif args.command == "ingest":
        if args.dry_run:
            result = {
                "dry_run": True,
                "source": str(app.source),
                "workspace": str(app.workspace),
                "codegraph_db": str(args.codegraph_db.resolve()),
                "build_info": [str(path.resolve()) for path in args.build_info],
            }
        else:
            result = app.ingest(args.codegraph_db, args.build_info)
    elif args.command == "fresh-ingest":
        if args.dry_run:
            repository = discover_repository(app.source)
            result = {
                "dry_run": True,
                "fresh_ingestion": True,
                "source": str(app.source),
                "workspace": str(app.workspace),
                "source_roots": list(repository.source_roots),
                "import_roots": list(repository.import_roots),
                "source_files": list(repository.source_files),
                "remappings": list(repository.remappings),
                "compiler": args.compiler,
                "compiler_timeout": args.compiler_timeout,
            }
        else:
            result = app.ingest_fresh(
                compiler=args.compiler,
                compiler_timeout=args.compiler_timeout,
            )
    elif args.command in {"analyze", "audit"}:
        result = (
            {
                "dry_run": True,
                "source": str(app.source),
                "workspace": str(app.workspace),
                "severity_policy": "all-severities",
            }
            if args.dry_run
            else app.analyze()
        )
    elif args.command == "status":
        result = app.status()
    elif args.command == "query":
        try:
            result = app.query(
                args.operation,
                subject=args.subject,
                target=args.query_target,
                max_depth=args.max_depth,
                max_results=args.max_results,
            )
        except (QueryLimitError, ValueError) as error:
            parser.error(str(error))
    elif args.command == "coverage":
        if args.coverage_command == "record":
            try:
                request = AuditCoverageEventRequest(
                    subject_stable_key=args.subject,
                    snapshot_id=args.snapshot_id,
                    scope_id=args.scope_id,
                    coverage_state=CoverageState(args.state),
                    assessment_outcome=AssessmentOutcome(args.assessment),
                    review_state=ReviewState(args.review),
                    review_reason=args.review_reason,
                    work_summary=args.work_summary,
                    actor=args.actor,
                    references=_coverage_references(args.reference),
                )
                result = app.record_coverage_event(request)
            except ValueError as error:
                parser.error(str(error))
        else:
            result = app.coverage()
    elif args.command == "investigation":
        from forge_codegraph.chat_providers import (
            EnvCredentialResolver,
            EnvTranscriptKeyProvider,
            OpenAICompatibleChatAdapter,
            ProviderProfileLoader,
        )

        try:
            if args.investigation_command == "create":
                result = {
                    "investigation_id": app.investigation_create(
                        InvestigationCreateRequest(
                            repository_id=args.repository_id,
                            snapshot_id=args.snapshot_id,
                            scope_id=args.scope_id,
                            operator=args.operator,
                            purpose=args.purpose,
                        )
                    )
                }
            elif args.investigation_command == "invoke":
                profile = ProviderProfileLoader().load(args.profile_config, args.profile)
                invocation_id, proposals = app.investigation_invoke(
                    investigation_id=args.investigation_id,
                    profile=profile,
                    model=args.model,
                    manifest=_context_manifest(args.context_manifest),
                    adapter=OpenAICompatibleChatAdapter(),
                    credential_resolver=EnvCredentialResolver(os.environ),
                    transcript_key_provider=EnvTranscriptKeyProvider(os.environ),
                    transcript_key_reference=args.transcript_key_ref,
                    embedding_provider=OllamaEmbeddingProvider(),
                )
                result = {
                    "invocation_id": invocation_id,
                    "proposals": [
                        {"hash": proposal.hash, "kind": proposal.kind.value, "text": proposal.text}
                        for proposal in proposals
                    ],
                }
            elif args.investigation_command == "status":
                result = app.investigation_status(
                    investigation_id=args.investigation_id,
                    invocation_id=args.invocation_id,
                )
            elif args.investigation_command == "accept":
                try:
                    accepted_text = args.accepted_text_file.read_text(encoding="utf-8")
                except OSError as error:
                    raise InvestigationError("unable to load accepted text file") from error
                result = app.investigation_accept(
                    AcceptProposalRequest(
                        invocation_id=args.invocation_id,
                        proposal_hash=args.proposal_hash,
                        kind=ProposalKind(args.kind),
                        operator=args.operator,
                        accepted_text=accepted_text,
                        edited=args.edited,
                        references=_claim_references(args.references_file),
                        transcript_key=EnvTranscriptKeyProvider(os.environ).resolve(
                            args.transcript_key_ref
                        ),
                    )
                )
            elif args.investigation_command == "dismiss":
                result = app.investigation_dismiss(
                    invocation_id=args.invocation_id,
                    proposal_hash=args.proposal_hash,
                    operator=args.operator,
                )
            elif args.investigation_command == "reject":
                if bool(args.rationale_file) != bool(args.transcript_key_ref):
                    raise InvestigationError(
                        "reject rationale and transcript key reference must be supplied together"
                    )
                rationale = None
                if args.rationale_file is not None:
                    try:
                        rationale = args.rationale_file.read_text(encoding="utf-8")
                    except OSError as error:
                        raise InvestigationError(
                            "unable to load rejection rationale file"
                        ) from error
                transcript_key = (
                    EnvTranscriptKeyProvider(os.environ).resolve(args.transcript_key_ref)
                    if args.transcript_key_ref
                    else None
                )
                result = app.investigation_reject(
                    invocation_id=args.invocation_id,
                    proposal_hash=args.proposal_hash,
                    operator=args.operator,
                    rationale=rationale,
                    transcript_key=transcript_key,
                )
            elif args.investigation_command == "transcript":
                if args.transcript_command != "export":
                    raise AssertionError("unsupported investigation transcript command")
                result = app.investigation_export_transcript(
                    invocation_id=args.invocation_id,
                    body_type=args.type,
                    transcript_key=EnvTranscriptKeyProvider(os.environ).resolve(
                        args.transcript_key_ref
                    ),
                    operator=args.operator,
                    output=args.output,
                )
            else:
                raise AssertionError("unsupported investigation command")
        except (InvestigationError, ValueError) as error:
            parser.error(str(error))
    elif args.command == "semantic":
        provider = OllamaEmbeddingProvider()
        try:
            if args.semantic_command == "build":
                corpora = tuple(
                    CorpusKind(value) for value in (args.corpus or ["source", "evidence"])
                )
                result = app.semantic_build(
                    snapshot_id=args.snapshot_id,
                    scope_id=args.scope_id,
                    model=args.model,
                    provider=provider,
                    chunk_config=ChunkConfig(
                        max_characters=args.max_characters,
                        overlap_characters=args.overlap_characters,
                    ),
                    corpus_kinds=corpora,
                )
            elif args.semantic_command == "status":
                result = app.semantic_status(
                    index_id=args.index_id,
                    snapshot_id=args.snapshot_id,
                    scope_id=args.scope_id,
                    model=args.model,
                    provider=provider,
                )
            elif args.semantic_command == "query":
                result = app.semantic_query(
                    index_id=args.index_id,
                    snapshot_id=args.snapshot_id,
                    scope_id=args.scope_id,
                    model=args.model,
                    provider=provider,
                    text=args.text,
                    max_results=args.max_results,
                )
            elif args.semantic_command == "benchmark":
                result = app.semantic_benchmark(
                    index_id=args.index_id,
                    snapshot_id=args.snapshot_id,
                    scope_id=args.scope_id,
                    model=args.model,
                    provider=provider,
                    questions_path=args.questions,
                    max_results=args.max_results,
                )
            else:
                raise AssertionError("unsupported semantic command")
        except (SemanticRetrievalError, ValueError) as error:
            parser.error(str(error))
    else:
        raise AssertionError(f"unsupported command: {args.command}")
    _print(result, args.json or getattr(args, "query_json", False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
