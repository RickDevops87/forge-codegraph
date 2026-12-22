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
    EmbeddingProvider,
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
    fresh.add_argument(
        "--require-preflight",
        action="store_true",
        help="require a verified Stage 1 Foundry/Hardhat preflight receipt before ingestion",
    )
    preflight = subparsers.add_parser(
        "preflight",
        help="Stage 1 mandatory Foundry/Hardhat build, compile, and test gate",
    )
    preflight.add_argument(
        "--toolchain",
        choices=["auto", "foundry", "hardhat"],
        default="auto",
    )
    preflight.add_argument("--timeout", type=_positive_float, default=300.0)
    export_report = subparsers.add_parser(
        "export-report",
        help="Stage 2 read-only export of findings and coverage gaps (JSON + Markdown)",
    )
    export_report.add_argument("--output-dir", type=Path)
    calibrate = subparsers.add_parser(
        "calibrate",
        help="manage pre-audit Solidity PDF readiness and 3-repo CodeHawks calibration",
    )
    calibrate_subparsers = calibrate.add_subparsers(dest="calibrate_command", required=True)
    calibrate_status_cmd = calibrate_subparsers.add_parser("status")
    calibrate_status_cmd.add_argument("--docs-dir", type=Path)
    calibrate_status_cmd.add_argument("--training-root", type=Path)
    calibrate_status_cmd.add_argument("--calibration-dir", type=Path)
    calibrate_status_cmd.add_argument("--model-id")
    calibrate_docs = calibrate_subparsers.add_parser("solidity-docs")
    calibrate_docs.add_argument("--docs-dir", type=Path, required=True)
    calibrate_record = calibrate_subparsers.add_parser("record")
    calibrate_record.add_argument("--repo", required=True)
    calibrate_record.add_argument("--model-id", required=True)
    calibrate_record.add_argument("--operator", required=True)
    calibrate_record.add_argument("--true-positives", type=int, required=True)
    calibrate_record.add_argument("--false-positives-rejected", type=int, required=True)
    calibrate_record.add_argument("--pocs-reproduced", type=int, required=True)
    calibrate_record.add_argument("--passed", action="store_true")
    calibrate_record.add_argument("--notes", default="")
    calibrate_record.add_argument("--calibration-dir", type=Path)
    embedded_assess = subparsers.add_parser(
        "embedded-assess",
        help="Stage 3 mandatory embedded-model hotspot scan over code and coverage gaps",
    )
    embedded_assess.add_argument(
        "--model",
        default=None,
        help="embedding model ID (env: FORGE_CODEGRAPH_EMBEDDING_MODEL; default: embeddinggemma)",
    )
    embedded_assess.add_argument(
        "--ollama-endpoint",
        default=None,
        help="loopback Ollama endpoint (env: FORGE_CODEGRAPH_OLLAMA_ENDPOINT)",
    )
    embedded_assess.add_argument(
        "--provider",
        choices=["ollama", "deterministic"],
        default="ollama",
    )
    embedded_assess.add_argument("--top-k", type=int, default=15)
    workflow = subparsers.add_parser(
        "workflow",
        help="Stage 4 dual-pass LLM audit, PoC runner, mitigation verifier & human gate",
    )
    wf_sub = workflow.add_subparsers(dest="workflow_command", required=True)
    wf_status = wf_sub.add_parser("status")
    wf_status.add_argument("--docs-dir", type=Path)
    wf_status.add_argument("--training-root", type=Path)
    wf_status.add_argument("--calibration-dir", type=Path)
    wf_status.add_argument("--model-id")
    wf_pass1 = wf_sub.add_parser("record-pass1")
    wf_pass1.add_argument("--model-id", required=True)
    wf_pass1.add_argument("--summary-file", type=Path, required=True)
    wf_pass1.add_argument("--candidates-file", type=Path)
    wf_pass1.add_argument("--notes", default="")
    wf_pass2 = wf_sub.add_parser("build-pass2-bundle")
    wf_pass2.add_argument("--docs-dir", type=Path)
    wf_pass2.add_argument("--allow-partial", action="store_true")
    wf_reg = wf_sub.add_parser("register-finding")
    wf_reg.add_argument("--finding-id", required=True)
    wf_reg.add_argument("--title", required=True)
    wf_reg.add_argument("--severity", required=True)
    wf_reg.add_argument("--contract", required=True)
    wf_reg.add_argument("--file-path", required=True)
    wf_reg.add_argument("--line", type=int, required=True)
    wf_reg.add_argument("--root-cause", required=True)
    wf_reg.add_argument("--impact", required=True)
    wf_reg.add_argument("--poc-file", type=Path, required=True)
    wf_reg.add_argument("--mitigation-target-file", required=True)
    wf_reg.add_argument("--mitigation-file", type=Path, required=True)
    wf_reg.add_argument("--model-id", required=True)
    wf_poc = wf_sub.add_parser("run-poc")
    wf_poc.add_argument("--finding-id", required=True)
    wf_poc.add_argument("--toolchain", choices=["auto", "foundry", "hardhat"], default="auto")
    wf_poc.add_argument("--timeout", type=_positive_float, default=300.0)
    wf_mit = wf_sub.add_parser("verify-mitigation")
    wf_mit.add_argument("--finding-id", required=True)
    wf_mit.add_argument("--toolchain", choices=["auto", "foundry", "hardhat"], default="auto")
    wf_mit.add_argument("--timeout", type=_positive_float, default=300.0)
    wf_adj = wf_sub.add_parser("adjudicate")
    wf_adj.add_argument("--finding-id", required=True)
    wf_adj.add_argument("--operator", required=True)
    wf_adj.add_argument("--decision", choices=["validated", "disproved"], required=True)
    wf_adj.add_argument("--rationale", required=True)
    wf_adj.add_argument("--mitigation-verified", action="store_true", default=None)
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
    elif args.command == "preflight":
        from forge_codegraph.preflight import PreflightError, run_preflight

        try:
            result = run_preflight(
                app.source,
                app.workspace,
                toolchain=args.toolchain,
                timeout=args.timeout,
            )
        except PreflightError as error:
            parser.error(str(error))
    elif args.command == "export-report":
        from forge_codegraph.export import export_codegraph_report

        try:
            result = export_codegraph_report(app.workspace, output_dir=args.output_dir)
        except FileNotFoundError as error:
            parser.error(str(error))
    elif args.command == "calibrate":
        from forge_codegraph.calibration import (
            calibration_status,
            record_calibration_result,
            solidity_docs_status,
        )

        try:
            if args.calibrate_command == "status":
                result = calibration_status(
                    app.workspace,
                    docs_dir=args.docs_dir,
                    training_root=args.training_root,
                    calibration_dir=args.calibration_dir,
                    model_id=args.model_id,
                )
            elif args.calibrate_command == "solidity-docs":
                result = solidity_docs_status(args.docs_dir)
            else:
                result = record_calibration_result(
                    app.workspace,
                    repo_slug=args.repo,
                    model_id=args.model_id,
                    operator=args.operator,
                    true_positives_found=args.true_positives,
                    false_positives_rejected=args.false_positives_rejected,
                    pocs_reproduced=args.pocs_reproduced,
                    passed=args.passed,
                    notes=args.notes,
                    calibration_dir=args.calibration_dir,
                )
        except (KeyError, ValueError) as error:
            parser.error(str(error))
    elif args.command == "embedded-assess":
        from forge_codegraph.embedded_assessment import (
            DEFAULT_EMBEDDING_MODEL,
            run_embedded_assessment,
        )
        from forge_codegraph.semantic import DeterministicEmbeddingProvider

        selected_model = (
            args.model
            or os.environ.get("FORGE_CODEGRAPH_EMBEDDING_MODEL")
            or DEFAULT_EMBEDDING_MODEL
        )
        selected_endpoint = (
            args.ollama_endpoint
            or os.environ.get("FORGE_CODEGRAPH_OLLAMA_ENDPOINT")
            or "http://127.0.0.1:11434"
        )
        embed_provider: EmbeddingProvider
        if args.provider == "deterministic":
            embed_provider = DeterministicEmbeddingProvider()
        else:
            embed_provider = OllamaEmbeddingProvider(endpoint=selected_endpoint)
        try:
            result = run_embedded_assessment(
                app.source,
                app.workspace,
                model=selected_model,
                ollama_endpoint=selected_endpoint,
                provider=embed_provider,
                top_k=args.top_k,
            )
        except (FileNotFoundError, SemanticRetrievalError, ValueError) as error:
            parser.error(str(error))
    elif args.command == "workflow":
        from forge_codegraph.workflow import (
            WorkflowError,
            adjudicate_finding,
            build_pass2_synthesis_bundle,
            record_pass1_audit,
            register_finding,
            run_finding_poc,
            verify_finding_mitigation,
            workflow_status,
        )

        try:
            if args.workflow_command == "status":
                result = workflow_status(
                    app.source,
                    app.workspace,
                    docs_dir=args.docs_dir,
                    training_root=args.training_root,
                    calibration_dir=args.calibration_dir,
                    model_id=args.model_id,
                )
            elif args.workflow_command == "record-pass1":
                summary_text = args.summary_file.read_text(encoding="utf-8")
                candidates_data = (
                    json.loads(args.candidates_file.read_text(encoding="utf-8"))
                    if args.candidates_file
                    else []
                )
                if not isinstance(candidates_data, list):
                    raise WorkflowError("candidates file must contain a JSON list")
                result = record_pass1_audit(
                    app.workspace,
                    model_id=args.model_id,
                    summary=summary_text,
                    candidates=candidates_data,
                    notes=args.notes,
                )
            elif args.workflow_command == "build-pass2-bundle":
                result = build_pass2_synthesis_bundle(
                    app.source,
                    app.workspace,
                    docs_dir=args.docs_dir,
                    allow_partial=args.allow_partial,
                )
            elif args.workflow_command == "register-finding":
                result = register_finding(
                    app.workspace,
                    finding_id=args.finding_id,
                    title=args.title,
                    severity=args.severity,
                    contract=args.contract,
                    file_path=args.file_path,
                    line=args.line,
                    root_cause=args.root_cause,
                    impact=args.impact,
                    poc_filename=args.poc_file.name,
                    poc_code=args.poc_file.read_text(encoding="utf-8"),
                    mitigation_target_file=args.mitigation_target_file,
                    mitigation_code=args.mitigation_file.read_text(encoding="utf-8"),
                    model_id=args.model_id,
                )
            elif args.workflow_command == "run-poc":
                result = run_finding_poc(
                    app.source,
                    app.workspace,
                    args.finding_id,
                    toolchain=args.toolchain,
                    timeout=args.timeout,
                )
            elif args.workflow_command == "verify-mitigation":
                result = verify_finding_mitigation(
                    app.source,
                    app.workspace,
                    args.finding_id,
                    toolchain=args.toolchain,
                    timeout=args.timeout,
                )
            else:
                result = adjudicate_finding(
                    app.workspace,
                    args.finding_id,
                    operator=args.operator,
                    decision=args.decision,
                    rationale=args.rationale,
                    mitigation_verified=args.mitigation_verified,
                )
        except (OSError, json.JSONDecodeError, WorkflowError, ValueError) as error:
            parser.error(str(error))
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
            if args.require_preflight:
                from forge_codegraph.preflight import PreflightError, verify_preflight_receipt

                try:
                    verify_preflight_receipt(app.source, app.workspace)
                except PreflightError as error:
                    parser.error(str(error))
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
