from __future__ import annotations

import hashlib
import json
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import TYPE_CHECKING, cast

from forge_codegraph import __version__
from forge_codegraph.adapters.codegraph import CodeGraphAdapter
from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers import (
    StructuralAnalyzer,
    materialize_entrypoints,
)
from forge_codegraph.analyzers.analysis import ANALYSIS_VERSION, analyze_contract
from forge_codegraph.analyzers.common import fact_key
from forge_codegraph.db import SCHEMA_VERSION, SecurityGraph, stable_id
from forge_codegraph.domain import (
    AuditCoverageEventRequest,
    CompilerBundle,
    ContractFact,
    EvidenceSource,
    JsonObject,
    SecurityNodeCategory,
)
from forge_codegraph.snapshot import SnapshotError, SourceSnapshot
from forge_codegraph.source_access import (
    SourceManifest,
    SourceManifestService,
    SourceRead,
    SourceReadService,
)

if TYPE_CHECKING:
    from forge_codegraph.chat_providers import (
        ChatProviderAdapter,
        CredentialResolver,
        ProviderProfile,
        TranscriptKeyProvider,
    )
    from forge_codegraph.investigation import (
        AcceptProposalRequest,
        InvestigationCreateRequest,
        InvestigationProposal,
        TranscriptKey,
    )
    from forge_codegraph.investigation_context import ContextManifest
    from forge_codegraph.reconciliation import ReconciliationRequest, ReconciliationResult
    from forge_codegraph.semantic import ChunkConfig, CorpusKind, EmbeddingProvider


class UnsafeTarget(ValueError):
    """The requested target would make the writable boundary ambiguous."""


def _run(args: list[str], cwd: Path) -> str | None:
    try:
        result = subprocess.run(
            args, cwd=cwd, check=True, capture_output=True, text=True, timeout=10
        )
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip()


def _file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _codegraph_boundary_hashes(path: Path) -> dict[str, str]:
    return {
        f"codegraph::{candidate}": _file_hash(candidate)
        for candidate in sorted(path.parent.glob(f"{path.name}*"))
        if candidate.is_file()
    }


class ForgeCodeGraph:
    def __init__(
        self,
        source: Path | None = None,
        workspace: Path | None = None,
        *,
        source_kind: str | None = None,
        allow_dirty: bool = False,
        scope_paths: tuple[str, ...] | None = None,
    ) -> None:
        # Legacy support: target was the old parameter name
        if source is None:
            source = workspace
        if source is None:
            source = Path.cwd()
        self.source = source.resolve(strict=True)
        self.workspace = (workspace or self.source).resolve(strict=True)
        if not self.source.is_dir() or self.source == Path("/"):
            raise UnsafeTarget("source must be a specific existing directory")
        if self.workspace == Path("/"):
            raise UnsafeTarget("workspace must be a specific non-root directory")
        if not self.workspace.is_relative_to(self.source.parent):
            raise UnsafeTarget("workspace must be inside or adjacent to source")
        self.db_path = self.workspace / ".forge-codegraph" / "graph" / "security.db"
        if not self.db_path.is_relative_to(self.workspace):
            raise UnsafeTarget("sidecar database must remain inside the workspace")
        self.allow_dirty = allow_dirty
        self.scope_paths = scope_paths or ()

    def init(self) -> dict[str, object]:
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        engagement_id = stable_id("engagement", str(self.source))
        graph.execute(
            """
            INSERT OR IGNORE INTO engagements(id, target_path, metadata_json)
            VALUES(?,?,?)
            """,
            (engagement_id, str(self.source), "{}"),
        )
        return {
            "source": str(self.source),
            "database": str(self.db_path),
            "schema_version": SCHEMA_VERSION,
        }

    def _repository(self, graph: SecurityGraph) -> tuple[str, str | None, bool, str | None]:
        commit = _run(["git", "rev-parse", "HEAD"], self.source)
        engagement_id = stable_id("engagement", str(self.source))
        if commit is None:
            dirty = False
            remote = None
            repository_id = stable_id("repo", engagement_id, "non-git")
        else:
            dirty_output = _run(
                [
                    "git",
                    "status",
                    "--porcelain",
                    "--untracked-files=all",
                    "--",
                    ".",
                    ":(exclude).forge-codegraph/**",
                ],
                self.source,
            )
            dirty = bool(dirty_output)
            remote = _run(["git", "remote", "get-url", "origin"], self.source)
            repository_id = stable_id("repo", engagement_id, commit, int(dirty))
        graph.execute(
            """
            INSERT OR IGNORE INTO repositories(
              id, engagement_id, path, remote, commit_hash, dirty
            ) VALUES(?,?,?,?,?,?)
            """,
            (repository_id, engagement_id, str(self.source), remote, commit, int(dirty)),
        )
        return repository_id, commit, dirty, remote

    def _start_run(
        self,
        graph: SecurityGraph,
        *,
        kind: str,
        repository_id: str,
        commit: str | None,
        dirty: bool,
        codegraph_path: str | None,
        codegraph_schema: str | None,
        compiler_version: str | None,
        artifact_hashes: dict[str, str],
        snapshot_id: str | None = None,
        scope_id: str | None = None,
    ) -> str:
        run_id = f"run_{uuid.uuid4().hex}"
        foundry = _run(["forge", "--version"], self.source)
        graph.execute(
            """
            INSERT INTO analysis_runs(
              id, engagement_id, repository_id, snapshot_id, scope_id, run_kind,
              target_path, commit_hash,
              dirty, codegraph_path, codegraph_schema, compiler_version,
              foundry_version, analyzer_version, artifact_hashes_json, status
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'running')
            """,
            (
                run_id,
                stable_id("engagement", str(self.source)),
                repository_id,
                snapshot_id,
                scope_id,
                kind,
                str(self.source),
                commit,
                int(dirty),
                codegraph_path,
                codegraph_schema,
                compiler_version,
                foundry,
                __version__,
                json.dumps(artifact_hashes, sort_keys=True),
            ),
        )
        return run_id

    @staticmethod
    def _finish_run(graph: SecurityGraph, run_id: str) -> None:
        graph.execute(
            """
            UPDATE analysis_runs
            SET status='completed', completed_at=CURRENT_TIMESTAMP
            WHERE id=?
            """,
            (run_id,),
        )

    @staticmethod
    def _supersede_prior_completed_run(
        graph: SecurityGraph,
        *,
        kind: str,
        snapshot_id: str,
        scope_id: str | None,
        replacement_run_id: str,
    ) -> None:
        graph.execute(
            """
            UPDATE analysis_runs
            SET status='superseded', superseded_by_run_id=?
            WHERE id=(
              SELECT id FROM analysis_runs
              WHERE run_kind=? AND snapshot_id=? AND scope_id IS ?
                AND status='completed' AND id != ?
              ORDER BY completed_at DESC, rowid DESC LIMIT 1
            )
            """,
            (replacement_run_id, kind, snapshot_id, scope_id, replacement_run_id),
        )

    @staticmethod
    @contextmanager
    def _fail_run_on_exception(graph: SecurityGraph, run_id: str) -> Iterator[None]:
        try:
            yield
        except Exception as error:
            graph.execute(
                """
                UPDATE analysis_runs
                SET status='failed', completed_at=CURRENT_TIMESTAMP, error_summary=?
                WHERE id=? AND status='running'
                """,
                (str(error)[:1000], run_id),
            )
            raise

    def ingest(self, codegraph_path: Path, build_info_paths: list[Path]) -> dict[str, object]:
        self.init()
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        repository_id, commit, dirty, _remote = self._repository(graph)
        bundle = CompilerArtifactAdapter(self.source, build_info_paths).load()
        codegraph_boundary_hashes = _codegraph_boundary_hashes(codegraph_path.resolve(strict=True))
        input_hashes = {
            **{f"compiler::{path}": digest for path, digest in bundle.artifact_hashes.items()},
            **codegraph_boundary_hashes,
        }
        imported = 0
        with CodeGraphAdapter(codegraph_path) as upstream:
            source_snapshot_id, scope_id = self._create_source_snapshot(
                graph,
                repository_id,
                commit,
                dirty,
                bundle,
                codegraph_boundary_hashes=codegraph_boundary_hashes,
            )
            snapshot_provenance = graph.query(
                "SELECT dirty_digest FROM source_snapshots WHERE id=?",
                (source_snapshot_id,),
            )
            if not snapshot_provenance:
                raise RuntimeError("ingest snapshot provenance was not persisted")
            dirty_digest = snapshot_provenance[0][0]
            self._insert_compilation_units(graph, repository_id, source_snapshot_id, bundle)
            run_id = self._start_run(
                graph,
                kind="ingest",
                repository_id=repository_id,
                commit=commit,
                dirty=dirty,
                codegraph_path=str(upstream.path),
                codegraph_schema=str(upstream.schema_version),
                compiler_version=bundle.compiler_version,
                artifact_hashes=input_hashes,
                snapshot_id=source_snapshot_id,
                scope_id=scope_id,
            )
            with self._fail_run_on_exception(graph, run_id), graph.transaction():
                for source_file in upstream.files():
                    graph.execute(
                        """
                        INSERT OR IGNORE INTO codegraph_files(
                          id, snapshot_id, file_path, content_hash, language, node_count, errors
                        ) VALUES(?,?,?,?,?,?,?)
                        """,
                        (
                            stable_id("codegraph-file", source_snapshot_id, source_file.path),
                            source_snapshot_id,
                            source_file.path,
                            source_file.content_hash,
                            source_file.language,
                            source_file.node_count,
                            source_file.errors,
                        ),
                    )
                for node in upstream.nodes():
                    import_id = stable_id("cg", source_snapshot_id, node.id)
                    cursor = graph.execute(
                        """
                        INSERT OR IGNORE INTO codegraph_nodes(
                          id, repository_id, snapshot_id, codegraph_node_id, kind, name,
                          qualified_name,
                          file_path, language, start_line, end_line, start_column,
                          end_column, signature, provenance
                        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            import_id,
                            repository_id,
                            source_snapshot_id,
                            node.id,
                            node.kind,
                            node.name,
                            node.qualified_name,
                            node.file_path,
                            node.language,
                            node.start_line,
                            node.end_line,
                            node.start_column,
                            node.end_column,
                            node.signature,
                            node.provenance,
                        ),
                    )
                    imported += cursor.rowcount
                    graph.execute(
                        """
                        INSERT OR IGNORE INTO analysis_run_structural_entities
                          (analysis_run_id, entity_kind, entity_id)
                        VALUES (?, 'codegraph-node', ?)
                        """,
                        (run_id, import_id),
                    )
                for edge in upstream.edges():
                    graph.execute(
                        """
                        INSERT OR IGNORE INTO codegraph_edges(
                          id, snapshot_id, source_codegraph_id, target_codegraph_id,
                          kind, line, column_no, provenance, metadata
                        ) VALUES(?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            stable_id(
                                "codegraph-edge",
                                source_snapshot_id,
                                edge.source,
                                edge.target,
                                edge.kind,
                                edge.line,
                                edge.column,
                            ),
                            source_snapshot_id,
                            edge.source,
                            edge.target,
                            edge.kind,
                            edge.line,
                            edge.column,
                            edge.provenance,
                            edge.metadata,
                        ),
                    )
                for unresolved in upstream.unresolved_references():
                    graph.execute(
                        """
                        INSERT OR IGNORE INTO codegraph_unresolved(
                          id, snapshot_id, from_node_id, reference_name, reference_kind,
                          file_path, line, column_no, status
                        ) VALUES(?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            stable_id(
                                "codegraph-unresolved",
                                source_snapshot_id,
                                unresolved.from_node_id,
                                unresolved.reference_name,
                                unresolved.reference_kind,
                                unresolved.file_path,
                                unresolved.line,
                                unresolved.column,
                                unresolved.status,
                            ),
                            source_snapshot_id,
                            unresolved.from_node_id,
                            unresolved.reference_name,
                            unresolved.reference_kind,
                            unresolved.file_path,
                            unresolved.line,
                            unresolved.column,
                            unresolved.status,
                        ),
                    )
                    graph.insert_gap(
                        repository_id=repository_id,
                        commit_hash=commit,
                        analysis_run_id=run_id,
                        category="unresolved-codegraph-reference",
                        detail=(
                            f"{unresolved.reference_kind}: {unresolved.reference_name} "
                            f"({unresolved.status})"
                        ),
                        file_path=unresolved.file_path,
                        line=unresolved.line,
                        analyzer="codegraph-adapter/0.1.0",
                    )
                self._materialize_compiler_nodes(
                    graph,
                    repository_id,
                    commit,
                    bundle,
                    snapshot_id=source_snapshot_id,
                    scope_id=scope_id,
                    analysis_run_id=run_id,
                )
                self._materialize_compiler_codegraph_crosswalk(
                    graph,
                    repository_id,
                    commit,
                    source_snapshot_id,
                    run_id,
                )
                for detail in bundle.coverage_gaps:
                    graph.insert_gap(
                        repository_id=repository_id,
                        commit_hash=commit,
                        analysis_run_id=run_id,
                        category="compiler-artifact",
                        detail=detail,
                        analyzer="compiler-adapter/0.1.0",
                    )
                self._finish_run(graph, run_id)
                self._supersede_prior_completed_run(
                    graph,
                    kind="ingest",
                    snapshot_id=source_snapshot_id,
                    scope_id=scope_id,
                    replacement_run_id=run_id,
                )
        return {
            "run_id": run_id,
            "repository_id": repository_id,
            "commit": commit,
            "dirty": dirty,
            "dirty_digest": dirty_digest,
            "reproducible": not dirty,
            "codegraph_nodes_imported": imported,
            "contracts": len(bundle.contracts),
            "compiler_version": bundle.compiler_version,
            "snapshot_id": source_snapshot_id,
            "scope_id": scope_id,
        }

    def ingest_fresh(
        self,
        *,
        compiler: str = "solc",
        compiler_timeout: float = 30.0,
    ) -> dict[str, object]:
        """Fresh ingestion without upstream CodeGraph.

        Discovers the Solidity repository, compiles it locally, and materializes
        the Phase 3 structural graph using the StructuralAnalyzer.
        """
        from forge_codegraph.fresh import compile_repository, discover_repository

        self.init()
        graph = SecurityGraph(self.db_path)
        graph.migrate()

        # Get repository metadata
        repository_id, commit, dirty, _remote = self._repository(graph)

        # Start ingest run first so we can record failures
        run_id = self._start_run(
            graph,
            kind="ingest",
            repository_id=repository_id,
            commit=commit,
            dirty=dirty,
            codegraph_path=None,
            codegraph_schema=None,
            compiler_version="0.0.0",  # Placeholder, will update after compilation
            artifact_hashes={},
        )

        try:
            # Discover the repository
            repo = discover_repository(self.source)

            # Compile to produce build-info
            build = compile_repository(
                repo,
                self.workspace / ".forge-codegraph" / "artifacts" / "build-info",
                compiler=compiler,
                timeout=compiler_timeout,
            )

            # Load compiler artifacts
            bundle = CompilerArtifactAdapter(self.source, [build.build_info_path]).load()

            # Update the run with actual compiler version and artifact hashes
            input_hashes = {
                f"compiler::{path}": digest for path, digest in bundle.artifact_hashes.items()
            }
            graph.execute(
                """
                UPDATE analysis_runs
                SET compiler_version = ?, artifact_hashes_json = ?
                WHERE id = ?
                """,
                (bundle.compiler_version, json.dumps(input_hashes, sort_keys=True), run_id),
            )

            # Create source snapshot for this fresh ingestion
            source_snapshot_id, scope_id = self._create_source_snapshot(
                graph, repository_id, commit, dirty, bundle
            )
            graph.execute(
                "UPDATE analysis_runs SET snapshot_id=?, scope_id=? WHERE id=?",
                (source_snapshot_id, scope_id, run_id),
            )
            files_json = graph.scalar("SELECT files_json FROM scopes WHERE id=?", (scope_id,))
            scope_files = set(json.loads(str(files_json))) if files_json is not None else set()

            # Insert compilation units from the bundle
            self._insert_compilation_units(graph, repository_id, source_snapshot_id, bundle)

            # Run structural analyzer
            structural = StructuralAnalyzer(bundle, repository_name=self.source.name)
            structural_graph = structural.analyze()

            # Materialize structural nodes and edges
            with graph.transaction():
                # Materialize nodes
                for node in structural_graph.nodes:
                    graph.upsert_security_node(
                        stable_key=node.stable_key,
                        category=node.category,
                        name=node.name,
                        repository_id=repository_id,
                        commit_hash=commit,
                        snapshot_id=source_snapshot_id,
                        scope_id=scope_id,
                        compilation_unit_id=node.compilation_unit_id,
                        in_scope=node.location.file_path in scope_files,
                        file_path=node.location.file_path,
                        line=node.location.line,
                        column=node.location.column,
                        metadata=node.metadata,
                        analysis_run_id=run_id,
                    )

                # Materialize edges
                for fact in structural_graph.edges:
                    source_id = self._node_id(
                        graph,
                        repository_id,
                        commit,
                        fact.source_key,
                        snapshot_id=source_snapshot_id,
                        scope_id=scope_id,
                    )
                    target_id = (
                        self._node_id(
                            graph,
                            repository_id,
                            commit,
                            fact.target_key,
                            snapshot_id=source_snapshot_id,
                            scope_id=scope_id,
                        )
                        if fact.target_key
                        else None
                    )
                    graph.insert_relationship(
                        fact=fact,
                        source_node_id=source_id,
                        target_node_id=target_id,
                        repository_id=repository_id,
                        commit_hash=commit,
                        analysis_run_id=run_id,
                        artifact_hash=build.build_info_path.name,
                        snapshot_id=source_snapshot_id,
                        scope_id=scope_id,
                        in_scope=fact.location.file_path in scope_files,
                    )

                # Record structural entities for this run
                for node in structural_graph.nodes:
                    graph.execute(
                        """
                        INSERT OR IGNORE INTO analysis_run_structural_entities
                          (analysis_run_id, entity_kind, entity_id)
                        VALUES (?, 'structural-node', ?)
                        """,
                        (run_id, node.stable_key),
                    )

                # Record gaps
                for detail in structural_graph.gaps:
                    graph.insert_gap(
                        repository_id=repository_id,
                        commit_hash=commit,
                        analysis_run_id=run_id,
                        category="structural-gap",
                        detail=detail,
                        analyzer="structural-graph/1.0.0",
                        snapshot_id=source_snapshot_id,
                        scope_id=scope_id,
                    )

            self._finish_run(graph, run_id)
            self._supersede_prior_completed_run(
                graph,
                kind="ingest",
                snapshot_id=source_snapshot_id,
                scope_id=scope_id,
                replacement_run_id=run_id,
            )

        except Exception:
            with self._fail_run_on_exception(graph, run_id):
                raise

        return {
            "run_id": run_id,
            "repository_id": repository_id,
            "commit": commit,
            "dirty": dirty,
            "reproducible": not dirty,
            "fresh_ingestion": True,
            "contracts": sum(
                node.category == SecurityNodeCategory.CONTRACT for node in structural_graph.nodes
            ),
            "structural_nodes": len(structural_graph.nodes),
            "relationships": len(structural_graph.edges),
            "gaps": len(structural_graph.gaps),
            "compiler_version": bundle.compiler_version,
            "codegraph_nodes_imported": 0,
            "snapshot_id": source_snapshot_id,
            "scope_id": scope_id,
        }

    def _create_source_snapshot(
        self,
        graph: SecurityGraph,
        repository_id: str,
        commit: str | None,
        dirty: bool,
        bundle: CompilerBundle,
        *,
        codegraph_boundary_hashes: dict[str, str] | None = None,
    ) -> tuple[str, str]:
        """Create and insert a source snapshot for compiler-backed ingestion."""
        engagement_id = stable_id("engagement", str(self.source))
        compiler_artifact_hashes = {
            f"compiler::{path}": digest for path, digest in bundle.artifact_hashes.items()
        }
        snapshot = SourceSnapshot.capture(
            self.source,
            allow_dirty=self.allow_dirty,
            scope_paths=self.scope_paths,
            compiler_artifact_hashes=compiler_artifact_hashes,
            codegraph_boundary_hashes=codegraph_boundary_hashes,
            engagement_id=engagement_id,
        )

        graph.execute(
            """
            INSERT OR IGNORE INTO source_snapshots(
              id, engagement_id, source_kind, origin, source_root,
              commit_hash, dirty_digest, remote,
              source_manifest_hash, scope_manifest_hash,
              compiler_artifact_hashes_json, codegraph_boundary_hashes_json,
              acquired_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                snapshot.id,
                snapshot.engagement_id,
                snapshot.source_kind.value,
                snapshot.origin,
                snapshot.root,
                snapshot.commit_hash,
                snapshot.dirty_digest,
                snapshot.remote,
                snapshot.source_manifest_hash,
                snapshot.scope.hash,
                json.dumps(snapshot.compiler_artifact_hashes, sort_keys=True),
                json.dumps(snapshot.codegraph_boundary_hashes, sort_keys=True),
                snapshot.acquired_at,
            ),
        )
        scope_id = stable_id("scope", snapshot.id, snapshot.scope.hash)
        graph.execute(
            """
            INSERT OR IGNORE INTO scopes(
              id, snapshot_id, manifest_hash, paths_json, files_json, metadata_json
            ) VALUES(?,?,?,?,?,?)
            """,
            (
                scope_id,
                snapshot.id,
                snapshot.scope.hash,
                json.dumps(snapshot.scope.paths),
                json.dumps(snapshot.scope.files),
                json.dumps(snapshot.scope.metadata, sort_keys=True),
            ),
        )
        for file_path, content_hash in sorted(snapshot.files.items()):
            graph.execute(
                """
                INSERT OR IGNORE INTO snapshot_files(snapshot_id, file_path, content_hash, in_scope)
                VALUES(?,?,?,?)
                """,
                (snapshot.id, file_path, content_hash, int(file_path in snapshot.scope.files)),
            )
        return snapshot.id, scope_id

    def _compute_source_manifest_hash(self, bundle: CompilerBundle) -> str:
        """Compute a hash representing the source manifest."""
        # Hash all source file paths and their content hashes
        hashable_items = []
        for source_file in bundle.source_files:
            hashable_items.append(source_file.path)
            hashable_items.append(source_file.content_hash)
        hashable_items.sort()
        manifest_string = "|".join(hashable_items)
        return hashlib.sha256(manifest_string.encode()).hexdigest()

    def _insert_compilation_units(
        self,
        graph: SecurityGraph,
        repository_id: str,
        source_snapshot_id: str,
        bundle: CompilerBundle,
    ) -> None:
        """Insert compilation units from the bundle into the database."""
        for unit in bundle.compilation_units:
            graph.execute(
                """
                INSERT OR IGNORE INTO compilation_units(
                  id, snapshot_id, artifact_path, artifact_hash,
                  compiler_version, settings_json, remappings_json
                ) VALUES(?,?,?,?,?,?,?)
                """,
                (
                    unit.id,
                    source_snapshot_id,
                    str(unit.artifact_path),
                    unit.artifact_hash,
                    unit.compiler_version,
                    json.dumps(unit.settings, sort_keys=True),
                    json.dumps(unit.remappings, sort_keys=True),
                ),
            )

    def _materialize_compiler_nodes(
        self,
        graph: SecurityGraph,
        repository_id: str,
        commit: str | None,
        bundle: CompilerBundle,
        *,
        snapshot_id: str,
        scope_id: str,
        analysis_run_id: str,
    ) -> None:
        files_json = graph.scalar("SELECT files_json FROM scopes WHERE id=?", (scope_id,))
        scope_files = set(json.loads(str(files_json))) if files_json is not None else set()
        for contract in bundle.contracts:
            in_scope = contract.source_path in scope_files
            cg_match = graph.query(
                """
                SELECT codegraph_node_id FROM codegraph_nodes
                WHERE repository_id=? AND snapshot_id=? AND name=? AND file_path=? LIMIT 1
                """,
                (repository_id, snapshot_id, contract.name, contract.source_path),
            )
            codegraph_id = str(cg_match[0][0]) if cg_match else None
            graph.upsert_security_node(
                stable_key=self._contract_key(contract),
                category=SecurityNodeCategory.CONTRACT,
                name=contract.name,
                repository_id=repository_id,
                commit_hash=commit,
                snapshot_id=snapshot_id,
                scope_id=scope_id,
                compilation_unit_id=contract.compilation_unit_id,
                in_scope=in_scope,
                analysis_run_id=analysis_run_id,
                codegraph_node_id=codegraph_id,
                file_path=contract.source_path,
                line=contract.location.line,
                column=contract.location.column,
                metadata={"ast_id": contract.ast_id},
            )
            entrypoint_ids = {function.ast_id for function in materialize_entrypoints(contract)}
            compiler_function_nodes: dict[str, list[str]] = {}
            compiler_function_signatures: dict[str, list[str]] = {}
            compiler_function_names_with_canonical: set[str] = set()
            for function in contract.functions:
                function_node_id = graph.upsert_security_node(
                    stable_key=self._function_key(contract, function.ast_id),
                    category=SecurityNodeCategory.FUNCTION,
                    name=function.display_name,
                    repository_id=repository_id,
                    commit_hash=commit,
                    snapshot_id=snapshot_id,
                    scope_id=scope_id,
                    compilation_unit_id=contract.compilation_unit_id,
                    in_scope=in_scope,
                    analysis_run_id=analysis_run_id,
                    file_path=contract.source_path,
                    line=function.location.line,
                    column=function.location.column,
                    metadata={
                        "ast_id": function.ast_id,
                        "kind": function.kind,
                        "visibility": function.visibility,
                        "state_mutability": function.mutability,
                        "entrypoint": function.ast_id in entrypoint_ids,
                        "state_mutating": function.mutability not in {"view", "pure"},
                        "payable": function.mutability == "payable",
                        **(
                            {"canonical_signature": function.canonical_signature}
                            if function.canonical_signature is not None
                            else {}
                        ),
                        **(
                            {"selector": function.selector} if function.selector is not None else {}
                        ),
                    },
                )
                compiler_function_nodes.setdefault(function.display_name, []).append(
                    function_node_id
                )
                if function.canonical_signature is not None:
                    compiler_function_signatures.setdefault(
                        function.canonical_signature, []
                    ).append(function_node_id)
                    compiler_function_names_with_canonical.add(function.display_name)
            for variable in contract.variables:
                graph.upsert_security_node(
                    stable_key=self._state_key(contract, variable.ast_id),
                    category=SecurityNodeCategory.STATE_VARIABLE,
                    name=variable.name,
                    repository_id=repository_id,
                    commit_hash=commit,
                    snapshot_id=snapshot_id,
                    scope_id=scope_id,
                    compilation_unit_id=contract.compilation_unit_id,
                    in_scope=in_scope,
                    analysis_run_id=analysis_run_id,
                    file_path=contract.source_path,
                    line=variable.location.line,
                    column=variable.location.column,
                    metadata={"ast_id": variable.ast_id, "visibility": variable.visibility},
                )
            for modifier in contract.modifiers:
                graph.upsert_security_node(
                    stable_key=self._modifier_key(contract, modifier.ast_id),
                    category=SecurityNodeCategory.MODIFIER,
                    name=modifier.name,
                    repository_id=repository_id,
                    commit_hash=commit,
                    snapshot_id=snapshot_id,
                    scope_id=scope_id,
                    compilation_unit_id=contract.compilation_unit_id,
                    in_scope=in_scope,
                    analysis_run_id=analysis_run_id,
                    file_path=contract.source_path,
                    line=modifier.location.line,
                    column=modifier.location.column,
                    metadata={"ast_id": modifier.ast_id},
                )
            for entry in contract.abi:
                if entry.get("type") != "function":
                    continue
                name = str(entry.get("name", ""))
                inputs = entry.get("inputs", [])
                if not name or not isinstance(inputs, list):
                    continue
                input_types = [
                    str(argument["type"])
                    for argument in inputs
                    if isinstance(argument, dict) and isinstance(argument.get("type"), str)
                ]
                if len(input_types) != len(inputs):
                    continue
                signature = f"{name}({','.join(input_types)})"
                selector_value = contract.method_identifiers.get(signature)
                selector = (
                    selector_value
                    if selector_value is not None and selector_value.startswith("0x")
                    else f"0x{selector_value}"
                    if selector_value is not None
                    else None
                )
                abi_metadata: JsonObject = {
                    "abi": entry,
                    "canonical_signature": signature,
                }
                if selector is not None:
                    abi_metadata.update(
                        {
                            "selector": selector,
                            "selector_source": "solc-evm.methodIdentifiers",
                        }
                    )
                abi_node_id = graph.upsert_security_node(
                    stable_key=(
                        f"abi:{contract.compilation_unit_id}:{contract.source_path}:"
                        f"{contract.name}:{signature}"
                    ),
                    category=SecurityNodeCategory.ABI_FUNCTION,
                    name=signature,
                    repository_id=repository_id,
                    commit_hash=commit,
                    snapshot_id=snapshot_id,
                    scope_id=scope_id,
                    compilation_unit_id=contract.compilation_unit_id,
                    in_scope=in_scope,
                    analysis_run_id=analysis_run_id,
                    file_path=contract.source_path,
                    metadata=abi_metadata,
                )
                if selector is not None:
                    graph.upsert_security_node(
                        stable_key=(
                            f"selector:{contract.compilation_unit_id}:{contract.source_path}:"
                            f"{contract.name}:{selector}"
                        ),
                        category=SecurityNodeCategory.FUNCTION_SELECTOR,
                        name=selector,
                        repository_id=repository_id,
                        commit_hash=commit,
                        snapshot_id=snapshot_id,
                        scope_id=scope_id,
                        compilation_unit_id=contract.compilation_unit_id,
                        in_scope=in_scope,
                        analysis_run_id=analysis_run_id,
                        file_path=contract.source_path,
                        metadata={
                            "canonical_signature": signature,
                            "selector_source": "solc-evm.methodIdentifiers",
                        },
                    )
                canonical_candidates = compiler_function_signatures.get(signature, [])
                name_candidates = compiler_function_nodes.get(name, [])
                if canonical_candidates:
                    compiler_candidates = canonical_candidates
                    match_method = "compiler-canonical-signature"
                    ambiguous = len(compiler_candidates) > 1
                    confidence = "medium" if ambiguous else "high"
                    validation_status = "needs-review" if ambiguous else "unreviewed"
                elif name in compiler_function_names_with_canonical:
                    compiler_candidates = []
                    match_method = "compiler-canonical-signature"
                    ambiguous = False
                    confidence = "low"
                    validation_status = "needs-review"
                else:
                    compiler_candidates = name_candidates
                    match_method = "compiler-function-name"
                    ambiguous = len(compiler_candidates) > 1
                    confidence = "medium" if compiler_candidates else "low"
                    validation_status = "needs-review"
                crosswalk_candidates: tuple[str | None, ...] = tuple(compiler_candidates) or (None,)
                for compiler_function_node_id in crosswalk_candidates:
                    graph.execute(
                        """
                        INSERT OR IGNORE INTO abi_compiler_crosswalk(
                          id, snapshot_id, abi_node_id, compiler_function_node_id,
                          canonical_signature, selector, match_method, confidence,
                          validation_status, ambiguity_json
                        ) VALUES(?,?,?,?,?,?,?,?,?,?)
                        """,
                        (
                            stable_id(
                                "abi-compiler-crosswalk",
                                snapshot_id,
                                abi_node_id,
                                compiler_function_node_id or "unresolved",
                                signature,
                            ),
                            snapshot_id,
                            abi_node_id,
                            compiler_function_node_id,
                            signature,
                            selector,
                            match_method,
                            confidence,
                            validation_status,
                            json.dumps(compiler_candidates) if ambiguous else "[]",
                        ),
                    )
                if ambiguous:
                    graph.insert_gap(
                        repository_id=repository_id,
                        commit_hash=commit,
                        analysis_run_id=analysis_run_id,
                        category="ambiguous-abi-compiler-crosswalk",
                        detail=(
                            f"{contract.source_path}:{contract.name}:{signature} matches "
                            f"{len(compiler_candidates)} compiler functions via {match_method}"
                        ),
                        file_path=contract.source_path,
                        analyzer="compiler-artifact/0.1.0",
                        snapshot_id=snapshot_id,
                        scope_id=scope_id,
                        compilation_unit_id=contract.compilation_unit_id,
                    )
            storage = contract.storage_layout.get("storage", [])
            if isinstance(storage, list):
                for item in storage:
                    if not isinstance(item, dict):
                        continue
                    label = str(item.get("label", "unknown"))
                    slot = str(item.get("slot", "unknown"))
                    graph.upsert_security_node(
                        stable_key=f"storage:{contract.source_path}:{contract.name}:{slot}:{label}",
                        category=SecurityNodeCategory.STORAGE_SLOT,
                        name=f"{label}@{slot}",
                        repository_id=repository_id,
                        commit_hash=commit,
                        snapshot_id=snapshot_id,
                        scope_id=scope_id,
                        compilation_unit_id=contract.compilation_unit_id,
                        in_scope=in_scope,
                        analysis_run_id=analysis_run_id,
                        file_path=contract.source_path,
                        metadata={"layout": item},
                    )

    def _materialize_compiler_codegraph_crosswalk(
        self,
        graph: SecurityGraph,
        repository_id: str,
        commit: str | None,
        snapshot_id: str,
        analysis_run_id: str,
    ) -> None:
        """Persist exact compiler/CodeGraph name-and-file candidates."""
        compiler_nodes = graph.query(
            """
            SELECT id, stable_key, name, category, file_path, line
            FROM security_nodes
            WHERE repository_id=? AND snapshot_id=?
              AND category IN (?, ?, ?, ?)
            ORDER BY id
            """,
            (
                repository_id,
                snapshot_id,
                SecurityNodeCategory.CONTRACT.value,
                SecurityNodeCategory.FUNCTION.value,
                SecurityNodeCategory.STATE_VARIABLE.value,
                SecurityNodeCategory.MODIFIER.value,
            ),
        )
        for security_node_id, stable_key, name, category, file_path, line in compiler_nodes:
            candidates = graph.query(
                """
                SELECT codegraph_node_id, kind, qualified_name, start_line, end_line
                FROM codegraph_nodes
                WHERE repository_id=? AND snapshot_id=? AND name=? AND file_path=?
                ORDER BY codegraph_node_id
                """,
                (repository_id, snapshot_id, name, file_path),
            )
            if not candidates:
                continue
            candidate_ids = [str(candidate[0]) for candidate in candidates]
            ambiguous = len(candidates) > 1
            validation_status = "needs-review" if ambiguous else "unreviewed"
            confidence = "medium" if ambiguous else "high"
            ambiguity_json = json.dumps(candidate_ids) if ambiguous else "[]"
            for codegraph_node_id, kind, qualified_name, start_line, end_line in candidates:
                evidence = {
                    "compiler_stable_key": str(stable_key),
                    "compiler_category": str(category),
                    "compiler_name": str(name),
                    "file_path": str(file_path),
                    "codegraph_kind": str(kind),
                    "codegraph_qualified_name": str(qualified_name),
                    "codegraph_start_line": start_line,
                    "codegraph_end_line": end_line,
                }
                graph.execute(
                    """
                    INSERT OR IGNORE INTO compiler_codegraph_crosswalk(
                      id, snapshot_id, security_node_id, codegraph_node_id, match_method,
                      evidence_json, confidence, validation_status, ambiguity_json
                    ) VALUES(?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        stable_id(
                            "compiler-codegraph-crosswalk",
                            snapshot_id,
                            security_node_id,
                            codegraph_node_id,
                        ),
                        snapshot_id,
                        security_node_id,
                        codegraph_node_id,
                        "exact-name-file-path",
                        json.dumps(evidence, sort_keys=True),
                        confidence,
                        validation_status,
                        ambiguity_json,
                    ),
                )
            if ambiguous:
                graph.insert_gap(
                    repository_id=repository_id,
                    commit_hash=commit,
                    analysis_run_id=analysis_run_id,
                    snapshot_id=snapshot_id,
                    category="ambiguous-compiler-codegraph-crosswalk",
                    detail=(
                        f"{category} {name} at {file_path} matches multiple CodeGraph nodes: "
                        f"{', '.join(candidate_ids)}"
                    ),
                    file_path=str(file_path) if file_path is not None else None,
                    line=int(line) if line is not None else None,
                    analyzer="compiler-codegraph-crosswalk/1.0.0",
                )

    @staticmethod
    def _contract_key(contract: ContractFact) -> str:
        return fact_key(contract, "contract", contract.ast_id)

    @staticmethod
    def _function_key(contract: ContractFact, ast_id: int) -> str:
        return fact_key(contract, "function", ast_id)

    @staticmethod
    def _state_key(contract: ContractFact, ast_id: int) -> str:
        return fact_key(contract, "state", ast_id)

    @staticmethod
    def _modifier_key(contract: ContractFact, ast_id: int) -> str:
        return fact_key(contract, "modifier", ast_id)

    def analyze(self) -> dict[str, object]:
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        latest = graph.query(
            """
            SELECT repository_id, snapshot_id, scope_id, commit_hash, dirty, codegraph_path,
                   codegraph_schema, compiler_version, artifact_hashes_json
            FROM analysis_runs
            WHERE run_kind='ingest' AND status='completed'
            ORDER BY started_at DESC, rowid DESC LIMIT 1
            """
        )
        if not latest:
            raise RuntimeError("ingest must complete before analyze")
        (
            repository_id,
            snapshot_id,
            scope_id,
            commit,
            dirty,
            codegraph_path,
            codegraph_schema,
            compiler_version,
            artifact_hashes_json,
        ) = latest[0]
        if not isinstance(snapshot_id, str) or not snapshot_id:
            raise RuntimeError("ingest run lacks canonical snapshot provenance")
        if graph.scalar("SELECT 1 FROM source_snapshots WHERE id=?", (snapshot_id,)) is None:
            raise RuntimeError("ingest run lacks canonical snapshot provenance")
        commit_value = str(commit) if commit is not None else None
        artifact_hashes = json.loads(str(artifact_hashes_json))
        if not isinstance(artifact_hashes, dict):
            raise RuntimeError("stored artifact hash map is invalid")
        stored_hashes = {str(key): str(value) for key, value in artifact_hashes.items()}
        paths = [
            Path(key.removeprefix("compiler::"))
            for key in stored_hashes
            if key.startswith("compiler::")
        ]
        bundle = CompilerArtifactAdapter(self.source, paths).load()
        compiler_artifact_hashes = {
            f"compiler::{path}": digest for path, digest in bundle.artifact_hashes.items()
        }
        codegraph_boundary_hashes = (
            _codegraph_boundary_hashes(Path(str(codegraph_path))) if codegraph_path else {}
        )
        current_hashes = {**compiler_artifact_hashes, **codegraph_boundary_hashes}
        if current_hashes != stored_hashes:
            raise RuntimeError(
                "inputs changed: source, scope, compiler, or CodeGraph identity "
                "changed since ingest"
            )
        current_snapshot = SourceSnapshot.capture(
            self.source,
            allow_dirty=self.allow_dirty,
            scope_paths=self.scope_paths,
            compiler_artifact_hashes=compiler_artifact_hashes,
            codegraph_boundary_hashes=codegraph_boundary_hashes,
            engagement_id=stable_id("engagement", str(self.source)),
        )
        if current_snapshot.id != snapshot_id:
            raise RuntimeError(
                "inputs changed: source, scope, compiler, or CodeGraph identity "
                "changed since ingest"
            )
        scope_files = {
            str(row[0])
            for row in graph.query(
                "SELECT file_path FROM snapshot_files WHERE snapshot_id=? AND in_scope=1",
                (snapshot_id,),
            )
        }
        run_id = self._start_run(
            graph,
            kind="analyze",
            repository_id=str(repository_id),
            commit=commit_value,
            dirty=bool(dirty),
            codegraph_path=str(codegraph_path) if codegraph_path else None,
            codegraph_schema=str(codegraph_schema) if codegraph_schema else None,
            compiler_version=str(compiler_version),
            artifact_hashes=stored_hashes,
            snapshot_id=snapshot_id,
            scope_id=str(scope_id) if scope_id is not None else None,
        )
        written = 0
        findings_written = 0
        gap_count = 0
        with self._fail_run_on_exception(graph, run_id), graph.transaction():
            for contract in bundle.contracts:
                contract_in_scope = contract.source_path in scope_files
                analysis = analyze_contract(contract)
                for fact in analysis.relationships:
                    source_id = self._node_id(
                        graph,
                        str(repository_id),
                        commit_value,
                        fact.source_key,
                        snapshot_id=snapshot_id,
                        scope_id=str(scope_id) if scope_id is not None else None,
                    )
                    target_id = (
                        self._ensure_derived_target(
                            graph,
                            str(repository_id),
                            commit_value,
                            contract,
                            fact.target_key,
                            snapshot_id=snapshot_id,
                            scope_id=str(scope_id) if scope_id is not None else None,
                            in_scope=contract_in_scope,
                        )
                        if fact.target_key
                        else None
                    )
                    if graph.insert_relationship(
                        fact=fact,
                        source_node_id=source_id,
                        target_node_id=target_id,
                        repository_id=str(repository_id),
                        commit_hash=commit_value,
                        analysis_run_id=run_id,
                        artifact_hash=contract.artifact_hash,
                        snapshot_id=snapshot_id,
                        scope_id=str(scope_id) if scope_id is not None else None,
                        compilation_unit_id=contract.compilation_unit_id,
                        in_scope=fact.location.file_path in scope_files,
                    ):
                        written += 1
                    if (
                        fact.location.file_path in scope_files
                        and fact.unresolved_target
                        and graph.insert_gap(
                            repository_id=str(repository_id),
                            commit_hash=commit_value,
                            analysis_run_id=run_id,
                            category="unresolved-security-edge",
                            detail=f"{fact.relationship.value} target: {fact.unresolved_target}",
                            file_path=fact.location.file_path,
                            line=fact.location.line,
                            analyzer=fact.analyzer,
                            snapshot_id=snapshot_id,
                            scope_id=str(scope_id) if scope_id is not None else None,
                            compilation_unit_id=contract.compilation_unit_id,
                        )
                    ):
                        gap_count += 1
                for detail in analysis.gaps:
                    if contract_in_scope and graph.insert_gap(
                        repository_id=str(repository_id),
                        commit_hash=commit_value,
                        analysis_run_id=run_id,
                        category="analyzer-limitation",
                        detail=detail,
                        file_path=contract.source_path,
                        analyzer=ANALYSIS_VERSION,
                        snapshot_id=snapshot_id,
                        scope_id=str(scope_id) if scope_id is not None else None,
                        compilation_unit_id=contract.compilation_unit_id,
                    ):
                        gap_count += 1
                for finding in analysis.findings:
                    finding_file = (
                        finding.location.file_path
                        if finding.location is not None
                        else contract.source_path
                    )
                    if finding_file not in scope_files:
                        continue
                    if graph.insert_finding(
                        finding=finding,
                        contract_name=contract.name,
                        repository_id=str(repository_id),
                        commit_hash=commit_value,
                        analysis_run_id=run_id,
                        snapshot_id=snapshot_id,
                        scope_id=str(scope_id) if scope_id is not None else None,
                        compilation_unit_id=contract.compilation_unit_id,
                    ):
                        findings_written += 1
            self._finish_run(graph, run_id)
            self._supersede_prior_completed_run(
                graph,
                kind="analyze",
                snapshot_id=snapshot_id,
                scope_id=str(scope_id) if scope_id is not None else None,
                replacement_run_id=run_id,
            )
        return {
            "run_id": run_id,
            "relationships_written": written,
            "findings_written": findings_written,
            "new_coverage_gaps": gap_count,
            "dirty": bool(dirty),
            "reproducible": not bool(dirty),
            "snapshot_id": snapshot_id,
            "scope_id": str(scope_id) if scope_id is not None else None,
        }

    @staticmethod
    def _node_id(
        graph: SecurityGraph,
        repository_id: str,
        commit: str | None,
        stable_key: str,
        *,
        snapshot_id: str,
        scope_id: str | None,
    ) -> str:
        rows = graph.query(
            """
            SELECT id FROM security_nodes
            WHERE repository_id=? AND snapshot_id=? AND scope_id IS ?
              AND commit_hash IS ? AND stable_key=?
            """,
            (repository_id, snapshot_id, scope_id, commit, stable_key),
        )
        if not rows:
            raise RuntimeError(f"analyzer referenced unmaterialized source node: {stable_key}")
        return str(rows[0][0])

    def _ensure_derived_target(
        self,
        graph: SecurityGraph,
        repository_id: str,
        commit: str | None,
        contract: ContractFact,
        stable_key: str,
        *,
        snapshot_id: str,
        scope_id: str | None,
        in_scope: bool,
    ) -> str:
        rows = graph.query(
            """
            SELECT id FROM security_nodes
            WHERE repository_id=? AND snapshot_id=? AND scope_id IS ?
              AND commit_hash IS ? AND stable_key=?
            """,
            (repository_id, snapshot_id, scope_id, commit, stable_key),
        )
        if rows:
            return str(rows[0][0])
        if ":role:" in stable_key:
            category = SecurityNodeCategory.ROLE
        elif ":external:" in stable_key:
            category = SecurityNodeCategory.EXTERNAL_CONTRACT
        else:
            raise RuntimeError(f"analyzer referenced unmaterialized target node: {stable_key}")
        return graph.upsert_security_node(
            stable_key=stable_key,
            category=category,
            name=stable_key.rsplit(":", 1)[-1],
            repository_id=repository_id,
            commit_hash=commit,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            in_scope=in_scope,
            file_path=contract.source_path,
            metadata={"derived_from": EvidenceSource.SOLC_AST.value},
        )

    def status(self) -> dict[str, object]:
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        last_attempt = graph.query(
            """
            SELECT r.path, r.remote, r.commit_hash, r.dirty, a.id, a.run_kind,
                   a.status, a.completed_at, a.artifact_hashes_json,
                   a.codegraph_path, a.snapshot_id, a.scope_id
            FROM analysis_runs a JOIN repositories r ON r.id=a.repository_id
            ORDER BY a.started_at DESC, a.rowid DESC LIMIT 1
            """
        )
        active = graph.query(
            """
            SELECT r.path, r.remote, r.commit_hash, r.dirty, a.id, a.run_kind,
                   a.status, a.completed_at, a.artifact_hashes_json,
                   a.codegraph_path, a.snapshot_id, a.scope_id
            FROM analysis_runs a JOIN repositories r ON r.id=a.repository_id
            WHERE a.status='completed'
            ORDER BY a.started_at DESC, a.rowid DESC LIMIT 1
            """
        )
        if not last_attempt:
            return {
                "target": str(self.source),
                "schema_version": SCHEMA_VERSION,
                "initialized": True,
                "last_run": None,
                "last_attempt": None,
                "active_run": None,
            }
        latest = active or last_attempt
        (
            path,
            remote,
            commit,
            dirty,
            _run_id,
            _kind,
            _status,
            _completed,
            artifact_hashes_json,
            codegraph_path,
            snapshot_id,
            scope_id,
        ) = latest[0]
        raw_hashes = json.loads(str(artifact_hashes_json))
        stored_hashes = (
            {str(key): str(value) for key, value in raw_hashes.items()}
            if isinstance(raw_hashes, dict)
            else {}
        )
        compiler_hashes = {
            key: digest for key, digest in stored_hashes.items() if key.startswith("compiler::")
        }
        compiler_fresh = all(
            Path(key.split("::", 1)[1]).is_file()
            and _file_hash(Path(key.split("::", 1)[1])) == digest
            for key, digest in compiler_hashes.items()
        )
        stored_codegraph = {
            key: digest for key, digest in stored_hashes.items() if key.startswith("codegraph::")
        }
        current_codegraph = (
            _codegraph_boundary_hashes(Path(str(codegraph_path)))
            if codegraph_path and Path(str(codegraph_path)).is_file()
            else {}
        )
        codegraph_fresh = stored_codegraph == current_codegraph
        artifacts_fresh = compiler_fresh and codegraph_fresh
        commit_fresh = str(commit) == _run(["git", "rev-parse", "HEAD"], self.source)
        source_fresh = False
        scope_fresh = False
        if isinstance(snapshot_id, str) and snapshot_id:
            snapshot_rows = graph.query(
                """
                SELECT source_manifest_hash, scope_manifest_hash, commit_hash, dirty_digest
                FROM source_snapshots WHERE id=?
                """,
                (snapshot_id,),
            )
            if snapshot_rows:
                try:
                    current_snapshot = SourceSnapshot.capture(
                        self.source,
                        allow_dirty=True,
                        scope_paths=self.scope_paths,
                        engagement_id=stable_id("engagement", str(self.source)),
                    )
                except SnapshotError:
                    pass
                else:
                    (
                        stored_source_manifest,
                        stored_scope_manifest,
                        stored_commit,
                        stored_dirty_digest,
                    ) = snapshot_rows[0]
                    source_fresh = (
                        current_snapshot.source_manifest_hash == stored_source_manifest
                        and current_snapshot.commit_hash == stored_commit
                        and current_snapshot.dirty_digest == stored_dirty_digest
                    )
                    scope_fresh = current_snapshot.scope.hash == stored_scope_manifest
        counts = {
            table: int(graph.scalar(f"SELECT COUNT(*) FROM {table}"))
            for table in (
                "codegraph_nodes",
                "security_nodes",
                "security_edges",
                "evidence",
                "coverage_gaps",
            )
        }
        last_attempt_row = last_attempt[0]
        last_attempt_info = {
            "id": str(last_attempt_row[4]),
            "kind": str(last_attempt_row[5]),
            "status": str(last_attempt_row[6]),
            "completed_at": last_attempt_row[7],
        }
        active_run = (
            {
                "id": str(active[0][4]),
                "kind": str(active[0][5]),
                "status": str(active[0][6]),
                "completed_at": active[0][7],
            }
            if active
            else None
        )
        return {
            "target": str(path),
            "remote": remote,
            "commit": str(commit),
            "dirty": bool(dirty),
            "reproducible": not bool(dirty),
            "schema_version": SCHEMA_VERSION,
            "last_run": last_attempt_info,
            "last_attempt": last_attempt_info,
            "active_run": active_run,
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            "counts": counts,
            "commit_fresh": commit_fresh,
            "artifacts_fresh": artifacts_fresh,
            "source_fresh": source_fresh,
            "scope_fresh": scope_fresh,
            "compiler_fresh": compiler_fresh,
            "codegraph_fresh": codegraph_fresh,
            "fresh": source_fresh and scope_fresh and compiler_fresh and codegraph_fresh,
        }

    def record_coverage_event(self, request: AuditCoverageEventRequest) -> dict[str, object]:
        """Record one explicit, provenance-bound audit action."""
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        return graph.record_audit_coverage_event(request)

    def coverage(self, *, subject_stable_key: str | None = None) -> dict[str, object]:
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        latest = graph.query(
            """
            SELECT snapshot_id, scope_id FROM analysis_runs
            WHERE status='completed'
            ORDER BY started_at DESC, rowid DESC LIMIT 1
            """
        )
        snapshot_id, scope_id = latest[0] if latest else (None, None)
        rows = graph.query(
            """
            SELECT category, COUNT(*) FROM coverage_gaps
            WHERE snapshot_id IS ? AND scope_id IS ?
            GROUP BY category ORDER BY category
            """,
            (snapshot_id, scope_id),
        )
        unresolved_edges = int(
            graph.scalar(
                """
                SELECT COUNT(*) FROM security_edges
                WHERE validation_status='unresolved' AND snapshot_id IS ? AND scope_id IS ?
                """,
                (snapshot_id, scope_id),
            )
        )
        subject_types = (
            SecurityNodeCategory.CONTRACT.value,
            SecurityNodeCategory.FUNCTION.value,
            SecurityNodeCategory.STATE_VARIABLE.value,
        )
        coverage_states = ("unseen", "inspected", "investigated")
        assessment_outcomes = ("unassessed", "no_issue_identified")
        review_states = ("none", "requires_review")
        audit_subjects: dict[str, dict[str, int | dict[str, int]]] = {
            category: {
                "total": 0,
                "coverage_states": {state: 0 for state in coverage_states},
                "assessment_outcomes": {outcome: 0 for outcome in assessment_outcomes},
                "review_states": {state: 0 for state in review_states},
            }
            for category in subject_types
        }
        audit_rows = graph.query(
            """
            WITH latest_events AS (
              SELECT event.*
              FROM audit_coverage_events AS event
              JOIN (
                SELECT subject_node_id, MAX(sequence) AS sequence
                FROM audit_coverage_events
                GROUP BY subject_node_id
              ) AS latest
                ON latest.subject_node_id=event.subject_node_id
                AND latest.sequence=event.sequence
            )
            SELECT subject.category,
                   COALESCE(event.coverage_state, 'unseen'),
                   COALESCE(event.assessment_outcome, 'unassessed'),
                   COALESCE(event.review_state, 'none'),
                   COUNT(*)
            FROM security_nodes AS subject
            LEFT JOIN latest_events AS event ON event.subject_node_id=subject.id
            WHERE subject.snapshot_id IS ?
              AND subject.scope_id IS ?
              AND subject.category IN ('contract', 'function', 'state_variable')
            GROUP BY subject.category, event.coverage_state, event.assessment_outcome,
                     event.review_state
            """,
            (snapshot_id, scope_id),
        )
        for category, coverage_state, assessment_outcome, review_state, count in audit_rows:
            totals = audit_subjects[str(category)]
            totals["total"] = cast(int, totals["total"]) + int(count)
            coverage_counts = cast(dict[str, int], totals["coverage_states"])
            assessment_counts = cast(dict[str, int], totals["assessment_outcomes"])
            review_counts = cast(dict[str, int], totals["review_states"])
            coverage_counts[str(coverage_state)] = int(coverage_counts[str(coverage_state)]) + int(
                count
            )
            assessment_counts[str(assessment_outcome)] = int(
                assessment_counts[str(assessment_outcome)]
            ) + int(count)
            review_counts[str(review_state)] = int(review_counts[str(review_state)]) + int(count)
        audit_coverage: dict[str, object] = {"subjects": audit_subjects}
        if subject_stable_key is not None:
            subject_rows = graph.query(
                """
                SELECT id, stable_key, category FROM security_nodes
                WHERE stable_key=? AND snapshot_id IS ? AND scope_id IS ?
                  AND category IN ('contract', 'function', 'state_variable')
                """,
                (subject_stable_key, snapshot_id, scope_id),
            )
            if not subject_rows:
                raise ValueError("subject is not in the active audit coverage universe")
            subject_id, stable_key, category = subject_rows[0]
            event_rows = graph.query(
                """
                SELECT id, sequence, coverage_state, assessment_outcome, review_state,
                       work_summary, review_reason, actor, created_at
                FROM audit_coverage_events
                WHERE subject_node_id=?
                ORDER BY sequence
                """,
                (subject_id,),
            )
            references_by_event: dict[str, list[dict[str, str]]] = {
                str(event_id): [] for event_id, *_ in event_rows
            }
            if event_rows:
                reference_rows = graph.query(
                    """
                    SELECT event_id,
                           CASE
                             WHEN coverage_gap_id IS NOT NULL THEN 'coverage_gap'
                             WHEN security_edge_id IS NOT NULL THEN 'security_edge'
                             WHEN evidence_id IS NOT NULL THEN 'evidence'
                             ELSE 'security_finding'
                           END,
                           COALESCE(
                             coverage_gap_id, security_edge_id, evidence_id, security_finding_id
                           )
                    FROM audit_coverage_event_references
                    WHERE event_id IN (
                      SELECT id FROM audit_coverage_events WHERE subject_node_id=?
                    )
                    ORDER BY event_id, id
                    """,
                    (subject_id,),
                )
                for event_id, kind, identifier in reference_rows:
                    references_by_event[str(event_id)].append(
                        {"kind": str(kind), "identifier": str(identifier)}
                    )
            events = [
                {
                    "id": str(event_id),
                    "sequence": int(sequence),
                    "coverage_state": str(coverage_state),
                    "assessment_outcome": str(assessment_outcome),
                    "review_state": str(review_state),
                    "work_summary": str(work_summary),
                    "review_reason": review_reason,
                    "actor": str(actor),
                    "created_at": str(created_at),
                    "references": references_by_event[str(event_id)],
                }
                for (
                    event_id,
                    sequence,
                    coverage_state,
                    assessment_outcome,
                    review_state,
                    work_summary,
                    review_reason,
                    actor,
                    created_at,
                ) in event_rows
            ]
            latest_event = events[-1] if events else None
            audit_coverage["subject"] = {
                "id": str(subject_id),
                "stable_key": str(stable_key),
                "category": str(category),
                "current_position": (
                    {
                        "coverage_state": latest_event["coverage_state"],
                        "assessment_outcome": latest_event["assessment_outcome"],
                        "review_state": latest_event["review_state"],
                    }
                    if latest_event is not None
                    else {
                        "coverage_state": "unseen",
                        "assessment_outcome": "unassessed",
                        "review_state": "none",
                    }
                ),
                "events": events,
            }
        return {
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            "graph_limitations": {
                "gaps_by_category": {str(category): int(count) for category, count in rows},
                "unresolved_security_edges": unresolved_edges,
                "limitations": [
                    "MVP analyzers do not detect vulnerabilities or severity.",
                    "Internal-call effects are not propagated transitively.",
                    (
                        "Frontend, runtime, proxy, asset-flow, oracle, and bridge "
                        "analyzers are future work."
                    ),
                    (
                        "Authorization pattern recognition is intentionally narrow and "
                        "requires review."
                    ),
                ],
            },
            "audit_coverage": audit_coverage,
        }

    def source_manifest(
        self,
        *,
        snapshot_id: str,
        scope_id: str,
        max_items: int = 1000,
    ) -> SourceManifest:
        """Return a deterministic compiler-backed manifest for one fixed boundary."""
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        return SourceManifestService(
            graph,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
        ).manifest(max_items=max_items)

    def source_read(
        self,
        *,
        snapshot_id: str,
        scope_id: str,
        file_path: str,
        max_characters: int = 20_000,
        start_offset: int | None = None,
        end_offset: int | None = None,
        ast_id: int | None = None,
    ) -> SourceRead:
        """Return exact source text from one fixed snapshot/scope boundary."""
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        service = SourceReadService(
            graph,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
        )
        if start_offset is None and end_offset is None:
            if ast_id is not None:
                raise ValueError("ast_id requires an explicit source range")
            return service.read_file(file_path, max_characters=max_characters)
        if start_offset is None or end_offset is None:
            raise ValueError("start_offset and end_offset must be supplied together")
        return service.read_range(
            file_path,
            start_offset,
            end_offset,
            ast_id=ast_id,
        )

    def query(
        self,
        operation: str,
        *,
        subject: str,
        target: str | None = None,
        max_depth: int = 4,
        max_results: int = 100,
    ) -> dict[str, object]:
        """Run one fixed, read-only graph operation against the active snapshot."""
        from forge_codegraph.queries import (
            QUERY_OPERATIONS,
            GraphQueryService,
            QueryLimits,
        )

        if operation not in QUERY_OPERATIONS:
            raise ValueError(f"unsupported query operation: {operation}")
        limits = QueryLimits(max_depth=max_depth, max_results=max_results)
        limits.validate()
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        latest = graph.query(
            """
            SELECT snapshot_id, scope_id FROM analysis_runs
            WHERE status='completed' AND snapshot_id IS NOT NULL
            ORDER BY started_at DESC, rowid DESC LIMIT 1
            """
        )
        if not latest:
            raise RuntimeError("ingest must complete before query")
        snapshot_id, scope_id = latest[0]
        query_service = GraphQueryService(
            graph,
            snapshot_id=str(snapshot_id),
            scope_id=str(scope_id) if scope_id is not None else None,
        )
        if operation == "paths":
            if target is None:
                raise ValueError("target is required for paths")
            result = query_service.paths(subject, target, limits)
        else:
            query_method = getattr(query_service, operation.replace("-", "_"))
            result = query_method(subject, limits)
        return {
            "operation": operation,
            "snapshot_id": snapshot_id,
            "scope_id": scope_id,
            **asdict(result),
        }

    def semantic_build(
        self,
        *,
        snapshot_id: str,
        scope_id: str,
        model: str,
        provider: EmbeddingProvider,
        chunk_config: ChunkConfig,
        corpus_kinds: tuple[CorpusKind, ...],
    ) -> dict[str, object]:
        """Explicitly build one local retrieval index without graph mutation."""
        from forge_codegraph.semantic import SemanticRetrievalService

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        return SemanticRetrievalService(graph).build(
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            model=model,
            provider=provider,
            chunk_config=chunk_config,
            corpus_kinds=corpus_kinds,
        )

    def semantic_status(
        self,
        *,
        index_id: str,
        snapshot_id: str,
        scope_id: str,
        model: str,
        provider: EmbeddingProvider,
    ) -> dict[str, object]:
        """Return a derived semantic-index status for an explicit boundary."""
        from forge_codegraph.semantic import SemanticRetrievalService

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        return SemanticRetrievalService(graph).status(
            index_id=index_id,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            model=model,
            provider=provider,
        )

    def semantic_query(
        self,
        *,
        index_id: str,
        snapshot_id: str,
        scope_id: str,
        model: str,
        provider: EmbeddingProvider,
        text: str,
        max_results: int = 10,
    ) -> dict[str, object]:
        """Return bounded similarity candidates with exact stored provenance."""
        from forge_codegraph.semantic import SemanticRetrievalService

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        return SemanticRetrievalService(graph).query(
            index_id=index_id,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            model=model,
            provider=provider,
            text=text,
            max_results=max_results,
        )

    def semantic_benchmark(
        self,
        *,
        index_id: str,
        snapshot_id: str,
        scope_id: str,
        model: str,
        provider: EmbeddingProvider,
        questions_path: Path,
        max_results: int = 10,
    ) -> dict[str, object]:
        """Benchmark only retrieval quality; never create an audit conclusion."""
        from forge_codegraph.semantic import SemanticRetrievalService

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        return SemanticRetrievalService(graph).benchmark(
            index_id=index_id,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            model=model,
            provider=provider,
            questions_path=questions_path,
            max_results=max_results,
        )

    def reconcile(self, request: ReconciliationRequest) -> ReconciliationResult:
        """Reconcile one bounded model interpretation with deterministic local evidence."""
        from forge_codegraph.reconciliation import ReconciliationError, ReconciliationService

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        boundary = graph.query(
            "SELECT snapshot_id, scope_id FROM investigations WHERE id=?",
            (request.investigation_id,),
        )
        if len(boundary) != 1:
            raise ReconciliationError("investigation does not exist")
        snapshot_id, scope_id = (str(value) for value in boundary[0])
        return ReconciliationService(graph, snapshot_id, scope_id).reconcile(request)

    def investigation_create(self, request: InvestigationCreateRequest) -> str:
        """Create one explicitly bound investigation without graph-authority writes."""
        from forge_codegraph.investigation import InvestigationRepository

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        return InvestigationRepository(graph).create(request)

    def investigation_invoke(
        self,
        *,
        investigation_id: str,
        profile: ProviderProfile,
        model: str,
        manifest: ContextManifest,
        adapter: ChatProviderAdapter,
        credential_resolver: CredentialResolver,
        transcript_key_provider: TranscriptKeyProvider,
        transcript_key_reference: str,
        embedding_provider: EmbeddingProvider | None = None,
    ) -> tuple[str, tuple[InvestigationProposal, ...]]:
        """Assemble fixed context before crossing the provider adapter boundary."""
        from forge_codegraph.investigation import InvestigationError, InvestigationInvocationService
        from forge_codegraph.investigation_context import InvestigationContextAssembler

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        boundary = graph.query(
            "SELECT snapshot_id, scope_id FROM investigations WHERE id=?",
            (investigation_id,),
        )
        if len(boundary) != 1:
            raise InvestigationError("investigation does not exist")
        snapshot_id, scope_id = (str(value) for value in boundary[0])
        assembler = InvestigationContextAssembler(
            graph,
            snapshot_id=snapshot_id,
            scope_id=scope_id,
            investigation_id=investigation_id,
            embedding_provider=embedding_provider,
        )
        context = assembler.build(manifest)
        result = InvestigationInvocationService(graph).invoke(
            investigation_id=investigation_id,
            profile=profile,
            model=model,
            context=context,
            adapter=adapter,
            credential_resolver=credential_resolver,
            transcript_key_provider=transcript_key_provider,
            transcript_key_reference=transcript_key_reference,
            tool_executor=assembler.execute_tool_call,
        )
        return result.invocation_id, result.proposals

    def investigation_status(
        self,
        *,
        investigation_id: str | None = None,
        invocation_id: str | None = None,
    ) -> dict[str, object]:
        """Return metadata and hashes only; no transcript plaintext is exposed."""
        from forge_codegraph.investigation import InvestigationError

        if bool(investigation_id) == bool(invocation_id):
            raise InvestigationError("supply exactly one investigation_id or invocation_id")
        graph = SecurityGraph(self.db_path)
        graph.migrate()
        if invocation_id:
            rows = graph.query(
                """
                SELECT id, investigation_id, profile_name, requested_model, resolved_model,
                       status, prompt_hash, response_hash, failure_class, failure_code
                FROM investigation_invocations WHERE id=?
                """,
                (invocation_id,),
            )
        else:
            rows = graph.query(
                """
                SELECT id, investigation_id, profile_name, requested_model, resolved_model,
                       status, prompt_hash, response_hash, failure_class, failure_code
                FROM investigation_invocations WHERE investigation_id=? ORDER BY started_at, rowid
                """,
                (investigation_id,),
            )
        names = (
            "id",
            "investigation_id",
            "profile_name",
            "requested_model",
            "resolved_model",
            "status",
            "prompt_hash",
            "response_hash",
            "failure_class",
            "failure_code",
        )
        return {
            "investigation_id": investigation_id,
            "invocation_id": invocation_id,
            "invocations": [dict(zip(names, row, strict=True)) for row in rows],
        }

    def investigation_accept(self, request: AcceptProposalRequest) -> dict[str, object]:
        from forge_codegraph.investigation import InvestigationAcceptanceService

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        claim = InvestigationAcceptanceService(graph).accept(request)
        return {"claim_id": claim.id, "kind": claim.kind.value}

    def investigation_dismiss(
        self,
        *,
        invocation_id: str,
        proposal_hash: str,
        operator: str,
    ) -> dict[str, object]:
        from forge_codegraph.investigation import InvestigationAcceptanceService

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        action = InvestigationAcceptanceService(graph).dismiss(
            invocation_id,
            proposal_hash,
            operator,
        )
        return {"action_id": action.id, "action": action.kind.value}

    def investigation_reject(
        self,
        *,
        invocation_id: str,
        proposal_hash: str,
        operator: str,
        rationale: str | None,
        transcript_key: TranscriptKey | None,
    ) -> dict[str, object]:
        from forge_codegraph.investigation import InvestigationAcceptanceService

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        action = InvestigationAcceptanceService(graph).reject(
            invocation_id,
            proposal_hash,
            operator,
            rationale,
            transcript_key,
        )
        return {"action_id": action.id, "action": action.kind.value}

    def investigation_export_transcript(
        self,
        *,
        invocation_id: str,
        body_type: str,
        transcript_key: TranscriptKey,
        operator: str,
        output: Path,
    ) -> dict[str, object]:
        from forge_codegraph.investigation import (
            EncryptedBodyType,
            InvestigationTranscriptService,
        )

        graph = SecurityGraph(self.db_path)
        graph.migrate()
        return InvestigationTranscriptService(graph).export(
            invocation_id=invocation_id,
            body_type=EncryptedBodyType(body_type),
            transcript_key=transcript_key,
            operator=operator,
            output=output,
        )
