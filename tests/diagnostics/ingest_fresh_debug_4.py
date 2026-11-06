#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository, compile_repository
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.db import SecurityGraph
from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.domain import SecurityNodeCategory
from forge_codegraph.analyzers import StructuralAnalyzer

# Create a temp repo like the test does
with tempfile.TemporaryDirectory() as tmp_path:
    tmp_path = Path(tmp_path)
    source = Path(__file__).resolve().parents[1] / "fixtures" / "phase2_repo"
    target = tmp_path / "phase2_repo"
    shutil.copytree(source, target)
    subprocess.run(["git", "init", "-b", "main"], cwd=target, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=target, check=True)
    subprocess.run(["git", "config", "user.name", "Fixture"], cwd=target, check=True)
    subprocess.run(["git", "add", "."], cwd=target, check=True)
    subprocess.run(["git", "commit", "-m", "fixture"], cwd=target, check=True, capture_output=True)
    
    print(f"Created test repo at {target}")
    print(f"Git dir exists: {(target / '.git').exists()}")
    
    # Test the ForgeCodeGraph creation
    app = ForgeCodeGraph(target, target)
    print(f"ForgeCodeGraph created")
    print(f"source: {app.source}")
    print(f"workspace: {app.workspace}")
    
    # Test init
    result = app.init()
    print(f"Init result: {result}")
    
    # Discover and compile like ingest_fresh does
    repo = discover_repository(app.source)
    print(f"Discovered repo: {repo.source_files}")
    
    build = compile_repository(repo, app.workspace / ".forge-codegraph" / "artifacts" / "build-info")
    print(f"Compiled to: {build.build_info_path}")
    
    bundle = CompilerArtifactAdapter(app.source, [build.build_info_path]).load()
    print(f"Loaded bundle with {len(bundle.contracts)} contracts")
    
    # Get repository metadata
    graph = SecurityGraph(app.db_path)
    graph.migrate()
    repository_id, commit, dirty, _remote = app._repository(graph)
    print(f"Repository: {repository_id}, commit: {commit[:8]}..., dirty: {dirty}")
    
    # Start ingest run
    run_id = app._start_run(
        graph,
        kind="ingest",
        repository_id=repository_id,
        commit=commit,
        dirty=dirty,
        codegraph_path=None,
        codegraph_schema=None,
        compiler_version=bundle.compiler_version,
        artifact_hashes={f"compiler::{path}": digest for path, digest in bundle.artifact_hashes.items()},
    )
    print(f"Started run: {run_id}")
    
    # Run structural analyzer
    structural = StructuralAnalyzer(bundle, repository_name=app.source.name)
    structural_graph = structural.analyze()
    print(f"Structural graph has {len(structural_graph.nodes)} nodes and {len(structural_graph.edges)} edges")
    
    # Try to run the full transaction like in ingest_fresh
    try:
        with graph.transaction():
            # Materialize nodes
            print("Materializing nodes...")
            for node in structural_graph.nodes:
                print(f"  Processing node: {node.name} ({node.category})")
                node_id = graph.upsert_security_node(
                    stable_key=node.stable_key,
                    category=node.category,
                    name=node.name,
                    repository_id=repository_id,
                    commit_hash=commit,
                    compilation_unit_id=node.compilation_unit_id,
                    file_path=node.location.file_path,
                    line=node.location.line,
                    column=node.location.column,
                    metadata=node.metadata,
                    analysis_run_id=run_id,
                )
                print(f"    Inserted node with ID: {node_id}")
                
            # Materialize edges
            print("Materializing edges...")
            for fact in structural_graph.edges:
                print(f"  Processing edge: {fact.source_key} --{fact.relationship.value}--> {fact.target_key}")
                source_id = app._node_id(graph, repository_id, commit, fact.source_key)
                target_id = (
                    app._node_id(graph, repository_id, commit, fact.target_key)
                    if fact.target_key
                    else None
                )
                print(f"    Source ID: {source_id}, Target ID: {target_id}")
                result = graph.insert_relationship(
                    fact=fact,
                    source_node_id=source_id,
                    target_node_id=target_id,
                    repository_id=repository_id,
                    commit_hash=commit,
                    analysis_run_id=run_id,
                    artifact_hash=build.build_info_path.name,
                )
                print(f"    Inserted edge, result: {result}")
                
            # Record structural entities for this run
            print("Recording structural entities...")
            for node in structural_graph.nodes:
                print(f"  Recording structural entity: {node.stable_key}")
                graph.execute(
                    """
                    INSERT OR IGNORE INTO analysis_run_structural_entities
                      (analysis_run_id, entity_kind, entity_id)
                    VALUES (?, 'structural-node', ?)
                    """,
                    (run_id, node.stable_key),
                )
                print(f"    Recorded")
                
            # Record gaps
            print("Recording gaps...")
            for detail in structural_graph.gaps:
                print(f"  Recording gap: {detail[:50]}...")
                graph.insert_gap(
                    repository_id=repository_id,
                    commit_hash=commit,
                    analysis_run_id=run_id,
                    category="structural-gap",
                    detail=detail,
                    analyzer="structural-graph/1.0.0",
                )
                print(f"    Recorded")
                
    except Exception as e:
        print(f"Error in transaction: {e}")
        import traceback
        traceback.print_exc()
