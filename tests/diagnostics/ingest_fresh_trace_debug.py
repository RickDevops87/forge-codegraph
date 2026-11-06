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
    
    # Test the ForgeCodeGraph creation
    app = ForgeCodeGraph(target, target)
    print(f"ForgeCodeGraph created")
    
    # Test init
    result = app.init()
    print(f"Init result: {result}")
    
    # Manually step through ingest_fresh to see where it fails
    
    # Discover the repository
    repo = discover_repository(app.source)
    print(f"Discovered repo: {len(repo.source_files)} files")
    
    # Compile to produce build-info
    build = compile_repository(repo, app.workspace / ".forge-codegraph" / "artifacts" / "build-info")
    print(f"Compiled to: {build.build_info_path}")
    
    # Load compiler artifacts
    bundle = CompilerArtifactAdapter(app.source, [build.build_info_path]).load()
    print(f"Loaded bundle with {len(bundle.contracts)} contracts")
    
    # Capture hashes
    input_hashes = {
        f"compiler::{path}": digest
        for path, digest in bundle.artifact_hashes.items()
    }
    
    # Get repository metadata
    graph = SecurityGraph(app.db_path)
    graph.migrate()
    repository_id, commit, dirty, _remote = app._repository(graph)
    print(f"Repository metadata: {repository_id}, commit: {commit[:8]}..., dirty: {dirty}")
    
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
        artifact_hashes=input_hashes,
    )
    print(f"Started run: {run_id}")
    
    # Run structural analyzer
    structural = StructuralAnalyzer(bundle, repository_name=app.source.name)
    structural_graph = structural.analyze()
    print(f"Structural graph: {len(structural_graph.nodes)} nodes, {len(structural_graph.edges)} edges")
    
    # Now try the exact same transaction as in ingest_fresh
    print("Starting transaction...")
    try:
        with graph.transaction():
            print("  In transaction...")
            # Materialize nodes
            print("  Materializing nodes...")
            for i, node in enumerate(structural_graph.nodes):
                if i < 3:  # Only show first 3
                    print(f"    Node {i}: {node.name} ({node.category})")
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
                if i < 3:
                    print(f"      -> Node ID: {node_id}")
            print(f"    ... and {len(structural_graph.nodes) - 3} more nodes")
            
            # Materialize edges
            print("  Materializing edges...")
            for i, fact in enumerate(structural_graph.edges):
                if i < 3:  # Only show first 3
                    print(f"    Edge {i}: {fact.source_key} --{fact.relationship.value}--> {fact.target_key}")
                source_id = app._node_id(graph, repository_id, commit, fact.source_key)
                target_id = (
                    app._node_id(graph, repository_id, commit, fact.target_key)
                    if fact.target_key
                    else None
                )
                if i < 3:
                    print(f"      -> Source: {source_id}, Target: {target_id}")
                result = graph.insert_relationship(
                    fact=fact,
                    source_node_id=source_id,
                    target_node_id=target_id,
                    repository_id=repository_id,
                    commit_hash=commit,
                    analysis_run_id=run_id,
                    artifact_hash=build.build_info_path.name,
                )
                if i < 3:
                    print(f"      -> Insert result: {result}")
            print(f"    ... and {len(structural_graph.edges) - 3} more edges")
            
            # Record structural entities for this run
            print("  Recording structural entities...")
            for i, node in enumerate(structural_graph.nodes):
                if i < 3:
                    print(f"    Recording entity {i}: {node.stable_key}")
                graph.execute(
                    """
                    INSERT OR IGNORE INTO analysis_run_structural_entities
                      (analysis_run_id, entity_kind, entity_id)
                    VALUES (?, 'structural-node', ?)
                    """,
                    (run_id, node.stable_key),
                )
                if i < 3:
                    print(f"      -> Recorded")
            print(f"    ... and {len(structural_graph.nodes) - 3} more entities")
            
            # Record gaps
            print("  Recording gaps...")
            for i, detail in enumerate(structural_graph.gaps):
                if i < 3:
                    print(f"    Recording gap {i}: {detail[:50]}...")
                graph.insert_gap(
                    repository_id=repository_id,
                    commit_hash=commit,
                    analysis_run_id=run_id,
                    category="structural-gap",
                    detail=detail,
                    analyzer="structural-graph/1.0.0",
                )
                if i < 3:
                    print(f"      -> Recorded")
            print(f"    ... and {len(structural_graph.gaps) - 3} more gaps")
            
        print("  Transaction completed successfully")
        
    except Exception as e:
        print(f"  ERROR in transaction: {e}")
        import traceback
        traceback.print_exc()
        
        # Let's check the state of the database
        print("\nChecking database state after error:")
        cursor = graph._db().execute("SELECT COUNT(*) FROM repositories")
        repo_count = cursor.fetchone()[0]
        print(f"  Repositories: {repo_count}")
        
        cursor = graph._db().execute("SELECT COUNT(*) FROM security_nodes")
        node_count = cursor.fetchone()[0]
        print(f"  Security nodes: {node_count}")
        
        cursor = graph._db().execute("SELECT COUNT(*) FROM analysis_runs")
        run_count = cursor.fetchone()[0]
        print(f"  Analysis runs: {run_count}")
        
        if run_count > 0:
            cursor = graph._db().execute("SELECT id FROM analysis_runs")
            runs = cursor.fetchall()
            print(f"  Run IDs: {runs}")
