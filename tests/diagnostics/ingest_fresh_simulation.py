#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository, compile_repository
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.db import SecurityGraph
from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers import StructuralAnalyzer
from forge_codegraph.domain import SecurityNodeCategory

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
    
    # Now let's manually replicate what ingest_fresh does, step by step
    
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
    print(f"Input hashes: {list(input_hashes.keys())}")
    
    # Get repository metadata
    graph = SecurityGraph(app.db_path)
    graph.migrate()
    repository_id, commit, dirty, _remote = app._repository(graph)
    print(f"Repository metadata: {repository_id}, commit: {commit[:8]}...")
    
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
    print("Running StructuralAnalyzer...")
    structural = StructuralAnalyzer(bundle, repository_name=app.source.name)
    structural_graph = structural.analyze()
    print(f"StructuralAnalyzer success: {len(structural_graph.nodes)} nodes, {len(structural_graph.edges)} edges")
    
    # Now try to insert the nodes like ingest_fresh does
    print("Attempting to insert nodes...")
    try:
        with graph.transaction():
            # Materialize nodes
            print("  Materializing nodes...")
            for i, node in enumerate(structural_graph.nodes):
                if i < 5:  # Show first 5
                    print(f"    Node {i}: {node.name} ({node.category.value})")
                graph.upsert_security_node(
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
                if i < 5:
                    print(f"      -> Success")
            print(f"    ... and {len(structural_graph.nodes) - 5} more nodes")
            
            # Materialize edges
            print("  Materializing edges...")
            for i, fact in enumerate(structural_graph.edges):
                if i < 5:  # Show first 5
                    print(f"    Edge {i}: {fact.source_key} --{fact.relationship.value}--> {fact.target_key}")
                source_id = graph._node_id(graph, repository_id, commit, fact.source_key)
                target_id = (
                    graph._node_id(graph, repository_id, commit, fact.target_key)
                    if fact.target_key
                    else None
                )
                if i < 5:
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
                if i < 5:
                    print(f"      -> Insert result: {result}")
            print(f"    ... and {len(structural_graph.edges) - 5} more edges")
                    
    except Exception as e:
        print(f"ERROR during insertion: {e}")
        import traceback
        traceback.print_exc()
