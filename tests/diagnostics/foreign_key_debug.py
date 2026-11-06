#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository, compile_repository
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.db import SecurityGraph
from forge_codegraph.adapters.compiler import CompilerArtifactAdapter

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
    
    # Discover and compile like ingest_fresh does
    repo = discover_repository(app.source)
    print(f"Discovered repo: {len(repo.source_files)} files")
    
    build = compile_repository(repo, app.workspace / ".forge-codegraph" / "artifacts" / "build-info")
    print(f"Compiled to: {build.build_info_path}")
    
    bundle = CompilerArtifactAdapter(app.source, [build.build_info_path]).load()
    print(f"Loaded bundle with {len(bundle.contracts)} contracts")
    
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
        artifact_hashes={f"compiler::{path}": digest for path, digest in bundle.artifact_hashes.items()},
    )
    print(f"Started run: {run_id}")
    
    # Try to insert a simple file node to see what fails
    if bundle.source_files:
        source_file = bundle.source_files[0]
        print(f"Trying to insert file node for: {source_file.path}")
        print(f"  source_file.compilation_unit_id = {source_file.compilation_unit_id}")
        
        try:
            node_id = graph.upsert_security_node(
                stable_key=f"file:{source_file.path}",
                category="file",
                name=source_file.path,
                repository_id=repository_id,
                commit_hash=commit,
                compilation_unit_id=source_file.compilation_unit_id,
                file_path=source_file.path,
                line=1,
                column=0,
                metadata={"test": "data"},
                analysis_run_id=run_id,
            )
            print(f"SUCCESS: Inserted file node with ID: {node_id}")
        except Exception as e:
            print(f"ERROR: Failed to insert file node: {e}")
            # Let's check what's in the database
            print("\nDatabase state:")
            cursor = graph._db().execute("SELECT COUNT(*) FROM repositories")
            print(f"  Repositories: {cursor.fetchone()[0]}")
            
            cursor = graph._db().execute("SELECT COUNT(*) FROM compilation_units")
            print(f"  Compilation units: {cursor.fetchone()[0]}")
            
            cursor = graph._db().execute("SELECT COUNT(*) FROM security_nodes")
            print(f"  Security nodes: {cursor.fetchone()[0]}")
