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
    
    # Try to insert a simple contract node
    contract = bundle.contracts[0]
    print(f"Inserting contract: {contract.name}")
    
    try:
        node_id = graph.upsert_security_node(
            stable_key=app._contract_key(contract),
            category=SecurityNodeCategory.CONTRACT,
            name=contract.name,
            repository_id=repository_id,
            commit_hash=commit,
            file_path=contract.source_path,
            line=contract.location.line,
            column=contract.location.column,
            metadata={"ast_id": contract.ast_id},
            analysis_run_id=run_id,
        )
        print(f"Inserted node with ID: {node_id}")
    except Exception as e:
        print(f"Error inserting node: {e}")
        import traceback
        traceback.print_exc()
