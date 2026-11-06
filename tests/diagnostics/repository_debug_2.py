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
    
    # Test the ForgeCodeGraph creation
    app = ForgeCodeGraph(target, target)
    
    # Test init
    result = app.init()
    print(f"Init result: {result}")
    
    # Test _repository directly
    graph = SecurityGraph(app.db_path)
    graph.migrate()
    repository_id, commit, dirty, _remote = app._repository(graph)
    print(f"_repository returned: repository_id={repository_id}")
    
    # Check if repo was actually inserted
    cursor = graph._db().execute("SELECT id, path FROM repositories WHERE id=?", (repository_id,))
    row = cursor.fetchone()
    print(f"Repository row after _repository: {row}")
    
    # Now let's mimic what ingest_fresh does step by step
    from forge_codegraph.fresh import discover_repository, compile_repository
    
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
    
    # Get repository metadata (again, like ingest_fresh does)
    repository_id2, commit2, dirty2, _remote2 = app._repository(graph)
    print(f"Second _repository call: repository_id={repository_id2}")
    
    # Check if repo was actually inserted (second time)
    cursor = graph._db().execute("SELECT id, path FROM repositories WHERE id=?", (repository_id2,))
    row2 = cursor.fetchone()
    print(f"Repository row after second _repository: {row2}")
    
    # Start ingest run (like ingest_fresh does)
    run_id = app._start_run(
        graph,
        kind="ingest",
        repository_id=repository_id2,
        commit=commit2,
        dirty=dirty2,
        codegraph_path=None,
        codegraph_schema=None,
        compiler_version=bundle.compiler_version,
        artifact_hashes=input_hashes,
    )
    print(f"Started run: {run_id}")
    
    # Check repository still exists
    cursor = graph._db().execute("SELECT id, path FROM repositories WHERE id=?", (repository_id2,))
    row3 = cursor.fetchone()
    print(f"Repository row after _start_run: {row3}")
    
    # Now try to insert a security node (this is where it fails)
    if bundle.contracts:
        contract = bundle.contracts[0]
        print(f"Trying to insert contract: {contract.name}")
        try:
            node_id = graph.upsert_security_node(
                stable_key=app._contract_key(contract),
                category=SecurityNodeCategory.CONTRACT,
                name=contract.name,
                repository_id=repository_id2,
                commit_hash=commit2,
                file_path=contract.source_path,
                line=contract.location.line,
                column=contract.location.column,
                metadata={"ast_id": contract.ast_id},
                analysis_run_id=run_id,
            )
            print(f"SUCCESS: Inserted node with ID: {node_id}")
        except Exception as e:
            print(f"ERROR: Failed to insert node: {e}")
            # Let's check the repository table again
            cursor = graph._db().execute("SELECT id, path FROM repositories")
            rows = cursor.fetchall()
            print(f"Repository table contents: {rows}")
            print(f"Looking for repository_id: {repository_id2}")
            import traceback
            traceback.print_exc()
