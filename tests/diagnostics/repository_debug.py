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
    print(f"Repository row: {row}")
    
    if row is None:
        print("ERROR: Repository was not inserted!")
        # Let's see what's in the table
        cursor = graph._db().execute("SELECT id, path FROM repositories")
        rows = cursor.fetchall()
        print(f"All rows: {rows}")
    else:
        print("SUCCESS: Repository was inserted correctly")
        
    # Now test inserting a security node with this repository_id
    if row is not None:
        try:
            node_id = graph.upsert_security_node(
                stable_key="test:stable:key",
                category=SecurityNodeCategory.CONTRACT,
                name="test_contract",
                repository_id=repository_id,
                commit_hash=commit,
                file_path="test.sol",
                line=1,
                column=1,
                metadata={"test": "data"},
            )
            print(f"SUCCESS: Inserted security node with ID: {node_id}")
        except Exception as e:
            print(f"ERROR: Failed to insert security node: {e}")
            import traceback
            traceback.print_exc()
