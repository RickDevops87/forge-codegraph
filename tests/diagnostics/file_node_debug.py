#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.db import SecurityGraph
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
    
    # Test _repository directly
    graph = SecurityGraph(app.db_path)
    graph.migrate()
    repository_id, commit, dirty, _remote = app._repository(graph)
    print(f"_repository returned: repository_id={repository_id}")
    
    # Check if repo was actually inserted
    cursor = graph._db().execute("SELECT id, path FROM repositories WHERE id=?", (repository_id,))
    row = cursor.fetchone()
    print(f"Repository row: {row}")
    
    # First insert a repository node (to make sure it exists)
    repo_node_id = graph.upsert_security_node(
        stable_key="forge:repository:phase2_repo",
        category=SecurityNodeCategory.REPOSITORY,
        name="phase2_repo",
        repository_id=repository_id,
        commit_hash=commit,
        snapshot_id=None,
        scope_id=None,
        compilation_unit_id=None,
        file_path="",
        line=0,
        column=0,
        metadata={},
    )
    print(f"Inserted repository node with ID: {repo_node_id}")
    
    # Now try to insert a file node
    try:
        file_node_id = graph.upsert_security_node(
            stable_key="file:lib/MathLib.sol",
            category=SecurityNodeCategory.FILE,
            name="lib/MathLib.sol",
            repository_id=repository_id,
            commit_hash=commit,
            snapshot_id=None,
            scope_id=None,
            compilation_unit_id="some-compilation-unit-id",  # This is what would come from SourceFileFact
            file_path="lib/MathLib.sol",
            line=1,
            column=0,
            metadata={"artifact_hash": "some-hash", "license": "MIT", "pragma": []},
        )
        print(f"SUCCESS: Inserted file node with ID: {file_node_id}")
    except Exception as e:
        print(f"ERROR: Failed to insert file node: {e}")
        import traceback
        traceback.print_exc()
        
        # Let's check what's in the database
        print("\nDatabase state:")
        cursor = graph._db().execute("SELECT COUNT(*) FROM repositories")
        print(f"  Repositories: {cursor.fetchone()[0]}")
        
        cursor = graph._db().execute("SELECT COUNT(*) FROM security_nodes")
        print(f"  Security nodes: {cursor.fetchone()[0]}")
        
        # Let's also check what compilation_units exist
        cursor = graph._db().execute("SELECT COUNT(*) FROM compilation_units")
        print(f"  Compilation units: {cursor.fetchone()[0]}")
