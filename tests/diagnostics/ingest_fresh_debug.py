#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.db import SecurityGraph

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
    
    # Test _repository directly
    from forge_codegraph.db import SecurityGraph
    graph = SecurityGraph(app.db_path)
    graph.migrate()
    repo_id, commit, dirty, remote = app._repository(graph)
    print(f"_repository result: repo_id={repo_id}, commit={commit}, dirty={dirty}, remote={remote}")
    
    # Check if repo was inserted
    cursor = graph._db().execute("SELECT COUNT(*) FROM repositories")
    count = cursor.fetchone()[0]
    print(f"Repositories table count: {count}")
    
    if count > 0:
        cursor = graph._db().execute("SELECT id FROM repositories")
        repo_ids = cursor.fetchall()
        print(f"Repository IDs: {repo_ids}")
