#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository, compile_repository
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
    
    # Discover and compile
    repo = discover_repository(target)
    build = compile_repository(repo, target / ".forge-codegraph" / "artifacts" / "build-info")
    bundle = CompilerArtifactAdapter(target, [build.build_info_path]).load()
    
    # Run structural analyzer
    structural = StructuralAnalyzer(bundle, repository_name=target.name)
    structural_graph = structural.analyze()
    
    # Count nodes by category
    node_counts = {}
    for node in structural_graph.nodes:
        category = node.category.value
        node_counts[category] = node_counts.get(category, 0) + 1
    
    print("Node type counts:")
    for category, count in sorted(node_counts.items()):
        print(f"  {category}: {count}")
    
    # Check for required Phase 3 node types
    required_nodes = [
        "repository", "file", "contract", "interface", "library", 
        "function", "modifier", "state_variable", "struct", "enum", 
        "event", "error", "parameter", "return_value"
    ]
    
    print("\nRequired Phase 3 node types:")
    for node_type in required_nodes:
        count = node_counts.get(node_type, 0)
        status = "✓ PRESENT" if count > 0 else "✗ MISSING"
        print(f"  {node_type}: {count} {status}")
