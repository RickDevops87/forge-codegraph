#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository, compile_repository
from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
from forge_codegraph.analyzers import StructuralAnalyzer
from forge_codegraph.domain import Relationship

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
    
    # Count relationships by type
    rel_counts = {}
    for edge in structural_graph.edges:
        rel = edge.relationship.value
        rel_counts[rel] = rel_counts.get(rel, 0) + 1
    
    print("Relationship type counts:")
    for rel, count in sorted(rel_counts.items()):
        print(f"  {rel}: {count}")
    
    # Check for required Phase 3 relationship types
    required_rels = [
        "contains", "imports", "inherits", "implements", "declares",
        "calls", "reads", "writes", "uses", "overrides", "guards"
    ]
    
    print("\nRequired Phase 3 relationship types:")
    for rel_type in required_rels:
        count = rel_counts.get(rel_type, 0)
        status = "✓ PRESENT" if count > 0 else "✗ MISSING"
        print(f"  {rel_type}: {count} {status}")
