#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository, compile_repository
from forge_codegraph.adapters.compiler import CompilerArtifactAdapter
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
    
    # Discover and compile like ingest_fresh does
    repo = discover_repository(target)
    print(f"Discovered repo: {len(repo.source_files)} files")
    
    build = compile_repository(repo, target / ".forge-codegraph" / "artifacts" / "build-info")
    print(f"Compiled to: {build.build_info_path}")
    
    bundle = CompilerArtifactAdapter(target, [build.build_info_path]).load()
    print(f"Loaded bundle with {len(bundle.contracts)} contracts")
    print(f"Bundle has {len(bundle.compilation_units)} compilation units:")
    for i, unit in enumerate(bundle.compilation_units):
        print(f"  Unit {i}: id={unit.id}")
    
    # Run the structural analyzer
    structural = StructuralAnalyzer(bundle, repository_name=target.name)
    structural_graph = structural.analyze()
    print(f"StructuralAnalyzer produced {len(structural_graph.nodes)} nodes")
    
    # Check what compilation_unit_id values are on file nodes
    file_nodes = [n for n in structural_graph.nodes if n.category.value == "file"]
    print(f"File nodes ({len(file_nodes)}):")
    for node in file_nodes:
        print(f"  {node.name}: compilation_unit_id = {node.compilation_unit_id}")
        
    # Check if these match any bundle compilation unit ids
    bundle_unit_ids = {unit.id for unit in bundle.compilation_units}
    struct_unit_ids = {node.compilation_unit_id for node in file_nodes if node.compilation_unit_id}
    print(f"\nBundle unit IDs: {bundle_unit_ids}")
    print(f"Structural unit IDs: {struct_unit_ids}")
    print(f"Match: {bundle_unit_ids == struct_unit_ids}")
