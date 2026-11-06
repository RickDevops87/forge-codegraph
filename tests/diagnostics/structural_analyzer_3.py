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
    
    # Try to run the structural analyzer and catch any exceptions
    print("Running StructuralAnalyzer...")
    try:
        structural = StructuralAnalyzer(bundle, repository_name=target.name)
        structural_graph = structural.analyze()
        print(f"SUCCESS: StructuralAnalyzer completed")
        print(f"  Nodes: {len(structural_graph.nodes)}")
        print(f"  Edges: {len(structural_graph.edges)}")
        print(f"  Gaps: {len(structural_graph.gaps)}")
        
        # Let's also check what compilation_unit_id values are being set on the nodes
        print("\nChecking nodes for compilation_unit_id:")
        file_nodes = [n for n in structural_graph.nodes if n.category.value == "file"]
        print(f"  File nodes: {len(file_nodes)}")
        for node in file_nodes[:3]:  # Show first 3
            print(f"    {node.name}: compilation_unit_id = {node.compilation_unit_id}")
            
        param_nodes = [n for n in structural_graph.nodes if n.category.value in ["parameter", "return_value"]]
        print(f"  Parameter/Return nodes: {len(param_nodes)}")
        for node in param_nodes[:3]:  # Show first 3
            print(f"    {node.name}: compilation_unit_id = {node.compilation_unit_id}")
            
    except Exception as e:
        print(f"ERROR in StructuralAnalyzer: {e}")
        import traceback
        traceback.print_exc()
