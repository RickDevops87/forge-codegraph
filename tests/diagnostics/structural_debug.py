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
    
    # Let's manually inspect what the StructuralAnalyzer will do
    print("\nInspecting what StructuralAnalyzer will access:")
    if bundle.contracts:
        contract = bundle.contracts[0]
        print(f"Contract: {contract.name}")
        print(f"  contract.compilation_unit_id = {getattr(contract, 'compilation_unit_id', 'MISSING')}")
        if contract.functions:
            function = contract.functions[0]
            print(f"Function: {function.name}")
            print(f"  function.compilation_unit_id = {getattr(function, 'compilation_unit_id', 'MISSING')}")
            if function.parameters:
                param = function.parameters[0]
                print(f"Parameter: {param.name}")
                print(f"  Has compilation_unit_id attr: {hasattr(param, 'compilation_unit_id')}")
                # Let's see what the StructuralAnalyzer actually tries to use
                # Looking at the actual code, it uses contract.compilation_unit_id for parameters
                print(f"  StructuralAnalyzer will use: contract.compilation_unit_id = {getattr(contract, 'compilation_unit_id', 'MISSING')}")
    
    # Now try to run the structural analyzer
    print("\nRunning StructuralAnalyzer...")
    try:
        structural = StructuralAnalyzer(bundle, repository_name=target.name)
        print("StructuralAnalyzer created successfully")
        structural_graph = structural.analyze()
        print(f"SUCCESS: StructuralAnalyzer completed")
        print(f"  Nodes: {len(structural_graph.nodes)}")
        print(f"  Edges: {len(structural_graph.edges)}")
        print(f"  Gaps: {len(structural_graph.gaps)}")
    except Exception as e:
        print(f"ERROR in StructuralAnalyzer: {e}")
        import traceback
        traceback.print_exc()
