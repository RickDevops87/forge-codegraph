#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository, compile_repository
from forge_codegraph.adapters.compiler import CompilerArtifactAdapter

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
    
    # Inspect a parameter fact to see what fields it has
    if bundle.contracts:
        contract = bundle.contracts[0]
        print(f"Contract: {contract.name}")
        if contract.functions:
            function = contract.functions[0]
            print(f"Function: {function.name}")
            if function.parameters:
                param = function.parameters[0]
                print(f"Parameter: {param.name}")
                print(f"  Type: {type(param)}")
                print(f"  Fields: {[attr for attr in dir(param) if not attr.startswith('_')]}")
                print(f"  Has compilation_unit_id: {hasattr(param, 'compilation_unit_id')}")
                if hasattr(param, 'compilation_unit_id'):
                    print(f"  compilation_unit_id: {getattr(param, 'compilation_unit_id', 'NOT_FOUND')}")
                else:
                    print("  compilation_unit_id field does NOT exist")
                    
            # Inspect a declaration fact
            if contract.declarations:
                declaration = contract.declarations[0]
                print(f"Declaration: {declaration.name}")
                print(f"  Type: {type(declaration)}")
                print(f"  Fields: {[attr for attr in dir(declaration) if not attr.startswith('_')]}")
                print(f"  Has compilation_unit_id: {hasattr(declaration, 'compilation_unit_id')}")
                if hasattr(declaration, 'compilation_unit_id'):
                    print(f"  compilation_unit_id: {getattr(declaration, 'compilation_unit_id', 'NOT_FOUND')}")
                else:
                    print("  compilation_unit_id field does NOT exist")
