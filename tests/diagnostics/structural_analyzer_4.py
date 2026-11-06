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
    
    # Let's manually try to access what the StructuralAnalyzer tries to access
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
                print(f"  Type: {type(param)}")
                print(f"  Has compilation_unit_id attr: {hasattr(param, 'compilation_unit_id')}")
                if hasattr(param, 'compilation_unit_id'):
                    print(f"  param.compilation_unit_id = {getattr(param, 'compilation_unit_id', 'MISSING')}")
                else:
                    print("  NO compilation_unit_id attribute")
                    # Let's see what attributes it DOES have
                    attrs = [attr for attr in dir(param) if not attr.startswith('_')]
                    print(f"  Available attributes: {attrs}")
