#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.fresh import discover_repository, compile_repository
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
    
    # Test the ForgeCodeGraph creation
    app = ForgeCodeGraph(target, target)
    print(f"ForgeCodeGraph created")
    
    # Test the full ingest_fresh process
    print("Running ingest_fresh...")
    try:
        result = app.ingest_fresh()
        print(f"SUCCESS: ingest_fresh result: {result}")
        
        # Check what's in the database
        graph = SecurityGraph(app.db_path)
        print("\nDatabase state after ingest_fresh:")
        
        # Check the assertions from the test
        codegraph_nodes = graph.scalar("SELECT COUNT(*) FROM codegraph_nodes")
        print(f"  codegraph_nodes: {codegraph_nodes} (expected: 0)")
        
        contract_nodes = graph.scalar("SELECT COUNT(*) FROM security_nodes WHERE category='contract'")
        print(f"  contract security nodes: {contract_nodes} (expected: >=4)")
        
        function_nodes = graph.scalar("SELECT COUNT(*) FROM security_nodes WHERE category='function'")
        print(f"  function security nodes: {function_nodes} (expected: >=8)")
        
        compilation_units = graph.scalar("SELECT COUNT(*) FROM compilation_units")
        print(f"  compilation units: {compilation_units} (expected: 1)")
        
        fresh_ingestion = result.get("fresh_ingestion", False)
        print(f"  fresh_ingestion flag: {fresh_ingestion} (expected: True)")
        
        codegraph_imported = result.get("codegraph_nodes_imported", -1)
        print(f"  codegraph_nodes_imported: {codegraph_imported} (expected: 0)")
        
        contracts_result = result.get("contracts", -1)
        print(f"  contracts result: {contracts_result} (expected: >=4)")
        
        # Overall assessment
        checks_passed = 0
        total_checks = 6
        
        if codegraph_nodes == 0:
            checks_passed += 1
            print("  ✓ codegraph_nodes == 0")
        else:
            print("  ✗ codegraph_nodes != 0")
            
        if contract_nodes >= 4:
            checks_passed += 1
            print("  ✓ contract_nodes >= 4")
        else:
            print("  ✗ contract_nodes < 4")
            
        if function_nodes >= 8:
            checks_passed += 1
            print("  ✓ function_nodes >= 8")
        else:
            print("  ✗ function_nodes < 8")
            
        if compilation_units == 1:
            checks_passed += 1
            print("  ✓ compilation_units == 1")
        else:
            print("  ✗ compilation_units != 1")
            
        if fresh_ingestion == True:
            checks_passed += 1
            print("  ✓ fresh_ingestion == True")
        else:
            print("  ✗ fresh_ingestion != True")
            
        if codegraph_imported == 0:
            checks_passed += 1
            print("  ✓ codegraph_nodes_imported == 0")
        else:
            print("  ✗ codegraph_nodes_imported != 0")
            
        if contracts_result >= 4:
            checks_passed += 1
            print("  ✓ contracts_result >= 4")
        else:
            print("  ✗ contracts_result < 4")
            
        print(f"\nOverall: {checks_passed}/{total_checks} checks passed")
        
    except Exception as e:
        print(f"ERROR in ingest_fresh: {e}")
        import traceback
        traceback.print_exc()
