#!/usr/bin/env python3

import tempfile
import subprocess
import shutil
from pathlib import Path
from forge_codegraph.service import ForgeCodeGraph
from forge_codegraph.db import SecurityGraph

# Create a temp repo like the test does
with tempfile.TemporaryDirectory() as tmp_path:
    tmp_path = Path(tmp_path)
    source = Path(__file__).resolve().parents[1] / "fixtures" / "Fixture.sol"
    target = tmp_path / "target"
    target.mkdir()
    (target / "src").mkdir()
    (target / "src" / "Fixture.sol").write_text(source.read_text())
    (target / ".gitignore").write_text(".codegraph/\n.forge-codegraph/\nout/\n")
    subprocess.run(["git", "init", "-b", "main"], cwd=target, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=target, check=True)
    subprocess.run(["git", "config", "user.name", "Fixture"], cwd=target, check=True)
    subprocess.run(["git", "add", "."], cwd=target, check=True)
    subprocess.run(["git", "commit", "-m", "fixture"], cwd=target, check=True, capture_output=True)
    
    # Set up codegraph db and build_info like the fixture does
    codegraph_path = target / ".codegraph" / "codegraph.db"
    codegraph_path.parent.mkdir()
    import sqlite3
    db = sqlite3.connect(codegraph_path)
    db.executescript(
        """
        CREATE TABLE schema_versions(
          version INTEGER PRIMARY KEY, applied_at INTEGER, description TEXT
        );
        INSERT INTO schema_versions VALUES(8, 0, 'fixture');
        CREATE TABLE nodes(
          id TEXT PRIMARY KEY, kind TEXT, name TEXT, qualified_name TEXT, file_path TEXT,
          language TEXT, start_line INTEGER, end_line INTEGER, start_column INTEGER,
          end_column INTEGER, docstring TEXT, signature TEXT, visibility TEXT,
          is_exported INTEGER, is_async INTEGER, is_static INTEGER, is_abstract INTEGER,
          decorators TEXT, type_parameters TEXT, return_type TEXT, updated_at INTEGER
        );
        CREATE TABLE edges(
          id INTEGER PRIMARY KEY, source TEXT, target TEXT, kind TEXT, metadata TEXT,
          line INTEGER, col INTEGER, provenance TEXT
        );
        CREATE TABLE files(
          path TEXT PRIMARY KEY, content_hash TEXT, language TEXT, size INTEGER,
          modified_at INTEGER, indexed_at INTEGER, node_count INTEGER, errors TEXT
        );
        CREATE TABLE unresolved_refs(
          id INTEGER PRIMARY KEY, from_node_id TEXT, reference_name TEXT,
          reference_kind TEXT, line INTEGER, col INTEGER, candidates TEXT,
          file_path TEXT, language TEXT, status TEXT, name_tail TEXT
        );
        INSERT INTO nodes VALUES(
          'cg-fixture','class','Fixture','Fixture','src/Fixture.sol','solidity',
          5,56,0,1,NULL,'contract Fixture','public',1,0,0,0,NULL,NULL,NULL,0
        );
        INSERT INTO files VALUES('src/Fixture.sol','fixturehash','solidity',100,0,0,1,NULL);
        INSERT INTO unresolved_refs VALUES(
          1,'cg-fixture','unknownTarget','call',44,8,NULL,'src/Fixture.sol',
          'solidity','failed','unknownTarget'
        );
        """
    )
    db.commit()
    db.close()
    
    build_info_path = target / "out" / "build-info" / "fixture.json"
    build_info_path.parent.mkdir(parents=True)
    # Use the real fixture build-info
    build_info_source = Path(__file__).resolve().parents[1] / "fixtures" / "build-info.json"
    build_info_path.write_text(build_info_source.read_text())
    
    print(f"Created test repo at {target}")
    print(f"Codegraph db at {codegraph_path}")
    print(f"Build info at {build_info_path}")
    
    # Test the ForgeCodeGraph creation
    app = ForgeCodeGraph(target)
    print(f"ForgeCodeGraph created")
    
    # Test init
    result = app.init()
    print(f"Init result: {result}")
    
    # Test ingest
    print("Calling ingest...")
    try:
        result = app.ingest(codegraph_path, [build_info_path])
        print(f"SUCCESS: ingest result: {result}")
    except Exception as e:
        print(f"ERROR in ingest: {e}")
        import traceback
        traceback.print_exc()
        
    # Check what's in the database
    graph = SecurityGraph(app.db_path)
    print("\nDatabase state after ingest:")
    cursor = graph._db().execute("SELECT COUNT(*) FROM compilation_units")
    compilation_units_count = cursor.fetchone()[0]
    print(f"  Compilation units: {compilation_units_count}")
    
    cursor = graph._db().execute("SELECT COUNT(*) FROM security_nodes WHERE category='function_selector'")
    function_selector_count = cursor.fetchone()[0]
    print(f"  Function selector security nodes: {function_selector_count}")
    
    if function_selector_count > 0:
        cursor = graph._db().execute(
            """
            SELECT name, metadata_json, compilation_unit_id
            FROM security_nodes
            WHERE category='function_selector' AND name='0x55241077'
            """
        )
        row = cursor.fetchone()
        print(f"  ABI function selector row: {row}")
        if row:
            print(f"    Name: {row[0]}")
            print(f"    Metadata: {row[1]}")
            print(f"    Compilation unit ID: {row[2]}")
    else:
        print("  No function selector security nodes found")
