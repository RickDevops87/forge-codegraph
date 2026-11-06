from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
sys.path.insert(0, str(SOURCE_ROOT))
existing_pythonpath = os.environ.get("PYTHONPATH")
os.environ["PYTHONPATH"] = (
    str(SOURCE_ROOT)
    if not existing_pythonpath
    else f"{SOURCE_ROOT}{os.pathsep}{existing_pythonpath}"
)


@pytest.fixture
def target(tmp_path: Path) -> Path:
    root = tmp_path / "target"
    root.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "fixture@example.invalid"], cwd=root, check=True)
    subprocess.run(["git", "config", "user.name", "Fixture"], cwd=root, check=True)
    (root / "src").mkdir()
    source = Path(__file__).parent / "fixtures" / "Fixture.sol"
    (root / "src" / "Fixture.sol").write_text(source.read_text())
    (root / ".gitignore").write_text(".codegraph/\n.forge-codegraph/\nout/\n")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-m", "fixture"], cwd=root, check=True, capture_output=True)
    return root


@pytest.fixture
def codegraph_db(target: Path) -> Path:
    path = target / ".codegraph" / "codegraph.db"
    path.parent.mkdir()
    db = sqlite3.connect(path)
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
    return path


@pytest.fixture
def build_info(target: Path) -> Path:
    source_path = Path(__file__).parent / "fixtures" / "build-info.json"
    destination = target / "out" / "build-info" / "fixture.json"
    destination.parent.mkdir(parents=True)
    raw: dict[str, Any] = json.loads(source_path.read_text())
    raw["output"]["sources"]["src/Fixture.sol"]["ast"]["absolutePath"] = "src/Fixture.sol"
    raw["output"]["contracts"]["src/Fixture.sol"]["Fixture"]["evm"] = {
        "methodIdentifiers": {
            "callRemote(bytes)": "b0320b45",
            "deposit()": "d0e30db0",
            "getValue()": "20965255",
            "setValue(uint256)": "55241077",
        }
    }
    destination.write_text(json.dumps(raw, sort_keys=True))
    return destination
