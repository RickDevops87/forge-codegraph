#!/usr/bin/env python3
"""Read-only menu data and detail rendering for the Forge graph explorer."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from urllib.parse import quote


def connect(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise SystemExit(f"graph database not found: {path}")
    encoded = quote(str(path.resolve()), safe="/:")
    db = sqlite3.connect(f"file:{encoded}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA query_only=ON")
    return db


def location(file_path: object, line: object) -> str:
    return f"{file_path or '?'}:{line or '?'}"


def compact_json(raw: object, limit: int = 130) -> str:
    try:
        value = json.loads(str(raw))
        text = json.dumps(value, sort_keys=True, separators=(",", ":"))
    except (json.JSONDecodeError, TypeError):
        text = str(raw)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def contracts(db: sqlite3.Connection, snapshot: str, scope: str) -> None:
    rows = db.execute(
        """SELECT id,name,file_path,line
        FROM security_nodes
        WHERE snapshot_id=? AND scope_id=? AND in_scope=1 AND category='contract'
        ORDER BY file_path,line,name LIMIT 300""",
        (snapshot, scope),
    )
    for row in rows:
        print(f"󰡱\t{row['name']}\t{location(row['file_path'], row['line'])} · {row['id']}")


def functions(db: sqlite3.Connection, snapshot: str, scope: str, contract_id: str) -> None:
    contract = db.execute(
        """SELECT name,file_path,stable_key FROM security_nodes
        WHERE id=? AND category='contract'""",
        (contract_id,),
    ).fetchone()
    if contract is None:
        raise SystemExit("contract is outside the current graph")
    prefix = str(contract["stable_key"]).rsplit(":contract:", 1)[0] + ":function:"
    rows = db.execute(
        """SELECT id,name,file_path,line,stable_key,metadata_json
        FROM security_nodes
        WHERE snapshot_id=? AND scope_id=? AND in_scope=1
          AND category='function' AND file_path=?
        ORDER BY line,name LIMIT 500""",
        (snapshot, scope, contract["file_path"]),
    )
    for row in rows:
        if not str(row["stable_key"]).startswith(prefix):
            continue
        try:
            metadata = json.loads(row["metadata_json"])
        except json.JSONDecodeError:
            metadata = {}
        visibility = metadata.get("visibility", "?")
        mutability = metadata.get("mutability", metadata.get("state_mutability", "?"))
        print(
            "󰊕\t"
            f"{row['name']} · {visibility} · {mutability}\t"
            f"{location(row['file_path'], row['line'])} · {row['id']}"
        )


def relationships(db: sqlite3.Connection, snapshot: str, scope: str, node_id: str) -> None:
    rows = db.execute(
        """SELECT e.id,e.source_node_id,e.target_node_id,e.relationship,
                  e.file_path,e.line,e.confidence,e.validation_status,
                  e.derivation_kind,source.name AS source_name,target.name AS target_name
        FROM security_edges AS e
        JOIN security_nodes AS source ON source.id=e.source_node_id
        LEFT JOIN security_nodes AS target ON target.id=e.target_node_id
        WHERE e.snapshot_id=? AND e.scope_id=? AND e.in_scope=1
          AND (e.source_node_id=? OR e.target_node_id=?)
        ORDER BY e.line,e.relationship,e.id LIMIT 500""",
        (snapshot, scope, node_id, node_id),
    )
    for row in rows:
        outgoing = row["source_node_id"] == node_id
        direction = "→" if outgoing else "←"
        other = (row["target_name"] if outgoing else row["source_name"]) or "unresolved target"
        label = f"{direction} {row['relationship']} · {other}"
        status = f"{row['confidence']}/{row['validation_status']}"
        detail = (
            f"{location(row['file_path'], row['line'])} · {status} · "
            f"{row['derivation_kind']} · {row['id']}"
        )
        print(f"󰘧\t{label}\t{detail}")


def evidence(db: sqlite3.Connection, edge_id: str) -> None:
    rows = db.execute(
        """SELECT id,source,file_path,line,column_no,detail_json
        FROM evidence WHERE edge_id=?
        ORDER BY line,column_no,id LIMIT 200""",
        (edge_id,),
    )
    for row in rows:
        label = f"{row['source']} · {location(row['file_path'], row['line'])}"
        detail = f"{compact_json(row['detail_json'])} · {row['id']}"
        print(f"󰙨\t{label}\t{detail}")


def edge_view(db: sqlite3.Connection, edge_id: str) -> None:
    edge = db.execute(
        """SELECT e.*,source.name AS source_name,target.name AS target_name
        FROM security_edges AS e
        JOIN security_nodes AS source ON source.id=e.source_node_id
        LEFT JOIN security_nodes AS target ON target.id=e.target_node_id
        WHERE e.id=?""",
        (edge_id,),
    ).fetchone()
    if edge is None:
        raise SystemExit("edge not found")
    print(f"relationship:      {edge['relationship']}")
    print(f"source:            {edge['source_name']} ({edge['source_node_id']})")
    print(f"target:            {edge['target_name'] or 'unresolved'}")
    print(f"location:          {location(edge['file_path'], edge['line'])}")
    print(f"evidence_source:   {edge['evidence_source']}")
    print(f"confidence:        {edge['confidence']}")
    print(f"validation:        {edge['validation_status']}")
    print(f"derivation:        {edge['derivation_kind']}")
    print(f"analysis_run:      {edge['analysis_run_id']}")
    print(f"edge_id:           {edge['id']}")
    print("metadata:")
    try:
        metadata = json.loads(edge["metadata_json"])
        print(json.dumps(metadata, indent=2, sort_keys=True))
    except json.JSONDecodeError:
        print(edge["metadata_json"])


def evidence_view(db: sqlite3.Connection, evidence_id: str) -> None:
    row = db.execute(
        """SELECT ev.*,e.relationship,e.source_node_id,e.target_node_id
        FROM evidence AS ev JOIN security_edges AS e ON e.id=ev.edge_id
        WHERE ev.id=?""",
        (evidence_id,),
    ).fetchone()
    if row is None:
        raise SystemExit("evidence not found")
    print(f"source:       {row['source']}")
    print(f"location:     {location(row['file_path'], row['line'])}")
    print(f"column:       {row['column_no']}")
    print(f"artifact:     {row['artifact_hash']}")
    print(f"edge:         {row['edge_id']} ({row['relationship']})")
    print(f"evidence_id:  {row['id']}")
    print("detail:")
    try:
        detail = json.loads(row["detail_json"])
        print(json.dumps(detail, indent=2, sort_keys=True))
    except json.JSONDecodeError:
        print(row["detail_json"])


def source_location(db: sqlite3.Connection, kind: str, identifier: str) -> None:
    if kind == "edge":
        row = db.execute(
            "SELECT file_path,line FROM security_edges WHERE id=?", (identifier,)
        ).fetchone()
    else:
        row = db.execute("SELECT file_path,line FROM evidence WHERE id=?", (identifier,)).fetchone()
    if row is None:
        raise SystemExit(f"{kind} not found")
    print(f"{row['file_path']}\t{row['line'] or 1}")


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser()
    result.add_argument("--db", type=Path, required=True)
    sub = result.add_subparsers(dest="command", required=True)

    for name in ("contracts", "functions", "relationships"):
        command = sub.add_parser(name)
        command.add_argument("--snapshot", required=True)
        command.add_argument("--scope", required=True)
    sub.choices["functions"].add_argument("--contract-id", required=True)
    sub.choices["relationships"].add_argument("--node-id", required=True)

    command = sub.add_parser("evidence")
    command.add_argument("--edge-id", required=True)
    command = sub.add_parser("edge-view")
    command.add_argument("--edge-id", required=True)
    command = sub.add_parser("evidence-view")
    command.add_argument("--evidence-id", required=True)
    command = sub.add_parser("source-location")
    command.add_argument("--kind", choices=("edge", "evidence"), required=True)
    command.add_argument("--id", required=True)
    return result


def main() -> int:
    args = parser().parse_args()
    with connect(args.db) as db:
        if args.command == "contracts":
            contracts(db, args.snapshot, args.scope)
        elif args.command == "functions":
            functions(db, args.snapshot, args.scope, args.contract_id)
        elif args.command == "relationships":
            relationships(db, args.snapshot, args.scope, args.node_id)
        elif args.command == "evidence":
            evidence(db, args.edge_id)
        elif args.command == "edge-view":
            edge_view(db, args.edge_id)
        elif args.command == "evidence-view":
            evidence_view(db, args.evidence_id)
        elif args.command == "source-location":
            source_location(db, args.kind, args.id)
        else:
            raise AssertionError("unsupported explorer command")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
