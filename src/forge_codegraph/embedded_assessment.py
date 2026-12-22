"""Stage 3 mandatory embedded-model hotspot assessment across code and coverage gaps."""

from __future__ import annotations

import datetime
import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from forge_codegraph.semantic import (
    EmbeddingProvider,
    OllamaEmbeddingProvider,
    SemanticRetrievalError,
)

DEFAULT_EMBEDDING_MODEL = "embeddinggemma"

EXCLUDED_PARTS = {
    ".git",
    ".forge-codegraph",
    ".codegraph",
    "node_modules",
    "lib",
    "out",
    "cache",
    "test",
    "tests",
    "__pycache__",
}


@dataclass(frozen=True)
class VulnerabilityPattern:
    pattern_id: str
    title: str
    category: str
    description: str


VULNERABILITY_PATTERNS: tuple[VulnerabilityPattern, ...] = (
    VulnerabilityPattern(
        "flash-loan-deposit-repayment",
        "Flash-loan deposit-as-repayment accounting",
        "value",
        "deposit mint shares during flashLoan callback repay balance check inflate redeemable",
    ),
    VulnerabilityPattern(
        "upgrade-storage-collision",
        "UUPS / proxy upgrade storage collision",
        "upgrade",
        "UUPSUpgradeable upgradeTo initialize reordered state variables storage slot collision",
    ),
    VulnerabilityPattern(
        "spot-price-oracle",
        "Spot-price AMM oracle manipulation",
        "oracle",
        "getReserves spot price balance ratio swap pool manipulation calculate fee rate",
    ),
    VulnerabilityPattern(
        "reentrancy-cei",
        "Reentrancy / checks-effects-interactions violation",
        "order",
        "external call call value transfer before state balance update nonReentrant callback",
    ),
    VulnerabilityPattern(
        "access-control-replay",
        "Missing access control or signature replay",
        "access",
        "ecrecover signature nonce chainId onlyOwner external admin withdraw approve",
    ),
    VulnerabilityPattern(
        "share-inflation",
        "First-depositor share inflation / rounding",
        "value",
        "totalSupply totalAssets convertToShares mint previewDeposit rounding division zero",
    ),
    VulnerabilityPattern(
        "fee-decimal-drift",
        "Fee compounding or cross-decimal accounting drift",
        "value",
        "exchangeRate feePrecision decimals fee scaling updateExchangeRate compounding deficit",
    ),
    VulnerabilityPattern(
        "arbitrary-external-call",
        "Arbitrary external call trust boundary",
        "boundary",
        "delegatecall staticcall low-level call target calldata arbitrary sender trust boundary",
    ),
    VulnerabilityPattern(
        "unbounded-loop-dos",
        "Unbounded loop gas exhaustion / DoS",
        "order",
        "for loop array length push unbounded iteration gas limit revert withdraw batch",
    ),
    VulnerabilityPattern(
        "weird-erc20-assumptions",
        "Weird or fee-on-transfer ERC-20 assumptions",
        "token",
        "transferFrom balanceOf delta fee-on-transfer rebasing return value safeTransfer",
    ),
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def _cosine_similarity(a: tuple[float, ...], b: tuple[float, ...]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


def _discover_solidity_files(source: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(source.rglob("*.sol")):
        rel = path.relative_to(source)
        if any(part in EXCLUDED_PARTS for part in rel.parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def _chunk_file(
    path: Path,
    source_root: Path,
    *,
    max_chars: int,
    overlap: int,
) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    rel = path.relative_to(source_root).as_posix()
    chunks: list[dict[str, Any]] = []
    step = max(1, max_chars - overlap)
    total = len(text)
    if total == 0:
        return chunks
    start = 0
    while start < total:
        end = min(total, start + max_chars)
        snippet = text[start:end]
        start_line = text.count("\n", 0, start) + 1
        end_line = text.count("\n", 0, end) + 1
        chunks.append(
            {
                "kind": "source",
                "file_path": rel,
                "start_line": start_line,
                "end_line": end_line,
                "content": snippet,
            }
        )
        if end >= total:
            break
        start += step
    return chunks


def _load_stage2_report(workspace: Path) -> dict[str, Any]:
    path = workspace.resolve() / ".forge-codegraph" / "reports" / "codegraph-findings-and-gaps.json"
    if not path.is_file():
        return {"findings": [], "coverage_gaps": []}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {"findings": [], "coverage_gaps": []}
    except (OSError, json.JSONDecodeError):
        return {"findings": [], "coverage_gaps": []}


def _flagged_locations(stage2_report: dict[str, Any]) -> list[tuple[str, int]]:
    pairs: list[tuple[str, int]] = []
    for finding in stage2_report.get("findings", []):
        if not isinstance(finding, dict):
            continue
        fp = finding.get("file_path")
        line = finding.get("line")
        if isinstance(fp, str) and isinstance(line, int):
            pairs.append((fp.replace("\\", "/"), line))
    return pairs


def _is_flagged(
    file_path: str,
    start_line: int,
    end_line: int,
    flagged: list[tuple[str, int]],
) -> bool:
    norm = file_path.replace("\\", "/")
    return any(fp == norm and start_line <= line <= end_line for fp, line in flagged)


def _render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    model = report["model"]
    lines = [
        "# Forge CodeGraph — Stage 3 Embedded Model Assessment",
        "",
        f"- **Generated (UTC):** {report['generated_at_utc']}",
        f"- **Embedding model:** `{model['requested_model']}` "
        f"(resolved=`{model['resolved_model']}`, provider=`{model['provider']}`, "
        f"live=`{model['is_live_embedding']}`, dim=`{model['dimension']}`)",
        f"- **Embeddings computed:** {summary['chunks_embedded_count']} "
        f"({summary['pattern_count']} patterns + "
        f"{summary['source_chunks_scanned']} source + "
        f"{summary['coverage_gaps_scanned']} coverage gaps)",
        f"- **Top hotspots:** {summary['hotspot_count']} "
        f"({summary['missed_by_codegraph_count']} not yet flagged by Stage 2 static detectors)",
    ]
    if not model["is_live_embedding"]:
        lines.append(
            "- **Warning:** Non-live deterministic embedding provider used; "
            "do not treat as a live Stage 3 assessment."
        )
    lines.extend(
        [
            "",
            "## Top Risk Hotspots",
            "",
            "| Rank | Score | Flagged by CodeGraph? | Pattern | Location | Kind | Hits |",
            "| ---: | ---: | :--- | :--- | :--- | :--- | ---: |",
        ]
    )
    for rank, item in enumerate(report["hotspots"], 1):
        flag = "yes" if item["already_flagged_by_codegraph"] else "**no (review)**"
        loc = f"{item['file_path']}:{item['start_line']}-{item['end_line']}"
        hits = int(item.get("occurrence_count", 1))
        lines.append(
            f"| {rank} | {item['score']:.4f} | {flag} | `{item['pattern_id']}` | "
            f"`{loc}` | `{item['kind']}` | {hits} |"
        )
    lines.extend(
        [
            "",
            "_Note: Similarity scores are investigative prioritization evidence only, "
            "not confirmed vulnerabilities._",
            "",
        ]
    )
    return "\n".join(lines)


def run_embedded_assessment(
    source: Path,
    workspace: Path,
    *,
    model: str = DEFAULT_EMBEDDING_MODEL,
    ollama_endpoint: str = "http://127.0.0.1:11434",
    provider: EmbeddingProvider | None = None,
    top_k: int = 15,
    max_chars: int = 1200,
    overlap: int = 200,
) -> dict[str, object]:
    """Run Stage 3 embedded-model hotspot scan over source files and Stage 2 gaps."""
    if not model.strip():
        raise ValueError("embedding model must be non-blank")
    if top_k < 1 or top_k > 200:
        raise ValueError("top_k must be between 1 and 200")
    if max_chars < 64 or overlap < 0 or overlap >= max_chars:
        raise ValueError("invalid chunk sizing parameters")

    src = source.resolve()
    ws = workspace.resolve()
    if not src.is_dir():
        raise FileNotFoundError(f"source directory does not exist: {src}")

    # Never fall back silently to DeterministicEmbeddingProvider or keyword matching.
    emb_provider = (
        provider if provider is not None else OllamaEmbeddingProvider(endpoint=ollama_endpoint)
    )
    stage2 = _load_stage2_report(ws)
    flagged = _flagged_locations(stage2)

    items: list[dict[str, Any]] = []
    sol_files = _discover_solidity_files(src)
    for sol_file in sol_files:
        items.extend(_chunk_file(sol_file, src, max_chars=max_chars, overlap=overlap))
    source_chunk_count = len(items)

    gap_count = 0
    unique_gaps: dict[str, dict[str, Any]] = {}
    for gap in stage2.get("coverage_gaps", []):
        if not isinstance(gap, dict):
            continue
        fp = str(gap.get("file_path") or "unknown")
        line = int(gap["line"]) if isinstance(gap.get("line"), int) else 1
        detail = str(gap.get("detail") or "")
        cat = str(gap.get("category") or "gap")
        content = f"{cat}: {detail}"
        gap_count += 1
        loc_label = f"{fp}:{line}"
        existing = unique_gaps.get(content)
        if existing is None:
            unique_gaps[content] = {
                "kind": "coverage_gap",
                "file_path": fp,
                "start_line": line,
                "end_line": line,
                "content": content,
                "occurrence_count": 1,
                "locations": [loc_label],
                "_all_flagged": _is_flagged(fp, line, line, flagged),
            }
        else:
            existing["occurrence_count"] = int(existing["occurrence_count"]) + 1
            if len(existing["locations"]) < 10 and loc_label not in existing["locations"]:
                existing["locations"].append(loc_label)
            existing["_all_flagged"] = bool(existing["_all_flagged"]) and _is_flagged(
                fp, line, line, flagged
            )
    items.extend(unique_gaps.values())

    pattern_texts = tuple(f"{p.title} {p.category} {p.description}" for p in VULNERABILITY_PATTERNS)
    pattern_batch = emb_provider.embed(pattern_texts, requested_model=model)
    chunks_embedded_count = len(pattern_batch.vectors)

    hotspots: list[dict[str, Any]] = []
    if items:
        item_texts = tuple(item["content"] for item in items)
        item_batch = emb_provider.embed(item_texts, requested_model=model)
        if item_batch.model != pattern_batch.model:
            raise SemanticRetrievalError(
                "embedding model identity changed during Stage 3 assessment"
            )
        chunks_embedded_count += len(item_batch.vectors)
        scored: list[dict[str, Any]] = []
        for item, vec in zip(items, item_batch.vectors, strict=True):
            best_score = -1.0
            best_pattern = VULNERABILITY_PATTERNS[0]
            for pattern, pvec in zip(VULNERABILITY_PATTERNS, pattern_batch.vectors, strict=True):
                sim = _cosine_similarity(vec, pvec)
                if sim > best_score:
                    best_score = sim
                    best_pattern = pattern
            already = (
                bool(item["_all_flagged"])
                if "_all_flagged" in item
                else _is_flagged(
                    str(item["file_path"]),
                    int(item["start_line"]),
                    int(item["end_line"]),
                    flagged,
                )
            )
            entry: dict[str, Any] = {
                "kind": item["kind"],
                "file_path": item["file_path"],
                "start_line": item["start_line"],
                "end_line": item["end_line"],
                "pattern_id": best_pattern.pattern_id,
                "pattern_title": best_pattern.title,
                "pattern_category": best_pattern.category,
                "score": round(best_score, 6),
                "already_flagged_by_codegraph": already,
                "occurrence_count": int(item.get("occurrence_count", 1)),
                "snippet_preview": str(item["content"]).replace("\n", " ")[:240],
            }
            if "locations" in item:
                entry["locations"] = list(item["locations"])
            scored.append(entry)
        scored.sort(
            key=lambda row: (row["score"], not row["already_flagged_by_codegraph"]),
            reverse=True,
        )
        hotspots = scored[:top_k]

    missed_count = sum(1 for row in hotspots if not row["already_flagged_by_codegraph"])
    is_live_embedding = pattern_batch.model.provider != "deterministic"
    model_info: dict[str, object] = {
        "provider": pattern_batch.model.provider,
        "requested_model": pattern_batch.model.requested_model,
        "resolved_model": pattern_batch.model.resolved_model,
        "model_digest": pattern_batch.model.resolved_model,
        "dimension": pattern_batch.model.dimension,
        "normalization": pattern_batch.model.normalization,
        "is_live_embedding": is_live_embedding,
    }
    report: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": _utc_now(),
        "source_root": str(src),
        "workspace": str(ws),
        "model": model_info,
        "summary": {
            "solidity_files_scanned": len(sol_files),
            "source_chunks_scanned": source_chunk_count,
            "coverage_gaps_scanned": gap_count,
            "unique_coverage_gaps_embedded": len(unique_gaps),
            "pattern_count": len(VULNERABILITY_PATTERNS),
            "chunks_embedded_count": chunks_embedded_count,
            "hotspot_count": len(hotspots),
            "missed_by_codegraph_count": missed_count,
        },
        "hotspots": hotspots,
    }

    report_dir = ws / ".forge-codegraph" / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    json_path = report_dir / "embedded-assessment.json"
    md_path = report_dir / "embedded-assessment.md"
    raw = json.dumps(report, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    json_path.write_bytes(raw)
    md_path.write_text(_render_markdown(report), encoding="utf-8")
    return {
        "json_path": str(json_path),
        "markdown_path": str(md_path),
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "model": model_info,
        "is_live_embedding": is_live_embedding,
        "requested_model": pattern_batch.model.requested_model,
        "resolved_model": pattern_batch.model.resolved_model,
        "model_digest": pattern_batch.model.resolved_model,
        "chunks_embedded_count": chunks_embedded_count,
        "hotspot_count": len(hotspots),
        "missed_by_codegraph_count": missed_count,
        "source_chunks_scanned": source_chunk_count,
        "coverage_gaps_scanned": gap_count,
    }
