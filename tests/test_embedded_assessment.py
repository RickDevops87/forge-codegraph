from __future__ import annotations

import json
from pathlib import Path

import pytest

from forge_codegraph.embedded_assessment import VULNERABILITY_PATTERNS, run_embedded_assessment
from forge_codegraph.semantic import (
    DeterministicEmbeddingProvider,
    EmbeddingBatch,
    EmbeddingModelIdentity,
)


def test_embedded_assessment_scans_source_and_gaps_and_flags_missed(tmp_path: Path) -> None:
    src = tmp_path / "protocol"
    ws = tmp_path / "ws"
    (src / "src").mkdir(parents=True)
    ws.mkdir()

    (src / "src" / "Vault.sol").write_text(
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity 0.8.20;\n"
        "contract Vault {\n"
        "    function flashLoan(uint256 amount) external {\n"
        "        // deposit mint shares during flashLoan callback repay balance check\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (src / "src" / "Pool.sol").write_text(
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity 0.8.20;\n"
        "contract Pool {\n"
        "    function getPrice() external view returns (uint256) {\n"
        "        // getReserves spot price balance ratio swap pool manipulation\n"
        "        return 1;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    stage2_dir = ws / ".forge-codegraph" / "reports"
    stage2_dir.mkdir(parents=True)
    (stage2_dir / "codegraph-findings-and-gaps.json").write_text(
        json.dumps(
            {
                "findings": [{"file_path": "src/Vault.sol", "line": 4}],
                "coverage_gaps": [
                    {
                        "category": "oracle",
                        "file_path": "src/Pool.sol",
                        "line": 5,
                        "detail": "getReserves spot price oracle manipulation risk",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    summary = run_embedded_assessment(
        src,
        ws,
        model="embeddinggemma",
        provider=DeterministicEmbeddingProvider(dimension=64),
        top_k=10,
    )
    assert summary["source_chunks_scanned"] == 2
    assert summary["coverage_gaps_scanned"] == 1
    assert summary["hotspot_count"] == 3
    assert summary["missed_by_codegraph_count"] == 2
    assert summary["is_live_embedding"] is False
    assert summary["requested_model"] == "embeddinggemma"
    assert summary["resolved_model"] == "deterministic-v1"
    assert summary["model_digest"] == "deterministic-v1"
    assert summary["chunks_embedded_count"] == 13
    assert summary["model"]["requested_model"] == "embeddinggemma"  # type: ignore[index]

    data = json.loads(Path(str(summary["json_path"])).read_text(encoding="utf-8"))
    assert len(data["hotspots"]) == 3
    flagged_flags = {
        (h["file_path"], h["kind"]): h["already_flagged_by_codegraph"] for h in data["hotspots"]
    }
    assert flagged_flags[("src/Vault.sol", "source")] is True
    assert flagged_flags[("src/Pool.sol", "source")] is False
    assert flagged_flags[("src/Pool.sol", "coverage_gap")] is False

    md = Path(str(summary["markdown_path"])).read_text(encoding="utf-8")
    assert "Stage 3 Embedded Model Assessment" in md
    assert "no (review)" in md
    assert len(VULNERABILITY_PATTERNS) == 10


def test_embedded_assessment_rejects_invalid_params(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="top_k"):
        run_embedded_assessment(tmp_path, tmp_path, top_k=0)
    with pytest.raises(ValueError, match="embedding model"):
        run_embedded_assessment(
            tmp_path,
            tmp_path,
            model="   ",
            provider=DeterministicEmbeddingProvider(),
        )
    with pytest.raises(FileNotFoundError, match="source directory"):
        run_embedded_assessment(
            tmp_path / "missing",
            tmp_path,
            provider=DeterministicEmbeddingProvider(),
        )


def test_embedded_assessment_accepts_custom_model_and_records_live_digest(tmp_path: Path) -> None:
    src = tmp_path / "protocol"
    ws = tmp_path / "ws"
    (src / "src").mkdir(parents=True)
    ws.mkdir()
    (src / "src" / "Token.sol").write_text(
        "pragma solidity 0.8.20;\ncontract Token { function transfer() external {} }\n",
        encoding="utf-8",
    )

    custom_det = run_embedded_assessment(
        src,
        ws,
        model="nomic-embed-text",
        provider=DeterministicEmbeddingProvider(dimension=16),
    )
    assert custom_det["requested_model"] == "nomic-embed-text"
    assert custom_det["is_live_embedding"] is False
    assert custom_det["chunks_embedded_count"] == 11
    md_det = Path(str(custom_det["markdown_path"])).read_text(encoding="utf-8")
    assert "Non-live deterministic embedding provider" in md_det

    class _FakeLiveOllamaProvider:
        def embed(self, texts: tuple[str, ...], requested_model: str) -> EmbeddingBatch:
            identity = EmbeddingModelIdentity(
                provider="ollama",
                requested_model=requested_model,
                resolved_model="sha256:abc123",
                dimension=2,
                normalization="l2-unit-v1",
            )
            return EmbeddingBatch(model=identity, vectors=tuple((1.0, 0.0) for _ in texts))

    live = run_embedded_assessment(
        src,
        ws,
        model="custom-org/embed-v2",
        provider=_FakeLiveOllamaProvider(),
    )
    assert live["requested_model"] == "custom-org/embed-v2"
    assert live["resolved_model"] == "sha256:abc123"
    assert live["model_digest"] == "sha256:abc123"
    assert live["is_live_embedding"] is True
    assert live["chunks_embedded_count"] == 11
    md_live = Path(str(live["markdown_path"])).read_text(encoding="utf-8")
    assert "sha256:abc123" in md_live
    assert "Non-live deterministic" not in md_live


def test_embedded_assessment_deduplicates_identical_coverage_gaps(tmp_path: Path) -> None:
    src = tmp_path / "protocol"
    ws = tmp_path / "ws"
    (src / "src").mkdir(parents=True)
    ws.mkdir()
    (src / "src" / "Vault.sol").write_text(
        "pragma solidity 0.8.20;\ncontract Vault { function deposit() external {} }\n",
        encoding="utf-8",
    )
    reports = ws / ".forge-codegraph" / "reports"
    reports.mkdir(parents=True)
    gaps = [
        {
            "category": "unresolved-security-edge",
            "file_path": "src/Vault.sol",
            "line": 10 + i,
            "detail": "external_call target: assetToken",
        }
        for i in range(20)
    ]
    (reports / "codegraph-findings-and-gaps.json").write_text(
        json.dumps({"findings": [], "coverage_gaps": gaps}),
        encoding="utf-8",
    )

    summary = run_embedded_assessment(
        src,
        ws,
        model="embeddinggemma",
        provider=DeterministicEmbeddingProvider(dimension=16),
        top_k=5,
    )
    assert summary["coverage_gaps_scanned"] == 20
    assert summary["source_chunks_scanned"] == 1
    assert summary["hotspot_count"] == 2
    assert summary["chunks_embedded_count"] == 12  # 10 patterns + 1 source + 1 unique gap

    data = json.loads(Path(str(summary["json_path"])).read_text(encoding="utf-8"))
    gap_hotspot = next(h for h in data["hotspots"] if h["kind"] == "coverage_gap")
    assert gap_hotspot["occurrence_count"] == 20
    assert len(gap_hotspot["locations"]) == 10
