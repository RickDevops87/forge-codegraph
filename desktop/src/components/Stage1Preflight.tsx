import { useState } from "react";
import { runPreflight } from "../api";
import type { AuditConfig, PreflightReceipt } from "../types";

interface Props {
  config: AuditConfig;
  receipt: PreflightReceipt | null;
  previewMode: boolean;
  onConfigChange: (patch: Partial<AuditConfig>) => void;
  onRefresh: () => Promise<void>;
  onError: (message: string) => void;
}

export function Stage1Preflight({
  config,
  receipt,
  previewMode,
  onConfigChange,
  onRefresh,
  onError,
}: Props) {
  const [busy, setBusy] = useState(false);

  async function handleRun() {
    setBusy(true);
    try {
      await runPreflight(config);
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <div className="row-actions" style={{ justifyContent: "space-between" }}>
        <div>
          <h2>Stage 1 — Build, Compile &amp; Test Gate (Mandatory)</h2>
          <p className="muted">
            Never audit dead or unbuilt code. Auto-detects Foundry (<code>foundry.toml</code>) or
            Hardhat (<code>hardhat.config.*</code>), compiles contracts, runs the target&apos;s
            existing test suite, and seals a SHA-256 receipt to the exact commit.
          </p>
        </div>
        <span
          className={`badge ${
            receipt?.status === "passed" ? "badge-ok" : receipt ? "badge-bad" : "badge-muted"
          }`}
        >
          {receipt?.status ?? "Not Run"}
        </span>
      </div>

      <div className="row-actions">
        <div className="field" style={{ minWidth: 180 }}>
          <label htmlFor="s1-toolchain">Toolchain</label>
          <select
            id="s1-toolchain"
            value={config.toolchain}
            onChange={(e) =>
              onConfigChange({
                toolchain: e.target.value as AuditConfig["toolchain"],
              })
            }
          >
            <option value="auto">Auto-detect (Foundry / Hardhat)</option>
            <option value="foundry">Foundry</option>
            <option value="hardhat">Hardhat</option>
          </select>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy || previewMode || !config.sourceDir || !config.workspaceDir}
          onClick={() => void handleRun()}
          style={{ alignSelf: "flex-end" }}
        >
          {busy ? "Running Build & Test…" : "Run Build & Test (Stage 1)"}
        </button>
      </div>

      {receipt && (
        <>
          {receipt.dirty && (
            <div className="callout callout-warn">
              Dirty Git worktree detected — results are not reproducible from commit SHA alone.
            </div>
          )}
          <div className="metrics-grid">
            <div className="metric">
              <div className="k">Toolchain</div>
              <div className="v">{receipt.toolchain}</div>
            </div>
            <div className="metric">
              <div className="k">Build Exit</div>
              <div className="v">{receipt.build_exit_code ?? "-"}</div>
            </div>
            <div className="metric">
              <div className="k">Test Exit</div>
              <div className="v">{receipt.test_exit_code ?? "-"}</div>
            </div>
            <div className="metric">
              <div className="k">Commit</div>
              <div className="v">{receipt.commit_hash ? receipt.commit_hash.slice(0, 10) : "n/a"}</div>
            </div>
          </div>
          <pre>
            {`version: ${receipt.toolchain_version}\nverified_at_utc: ${receipt.verified_at_utc}\nreceipt_sha256: ${receipt.receipt_sha256}`}
          </pre>
        </>
      )}
    </div>
  );
}
