import { useState } from "react";
import { runEmbeddedAssess } from "../api";
import type { AuditConfig, EmbeddedAssessmentReport } from "../types";

interface Props {
  config: AuditConfig;
  report: EmbeddedAssessmentReport | null;
  previewMode: boolean;
  onConfigChange: (patch: Partial<AuditConfig>) => void;
  onRefresh: () => Promise<void>;
  onError: (message: string) => void;
}

export function Stage3Embedded({
  config,
  report,
  previewMode,
  onConfigChange,
  onRefresh,
  onError,
}: Props) {
  const [busy, setBusy] = useState(false);

  async function handleRun() {
    setBusy(true);
    try {
      await runEmbeddedAssess(config);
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
          <h2>Stage 3 — Embedded Model Assessment (Mandatory)</h2>
          <p className="muted">
            Scans in-scope Solidity source and deduplicated Stage 2 coverage gaps using your chosen
            local Ollama embedding model (<code>embeddinggemma</code> is the tested default). Zero
            silent fallback to mock/regex scoring.
          </p>
        </div>
        {report && (
          <span
            className={`badge ${report.model.is_live_embedding ? "badge-ok" : "badge-bad"}`}
          >
            {report.model.is_live_embedding ? "Live Verified" : "Non-Live Warning"}
          </span>
        )}
      </div>

      <div className="config-grid">
        <div className="field">
          <label htmlFor="s3-model">Embedding Model ID (Customer-Selectable)</label>
          <input
            id="s3-model"
            value={config.embeddingModel}
            onChange={(e) => onConfigChange({ embeddingModel: e.target.value })}
            placeholder="embeddinggemma"
          />
        </div>
        <div className="field">
          <label htmlFor="s3-endpoint">Local Ollama Endpoint</label>
          <input
            id="s3-endpoint"
            value={config.ollamaEndpoint}
            onChange={(e) => onConfigChange({ ollamaEndpoint: e.target.value })}
            placeholder="http://127.0.0.1:11434"
          />
        </div>
      </div>

      <div className="row-actions">
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy || previewMode || !config.sourceDir || !config.workspaceDir}
          onClick={() => void handleRun()}
        >
          {busy ? "Running Embeddings…" : "Instruct Embedded Model to Proceed"}
        </button>
      </div>

      {report && (
        <>
          {!report.model.is_live_embedding && (
            <div className="callout callout-bad">
              Non-live deterministic embedding provider recorded. Do not treat this receipt as a
              completed Stage 3 assessment.
            </div>
          )}
          <div className="metrics-grid">
            <div className="metric">
              <div className="k">Model</div>
              <div className="v" style={{ fontSize: 14 }}>
                {report.model.requested_model}
              </div>
            </div>
            <div className="metric">
              <div className="k">Dimension</div>
              <div className="v">{report.model.dimension}</div>
            </div>
            <div className="metric">
              <div className="k">Embeddings Computed</div>
              <div className="v">{report.summary.chunks_embedded_count}</div>
            </div>
            <div className="metric">
              <div className="k">Missed by CodeGraph</div>
              <div className="v">{report.summary.missed_by_codegraph_count}</div>
            </div>
          </div>

          <pre>
            {`provider: ${report.model.provider}\nis_live_embedding: ${String(report.model.is_live_embedding)}\nmodel_digest: ${report.model.model_digest}\nsource_chunks_scanned: ${report.summary.source_chunks_scanned} | coverage_gaps_scanned: ${report.summary.coverage_gaps_scanned}`}
          </pre>

          <h3>Top Missed-Risk Hotspots</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Rank</th>
                  <th>Score</th>
                  <th>CodeGraph?</th>
                  <th>Pattern</th>
                  <th>Location</th>
                  <th>Kind</th>
                  <th>Hits</th>
                </tr>
              </thead>
              <tbody>
                {report.hotspots.map((item, idx) => (
                  <tr key={`${item.file_path}-${item.start_line}-${item.pattern_id}-${idx}`}>
                    <td>{idx + 1}</td>
                    <td>
                      <code>{item.score.toFixed(4)}</code>
                    </td>
                    <td>
                      <span
                        className={`badge ${
                          item.already_flagged_by_codegraph ? "badge-muted" : "badge-warn"
                        }`}
                      >
                        {item.already_flagged_by_codegraph ? "yes" : "no (review)"}
                      </span>
                    </td>
                    <td>
                      <code>{item.pattern_id}</code>
                    </td>
                    <td>
                      <code>
                        {item.file_path}:{item.start_line}-{item.end_line}
                      </code>
                    </td>
                    <td>
                      <code>{item.kind}</code>
                    </td>
                    <td>{item.occurrence_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
