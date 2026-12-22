import { useState } from "react";
import { runGraphQuery, runStage2CodeGraph } from "../api";
import type { AuditConfig, CodeGraphReport } from "../types";

interface Props {
  config: AuditConfig;
  report: CodeGraphReport | null;
  previewMode: boolean;
  onRefresh: () => Promise<void>;
  onError: (message: string) => void;
}

const QUERY_OPS = [
  "callers",
  "callees",
  "state-access",
  "external-calls",
  "privileged",
  "dependencies",
  "upgrade-paths",
];

export function Stage2CodeGraph({ config, report, previewMode, onRefresh, onError }: Props) {
  const [busy, setBusy] = useState(false);
  const [filterText, setFilterText] = useState("");
  const [queryOp, setQueryOp] = useState("external-calls");
  const [querySubject, setQuerySubject] = useState("");
  const [queryOutput, setQueryOutput] = useState("");

  async function handleRun() {
    setBusy(true);
    try {
      await runStage2CodeGraph(config);
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleQuery(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await runGraphQuery(config, queryOp, querySubject, 2, 25);
      setQueryOutput(JSON.stringify(res, null, 2));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  const needle = filterText.trim().toLowerCase();
  const filteredGaps = (report?.coverage_gaps ?? []).filter((gap) => {
    if (!needle) return true;
    return `${gap.category} ${gap.file_path ?? ""} ${gap.detail}`.toLowerCase().includes(needle);
  });

  const nodeTotal = report
    ? Object.values(report.summary.security_nodes_by_category).reduce((a, b) => a + b, 0)
    : 0;
  const edgeTotal = report
    ? Object.values(report.summary.security_edges_by_relationship).reduce((a, b) => a + b, 0)
    : 0;

  return (
    <div className="card">
      <div className="row-actions" style={{ justifyContent: "space-between" }}>
        <div>
          <h2>Stage 2 — Deterministic CodeGraph &amp; Coverage Gaps</h2>
          <p className="muted">
            Runs <code>fresh-ingest --require-preflight</code>, <code>analyze</code> (with matching{" "}
            <code>--scope-path</code>), and read-only <code>export-report</code>. Zero static
            findings is never proof of safety — review every explicit coverage gap below.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy || previewMode || !config.sourceDir || !config.workspaceDir}
          onClick={() => void handleRun()}
        >
          {busy ? "Building Graph…" : "Run CodeGraph (Stage 2)"}
        </button>
      </div>

      {report && (
        <>
          <div className="metrics-grid">
            <div className="metric">
              <div className="k">Compiler</div>
              <div className="v">{report.analysis_run?.compiler_version ?? "n/a"}</div>
            </div>
            <div className="metric">
              <div className="k">Graph Nodes</div>
              <div className="v">{nodeTotal}</div>
            </div>
            <div className="metric">
              <div className="k">Graph Edges</div>
              <div className="v">{edgeTotal}</div>
            </div>
            <div className="metric">
              <div className="k">Static Findings</div>
              <div className="v">{report.summary.finding_count}</div>
            </div>
            <div className="metric">
              <div className="k">Coverage Gaps</div>
              <div className="v">{report.summary.coverage_gap_count}</div>
            </div>
          </div>

          <h3>Candidate Findings ({report.findings.length})</h3>
          {report.findings.length === 0 ? (
            <div className="callout callout-warn">
              No deterministic static findings recorded. Proceed to Stage 3 (embedded model) and
              inspect the explicit coverage gaps below.
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Title</th>
                    <th>Contract</th>
                    <th>Location</th>
                    <th>Analyzer</th>
                  </tr>
                </thead>
                <tbody>
                  {report.findings.map((f, idx) => (
                    <tr key={f.id ?? `${f.title}-${idx}`}>
                      <td>
                        <span className="badge badge-warn">{f.severity}</span>
                      </td>
                      <td>{f.title}</td>
                      <td>
                        <code>{f.contract_name}</code>
                      </td>
                      <td>
                        <code>
                          {f.file_path ?? "unknown"}:{f.line ?? "?"}
                        </code>
                      </td>
                      <td>
                        <code>{f.analyzer}</code>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="row-actions" style={{ justifyContent: "space-between" }}>
            <h3>Explicit Coverage Gaps ({filteredGaps.length})</h3>
            <input
              aria-label="Filter coverage gaps"
              placeholder="Filter gaps…"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              style={{
                background: "var(--bg)",
                color: "var(--text)",
                border: "1px solid var(--border)",
                borderRadius: 6,
                padding: "6px 10px",
              }}
            />
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Category</th>
                  <th>Location</th>
                  <th>Analyzer</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {filteredGaps.slice(0, 100).map((gap, idx) => (
                  <tr key={gap.id ?? `${gap.category}-${gap.file_path}-${idx}`}>
                    <td>
                      <code>{gap.category}</code>
                    </td>
                    <td>
                      <code>
                        {gap.file_path ?? "-"}:{gap.line ?? "-"}
                      </code>
                    </td>
                    <td>
                      <code>{gap.analyzer ?? "-"}</code>
                    </td>
                    <td>{gap.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      <form className="card" style={{ background: "var(--bg)" }} onSubmit={handleQuery}>
        <h3>Read-Only Graph Explorer Query</h3>
        <div className="config-grid">
          <div className="field">
            <label htmlFor="s2-op">Operation</label>
            <select id="s2-op" value={queryOp} onChange={(e) => setQueryOp(e.target.value)}>
              {QUERY_OPS.map((op) => (
                <option key={op} value={op}>
                  {op}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="s2-subject">Subject Key</label>
            <input
              id="s2-subject"
              value={querySubject}
              onChange={(e) => setQuerySubject(e.target.value)}
              placeholder="contract::function stable key"
              required
            />
          </div>
        </div>
        <div className="row-actions">
          <button type="submit" className="btn" disabled={!querySubject.trim()}>
            Run Bounded Query
          </button>
        </div>
        {queryOutput && <pre>{queryOutput}</pre>}
      </form>
    </div>
  );
}
