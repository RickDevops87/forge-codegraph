import { useCallback, useEffect, useState } from "react";
import {
  checkBackend,
  getCalibrationStatus,
  getWorkflowStatus,
  isTauriRuntime,
  listFindings,
  pickDirectory,
  readStageReports,
} from "./api";
import { CalibrationHub } from "./components/CalibrationHub";
import { Stage1Preflight } from "./components/Stage1Preflight";
import { Stage2CodeGraph } from "./components/Stage2CodeGraph";
import { Stage3Embedded } from "./components/Stage3Embedded";
import { Stage4Workbench } from "./components/Stage4Workbench";
import { DEFAULT_CONFIG } from "./demoData";
import type {
  AuditConfig,
  BackendHealth,
  CalibrationStatus,
  FindingDetail,
  StageReportsBundle,
  WorkflowStatus,
  WorkflowStepId,
} from "./types";

const STEPS: Array<{ id: WorkflowStepId; label: string; sub: string }> = [
  { id: "onboarding", label: "0. Calibration Hub", sub: "PDF + 3 CodeHawks repos" },
  { id: "stage1", label: "1. Build & Test Gate", sub: "Foundry / Hardhat" },
  { id: "stage2", label: "2. CodeGraph & Gaps", sub: "Deterministic SQLite graph" },
  { id: "stage3", label: "3. Embedded Model", sub: "Customer-selectable Ollama" },
  { id: "stage4", label: "4. Dual-Pass & PoCs", sub: "Human validation workbench" },
];

export function App() {
  const previewMode = !isTauriRuntime();
  const [step, setStep] = useState<WorkflowStepId>("onboarding");
  const [config, setConfig] = useState<AuditConfig>(DEFAULT_CONFIG);
  const [health, setHealth] = useState<BackendHealth | null>(null);
  const [status, setStatus] = useState<WorkflowStatus | null>(null);
  const [calibration, setCalibration] = useState<CalibrationStatus | null>(null);
  const [reports, setReports] = useState<StageReportsBundle | null>(null);
  const [findings, setFindings] = useState<FindingDetail[]>([]);
  const [error, setError] = useState<string | null>(null);

  const updateConfig = (patch: Partial<AuditConfig>) => {
    setConfig((prev) => ({ ...prev, ...patch }));
  };

  const refreshAll = useCallback(async () => {
    if (!previewMode && (!config.sourceDir.trim() || !config.workspaceDir.trim())) {
      return;
    }
    setError(null);
    try {
      const [wf, cal, rep, fnd] = await Promise.all([
        getWorkflowStatus(config),
        getCalibrationStatus(config),
        readStageReports(config),
        listFindings(config),
      ]);
      setStatus(wf);
      setCalibration(cal);
      setReports(rep);
      setFindings(fnd);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [config, previewMode]);

  useEffect(() => {
    void checkBackend()
      .then((res) => setHealth(res))
      .catch((err) => setError(err instanceof Error ? err.message : String(err)));
  }, []);

  useEffect(() => {
    if (previewMode) {
      void refreshAll();
    }
  }, [previewMode, refreshAll]);

  async function browseField(key: "sourceDir" | "workspaceDir" | "calibrationDir", title: string) {
    const selected = await pickDirectory(title);
    if (selected) {
      updateConfig({ [key]: selected });
    }
  }

  function stepBadge(id: WorkflowStepId): { text: string; cls: string } {
    if (!status) return { text: "—", cls: "badge-muted" };
    switch (id) {
      case "onboarding":
        return status.calibration.production_audit_unlocked
          ? { text: "Ready", cls: "badge-ok" }
          : {
              text: `${status.calibration.calibrated_repos}/${status.calibration.required_repos}`,
              cls: "badge-warn",
            };
      case "stage1":
        return status.stage1_preflight.status === "passed"
          ? { text: "Pass", cls: "badge-ok" }
          : { text: "Pending", cls: "badge-muted" };
      case "stage2":
        return status.stage2_codegraph.report_present
          ? { text: `${status.stage2_codegraph.coverage_gap_count ?? 0} gaps`, cls: "badge-ok" }
          : { text: "Pending", cls: "badge-muted" };
      case "stage3":
        return status.stage3_embedded.report_present
          ? { text: `${status.stage3_embedded.hotspot_count ?? 0} hot`, cls: "badge-ok" }
          : { text: "Pending", cls: "badge-muted" };
      case "stage4":
        return status.findings.total > 0
          ? {
              text: `${status.findings.by_human_status.validated ?? 0}/${status.findings.total} val`,
              cls: "badge-ok",
            }
          : { text: "Pending", cls: "badge-muted" };
    }
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <h1>Forge CodeGraph</h1>
          <p>Operator Workbench (v0.2.0)</p>
        </div>

        <nav className="step-nav" aria-label="Audit workflow steps">
          {STEPS.map((item) => {
            const b = stepBadge(item.id);
            return (
              <button
                key={item.id}
                type="button"
                className={`step-btn ${step === item.id ? "active" : ""}`}
                onClick={() => setStep(item.id)}
              >
                <span className="step-label">
                  <strong>{item.label}</strong>
                  <span className="step-sub">{item.sub}</span>
                </span>
                <span className={`badge ${b.cls}`}>{b.text}</span>
              </button>
            );
          })}
        </nav>

        <div className="health-box">
          <strong>Backend</strong>
          <span>
            Mode: <code>{health?.mode ?? "checking"}</code>
          </span>
          <span>
            Status:{" "}
            <code>
              {previewMode
                ? "preview-demo"
                : health?.available
                  ? "connected"
                  : "missing"}
            </code>
          </span>
          {health?.version && <span>{health.version}</span>}
        </div>
      </aside>

      <main className="main">
        {previewMode && (
          <div className="callout callout-warn">
            <strong>Browser Preview Mode:</strong> Showing real Phase C Thunder Loan qualification
            data. Launch the native Tauri v2 desktop app to execute live audits and sidecar commands.
          </div>
        )}

        {error && (
          <div className="callout callout-bad" role="alert">
            <strong>Error:</strong> {error}
          </div>
        )}

        <section className="config-bar" aria-label="Audit configuration">
          <div className="config-grid">
            <div className="field">
              <label htmlFor="cfg-src">Protocol Source Folder</label>
              <div className="input-row">
                <input
                  id="cfg-src"
                  value={config.sourceDir}
                  onChange={(e) => updateConfig({ sourceDir: e.target.value })}
                  placeholder="/path/to/protocol"
                />
                {!previewMode && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void browseField("sourceDir", "Select Protocol Source Folder")}
                  >
                    Browse
                  </button>
                )}
              </div>
            </div>
            <div className="field">
              <label htmlFor="cfg-ws">Audit Workspace Folder</label>
              <div className="input-row">
                <input
                  id="cfg-ws"
                  value={config.workspaceDir}
                  onChange={(e) => updateConfig({ workspaceDir: e.target.value })}
                  placeholder="/path/to/workspace"
                />
                {!previewMode && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void browseField("workspaceDir", "Select Audit Workspace Folder")}
                  >
                    Browse
                  </button>
                )}
              </div>
            </div>
            <div className="field">
              <label htmlFor="cfg-cal">Shared Calibration Dir</label>
              <div className="input-row">
                <input
                  id="cfg-cal"
                  value={config.calibrationDir}
                  onChange={(e) => updateConfig({ calibrationDir: e.target.value })}
                  placeholder="Optional once-per-model dir"
                />
                {!previewMode && (
                  <button
                    type="button"
                    className="btn"
                    onClick={() =>
                      void browseField("calibrationDir", "Select Shared Calibration Folder")
                    }
                  >
                    Browse
                  </button>
                )}
              </div>
            </div>
            <div className="field">
              <label htmlFor="cfg-model">AI Model ID</label>
              <input
                id="cfg-model"
                value={config.modelId}
                onChange={(e) => updateConfig({ modelId: e.target.value })}
                placeholder="e.g. qwen4-35b-a3b"
              />
            </div>
            <div className="field">
              <label htmlFor="cfg-scope">Scope Paths (CSV)</label>
              <input
                id="cfg-scope"
                value={config.scopePaths}
                onChange={(e) => updateConfig({ scopePaths: e.target.value })}
                placeholder="src"
              />
            </div>
            <div className="field">
              <label htmlFor="cfg-solc">solc Binary / Path</label>
              <input
                id="cfg-solc"
                value={config.compilerPath}
                onChange={(e) => updateConfig({ compilerPath: e.target.value })}
                placeholder="solc"
              />
            </div>
          </div>
          <div className="row-actions" style={{ marginTop: 10 }}>
            <button type="button" className="btn" onClick={() => void refreshAll()}>
              Refresh Workspace Status
            </button>
          </div>
        </section>

        {step === "onboarding" && (
          <CalibrationHub
            config={config}
            calibration={calibration}
            previewMode={previewMode}
            onRefresh={refreshAll}
            onError={setError}
          />
        )}
        {step === "stage1" && (
          <Stage1Preflight
            config={config}
            receipt={reports?.preflight ?? null}
            previewMode={previewMode}
            onConfigChange={updateConfig}
            onRefresh={refreshAll}
            onError={setError}
          />
        )}
        {step === "stage2" && (
          <Stage2CodeGraph
            config={config}
            report={reports?.codegraph_report ?? null}
            previewMode={previewMode}
            onRefresh={refreshAll}
            onError={setError}
          />
        )}
        {step === "stage3" && (
          <Stage3Embedded
            config={config}
            report={reports?.embedded_report ?? null}
            previewMode={previewMode}
            onConfigChange={updateConfig}
            onRefresh={refreshAll}
            onError={setError}
          />
        )}
        {step === "stage4" && (
          <Stage4Workbench
            config={config}
            reports={reports}
            findings={findings}
            previewMode={previewMode}
            onRefresh={refreshAll}
            onError={setError}
          />
        )}
      </main>
    </div>
  );
}
export default App;
