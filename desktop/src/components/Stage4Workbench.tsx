import { useState } from "react";
import {
  adjudicateFinding,
  buildPass2Bundle,
  recordPass1,
  registerFinding,
  runFindingPoc,
  verifyFindingMitigation,
} from "../api";
import type { AuditConfig, FindingDetail, StageReportsBundle } from "../types";

interface Props {
  config: AuditConfig;
  reports: StageReportsBundle | null;
  findings: FindingDetail[];
  previewMode: boolean;
  onRefresh: () => Promise<void>;
  onError: (message: string) => void;
}

export function Stage4Workbench({
  config,
  reports,
  findings,
  previewMode,
  onRefresh,
  onError,
}: Props) {
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [pass1Summary, setPass1Summary] = useState("");
  const [pass1Candidates, setPass1Candidates] = useState("[]");
  const [pass1Notes, setPass1Notes] = useState("");
  const [operator, setOperator] = useState("");
  const [rationale, setRationale] = useState("");
  const [mitVerified, setMitVerified] = useState(true);
  const [showRegister, setShowRegister] = useState(false);

  const [newFinding, setNewFinding] = useState({
    findingId: "F-002",
    title: "",
    severity: "high",
    contract: "",
    filePath: "src/",
    line: 1,
    rootCause: "",
    impact: "",
    pocFilename: "PocFinding.t.sol",
    pocCode: "",
    mitigationTargetFile: "src/",
    mitigationCode: "",
  });

  async function runAction(key: string, fn: () => Promise<unknown>) {
    setBusyKey(key);
    try {
      await fn();
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <div className="card">
      <div className="row-actions" style={{ justifyContent: "space-between" }}>
        <div>
          <h2>Stage 4 — Dual-Pass LLM Audit, PoCs, Mitigations &amp; Human Gate</h2>
          <p className="muted">
            Combine independent Pass 1 + Stage 2 CodeGraph + Stage 3 embedded hotspots into the
            Pass 2 synthesis bundle. Every PoC and mitigation patch runs strictly in an isolated
            temporary copy (source repository is never modified).
          </p>
        </div>
        <span className={`badge ${reports?.pass2_bundle_present ? "badge-ok" : "badge-muted"}`}>
          {reports?.pass2_bundle_present ? "Pass 2 Bundle Ready" : "Bundle Pending"}
        </span>
      </div>

      <div className="two-col">
        <div className="card" style={{ background: "var(--bg)" }}>
          <h3>Pass 1 — Independent LLM Audit</h3>
          {reports?.pass1 ? (
            <div className="callout callout-ok">
              Recorded by <code>{reports.pass1.model_id}</code> ({reports.pass1.recorded_at_utc}) ·{" "}
              {reports.pass1.candidates.length} candidate(s)
            </div>
          ) : (
            <p className="muted">No Pass 1 audit recorded yet.</p>
          )}
          <div className="field">
            <label htmlFor="p1-sum">Pass 1 Summary</label>
            <textarea
              id="p1-sum"
              value={pass1Summary}
              onChange={(e) => setPass1Summary(e.target.value)}
              placeholder="Summarize independent findings and counterevidence checks…"
            />
          </div>
          <div className="field">
            <label htmlFor="p1-cand">Candidates JSON List</label>
            <textarea
              id="p1-cand"
              value={pass1Candidates}
              onChange={(e) => setPass1Candidates(e.target.value)}
            />
          </div>
          <div className="row-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === "pass1" || previewMode || !pass1Summary.trim()}
              onClick={() =>
                void runAction("pass1", () =>
                  recordPass1(
                    config,
                    config.modelId.trim() || "operator-llm",
                    pass1Summary,
                    pass1Candidates,
                    pass1Notes,
                  ),
                )
              }
            >
              {busyKey === "pass1" ? "Saving…" : "Record Pass 1 Audit"}
            </button>
            <input
              aria-label="Pass 1 notes"
              placeholder="Optional notes"
              value={pass1Notes}
              onChange={(e) => setPass1Notes(e.target.value)}
              style={{
                flex: 1,
                background: "var(--surface)",
                color: "var(--text)",
                border: "1px solid var(--border)",
                borderRadius: 6,
                padding: "7px 9px",
              }}
            />
          </div>
        </div>

        <div className="card" style={{ background: "var(--bg)" }}>
          <h3>Pass 2 — Combined Synthesis Bundle</h3>
          <p className="muted">
            Packages Stage 1 preflight, Stage 2 CodeGraph findings &amp; coverage gaps, Stage 3
            live embedded hotspots, Pass 1 notes, and Solidity PDF status into one auditable JSON
            dossier.
          </p>
          <div className="row-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === "pass2" || previewMode || !config.workspaceDir}
              onClick={() => void runAction("pass2", () => buildPass2Bundle(config, false))}
            >
              {busyKey === "pass2"
                ? "Building…"
                : "Gather All Evidence & Build Pass 2 Bundle"}
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => setShowRegister((prev) => !prev)}
            >
              {showRegister ? "Hide Finding Form" : "Register New Finding"}
            </button>
          </div>
        </div>
      </div>

      {showRegister && (
        <div className="card" style={{ background: "var(--bg)" }}>
          <h3>Register Pass 2 Finding</h3>
          <div className="config-grid">
            <div className="field">
              <label>Finding ID</label>
              <input
                value={newFinding.findingId}
                onChange={(e) => setNewFinding({ ...newFinding, findingId: e.target.value })}
              />
            </div>
            <div className="field">
              <label>Severity</label>
              <select
                value={newFinding.severity}
                onChange={(e) => setNewFinding({ ...newFinding, severity: e.target.value })}
              >
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
                <option value="informational">informational</option>
              </select>
            </div>
            <div className="field">
              <label>Contract</label>
              <input
                value={newFinding.contract}
                onChange={(e) => setNewFinding({ ...newFinding, contract: e.target.value })}
              />
            </div>
            <div className="field">
              <label>File Path</label>
              <input
                value={newFinding.filePath}
                onChange={(e) => setNewFinding({ ...newFinding, filePath: e.target.value })}
              />
            </div>
            <div className="field">
              <label>Line</label>
              <input
                type="number"
                min={1}
                value={newFinding.line}
                onChange={(e) => setNewFinding({ ...newFinding, line: Number(e.target.value) })}
              />
            </div>
            <div className="field">
              <label>PoC Filename</label>
              <input
                value={newFinding.pocFilename}
                onChange={(e) => setNewFinding({ ...newFinding, pocFilename: e.target.value })}
              />
            </div>
          </div>
          <div className="field">
            <label>Title</label>
            <input
              value={newFinding.title}
              onChange={(e) => setNewFinding({ ...newFinding, title: e.target.value })}
            />
          </div>
          <div className="two-col">
            <div className="field">
              <label>Root Cause</label>
              <textarea
                value={newFinding.rootCause}
                onChange={(e) => setNewFinding({ ...newFinding, rootCause: e.target.value })}
              />
            </div>
            <div className="field">
              <label>Impact</label>
              <textarea
                value={newFinding.impact}
                onChange={(e) => setNewFinding({ ...newFinding, impact: e.target.value })}
              />
            </div>
          </div>
          <div className="two-col">
            <div className="field">
              <label>PoC Solidity Test Code</label>
              <textarea
                value={newFinding.pocCode}
                onChange={(e) => setNewFinding({ ...newFinding, pocCode: e.target.value })}
              />
            </div>
            <div className="field">
              <label>Mitigation Patched File Code</label>
              <textarea
                value={newFinding.mitigationCode}
                onChange={(e) => setNewFinding({ ...newFinding, mitigationCode: e.target.value })}
              />
            </div>
          </div>
          <div className="field">
            <label>Mitigation Target File</label>
            <input
              value={newFinding.mitigationTargetFile}
              onChange={(e) =>
                setNewFinding({ ...newFinding, mitigationTargetFile: e.target.value })
              }
            />
          </div>
          <div className="row-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={busyKey === "register" || previewMode || !newFinding.title.trim()}
              onClick={() =>
                void runAction("register", () =>
                  registerFinding(config, {
                    ...newFinding,
                    modelId: config.modelId.trim() || "operator-llm",
                  }),
                )
              }
            >
              {busyKey === "register" ? "Saving…" : "Save Finding"}
            </button>
          </div>
        </div>
      )}

      <h3>Findings Workbench ({findings.length})</h3>
      {findings.length === 0 ? (
        <p className="muted">No Pass 2 findings registered yet.</p>
      ) : (
        findings.map((detail) => {
          const f = detail.finding;
          const humanBadge =
            f.human_status === "validated"
              ? "badge-ok"
              : f.human_status === "disproved"
                ? "badge-bad"
                : "badge-warn";
          const mitBadge =
            f.mitigation_status === "verified"
              ? "badge-ok"
              : f.mitigation_status === "failed"
                ? "badge-bad"
                : "badge-muted";
          return (
            <div className="card" style={{ background: "var(--bg)" }} key={f.finding_id}>
              <div className="row-actions" style={{ justifyContent: "space-between" }}>
                <div>
                  <strong>
                    {f.finding_id} — {f.title}
                  </strong>
                  <p className="muted">
                    <code>{f.contract}</code> ·{" "}
                    <code>
                      {f.file_path}:{f.line}
                    </code>{" "}
                    · severity: <code>{f.severity}</code>
                  </p>
                </div>
                <div className="row-actions">
                  <span className={`badge ${humanBadge}`}>Human: {f.human_status}</span>
                  <span className={`badge ${mitBadge}`}>Mitigation: {f.mitigation_status}</span>
                </div>
              </div>

              <div className="two-col">
                <div>
                  <h3>Root Cause</h3>
                  <p className="muted">{f.root_cause}</p>
                </div>
                <div>
                  <h3>Impact</h3>
                  <p className="muted">{f.impact}</p>
                </div>
              </div>

              <div className="two-col">
                <div>
                  <h3>Exploit PoC ({f.poc_filename})</h3>
                  <pre>{detail.poc_code}</pre>
                </div>
                <div>
                  <h3>Mitigation Patch ({f.mitigation_target_file})</h3>
                  <pre>{detail.mitigation_code}</pre>
                </div>
              </div>

              <div className="row-actions">
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busyKey === `poc-${f.finding_id}` || previewMode}
                  onClick={() =>
                    void runAction(`poc-${f.finding_id}`, () => runFindingPoc(config, f.finding_id))
                  }
                >
                  {busyKey === `poc-${f.finding_id}`
                    ? "Running PoC…"
                    : "Run PoC (Isolated Copy)"}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={busyKey === `mit-${f.finding_id}` || previewMode}
                  onClick={() =>
                    void runAction(`mit-${f.finding_id}`, () =>
                      verifyFindingMitigation(config, f.finding_id),
                    )
                  }
                >
                  {busyKey === `mit-${f.finding_id}`
                    ? "Verifying…"
                    : "Apply & Verify Mitigation (Isolated Copy)"}
                </button>
              </div>

              {detail.poc_receipt && (
                <div
                  className={`callout ${
                    detail.poc_receipt.poc_passed ? "callout-ok" : "callout-warn"
                  }`}
                >
                  <strong>PoC Receipt:</strong> exit {detail.poc_receipt.exit_code} ·{" "}
                  {detail.poc_receipt.output_preview}
                </div>
              )}

              {detail.mitigation_receipt && (
                <div
                  className={`callout ${
                    detail.mitigation_receipt.mitigation_status === "verified"
                      ? "callout-ok"
                      : "callout-bad"
                  }`}
                >
                  <strong>Mitigation Receipt:</strong> exploit_blocked=
                  {String(detail.mitigation_receipt.exploit_blocked)} · protocol_suite_passed=
                  {String(detail.mitigation_receipt.protocol_suite_passed)} · status=
                  {detail.mitigation_receipt.mitigation_status}
                </div>
              )}

              <div className="config-grid">
                <div className="field">
                  <label>Human Operator</label>
                  <input
                    value={operator}
                    onChange={(e) => setOperator(e.target.value)}
                    placeholder="your-name"
                  />
                </div>
                <div className="field">
                  <label>Adjudication Rationale</label>
                  <input
                    value={rationale}
                    onChange={(e) => setRationale(e.target.value)}
                    placeholder="Manual reproduction notes…"
                  />
                </div>
              </div>
              <div className="row-actions">
                <label style={{ fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={mitVerified}
                    onChange={(e) => setMitVerified(e.target.checked)}
                  />{" "}
                  Mitigation verified
                </label>
                <button
                  type="button"
                  className="btn btn-ok"
                  disabled={
                    busyKey === `adj-${f.finding_id}` ||
                    previewMode ||
                    !operator.trim() ||
                    !rationale.trim()
                  }
                  onClick={() =>
                    void runAction(`adj-${f.finding_id}`, () =>
                      adjudicateFinding(
                        config,
                        f.finding_id,
                        operator,
                        "validated",
                        rationale,
                        mitVerified,
                      ),
                    )
                  }
                >
                  Mark Validated
                </button>
                <button
                  type="button"
                  className="btn btn-bad"
                  disabled={
                    busyKey === `adj-${f.finding_id}` ||
                    previewMode ||
                    !operator.trim() ||
                    !rationale.trim()
                  }
                  onClick={() =>
                    void runAction(`adj-${f.finding_id}`, () =>
                      adjudicateFinding(
                        config,
                        f.finding_id,
                        operator,
                        "disproved",
                        rationale,
                        false,
                      ),
                    )
                  }
                >
                  Mark Disproved
                </button>
              </div>
            </div>
          );
        })
      )}
    </div>
  );
}
