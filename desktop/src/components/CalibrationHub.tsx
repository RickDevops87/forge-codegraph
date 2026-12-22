import { useState } from "react";
import { readTrainingScript, recordCalibration, toAssetUrl } from "../api";
import type { AuditConfig, CalibrationStatus } from "../types";

interface Props {
  config: AuditConfig;
  calibration: CalibrationStatus | null;
  previewMode: boolean;
  onRefresh: () => Promise<void>;
  onError: (message: string) => void;
}

export function CalibrationHub({ config, calibration, previewMode, onRefresh, onError }: Props) {
  const [selectedSlug, setSelectedSlug] = useState<string>("thunder-loan");
  const [scriptText, setScriptText] = useState<string>("");
  const [repoSlug, setRepoSlug] = useState<string>("thunder-loan");
  const [operator, setOperator] = useState<string>("");
  const [tp, setTp] = useState<number>(0);
  const [fpRejected, setFpRejected] = useState<number>(0);
  const [pocs, setPocs] = useState<number>(0);
  const [passed, setPassed] = useState<boolean>(true);
  const [notes, setNotes] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);

  const selectedRepo = calibration?.repos.find((r) => r.slug === selectedSlug) ?? null;

  async function handleLoadScript(slug: string) {
    setSelectedSlug(slug);
    try {
      const content = await readTrainingScript(config.trainingRoot, slug);
      setScriptText(content);
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleRecord(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await recordCalibration(config, {
        repoSlug,
        modelId: config.modelId.trim() || "default-model",
        operator,
        truePositivesFound: tp,
        falsePositivesRejected: fpRejected,
        pocsReproduced: pocs,
        passed,
        notes,
      });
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
          <h2>Pre-Audit Onboarding &amp; AI Calibration Hub</h2>
          <p className="muted">
            Install the version-matched Solidity PDF and calibrate each AI model once across 3
            CodeHawks protocols before auditing customer code.
          </p>
        </div>
        <span
          className={`badge ${
            calibration?.production_audit_unlocked ? "badge-ok" : "badge-warn"
          }`}
        >
          {calibration?.production_audit_unlocked ? "Audit Unlocked" : "Calibration Required"}
        </span>
      </div>

      {calibration ? (
        <>
          <div className="metrics-grid">
            <div className="metric">
              <div className="k">Solidity PDF</div>
              <div className="v">{calibration.solidity_docs.ready ? "READY" : "MISSING"}</div>
            </div>
            <div className="metric">
              <div className="k">Calibrated Repos</div>
              <div className="v">
                {calibration.calibrated_repos} / {calibration.required_repos}
              </div>
            </div>
            <div className="metric">
              <div className="k">Total Estimate</div>
              <div className="v">
                {calibration.total_estimated_minutes} min / {calibration.total_estimated_tokens_k}k
              </div>
            </div>
            <div className="metric">
              <div className="k">Remaining</div>
              <div className="v">
                {calibration.remaining_estimated_minutes} min /{" "}
                {calibration.remaining_estimated_tokens_k}k
              </div>
            </div>
          </div>

          <div className="callout">{calibration.onboarding_note}</div>

          {!calibration.solidity_docs.ready && (
            <div className="callout callout-warn">
              <strong>Offline Solidity Documentation PDF not detected:</strong>{" "}
              {calibration.solidity_docs.download_instructions}
            </div>
          )}

          <div className="repo-grid">
            {calibration.repos.map((repo) => (
              <div className="repo-card" key={repo.slug}>
                <div className="row-actions" style={{ justifyContent: "space-between" }}>
                  <strong>{repo.title}</strong>
                  <span className={`badge ${repo.calibrated ? "badge-ok" : "badge-muted"}`}>
                    {repo.calibrated ? "Calibrated" : "Pending"}
                  </span>
                </div>
                <p className="muted">
                  Toolchain: <code>{repo.toolchain}</code> · Solidity{" "}
                  <code>{repo.solidity_version}</code>
                </p>
                <p className="muted">
                  Estimate: ~{repo.estimated_minutes} min · ~{repo.estimated_tokens_k}k tokens
                </p>
                <ul className="muted" style={{ margin: "0 0 4px 16px", padding: 0 }}>
                  {repo.focus_areas.map((area) => (
                    <li key={area}>{area}</li>
                  ))}
                </ul>
                <div className="row-actions">
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void handleLoadScript(repo.slug)}
                  >
                    Open Training Walkthrough
                  </button>
                </div>
              </div>
            ))}
          </div>

          <div className="card" style={{ background: "var(--bg)" }}>
            <h3>Training Player &amp; Script — {selectedRepo?.title ?? selectedSlug}</h3>
            {selectedRepo?.training_video_present && !previewMode ? (
              <video
                className="video-player"
                controls
                src={toAssetUrl(selectedRepo.training_video_path)}
              />
            ) : (
              <div className="callout">
                Video file not present yet ({selectedRepo?.training_video_path ?? "training/videos"}).
                Showing the operator walkthrough script fallback below.
              </div>
            )}
            <pre>{scriptText || "Select 'Open Training Walkthrough' on a repo above."}</pre>
          </div>

          <form className="card" style={{ background: "var(--bg)" }} onSubmit={handleRecord}>
            <h3>Record Calibration Result (Once Per AI Model)</h3>
            <div className="config-grid">
              <div className="field">
                <label htmlFor="cal-repo">Repo</label>
                <select
                  id="cal-repo"
                  value={repoSlug}
                  onChange={(e) => setRepoSlug(e.target.value)}
                >
                  <option value="thunder-loan">thunder-loan</option>
                  <option value="t-swap">t-swap</option>
                  <option value="boss-bridge">boss-bridge</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="cal-op">Operator</label>
                <input
                  id="cal-op"
                  value={operator}
                  onChange={(e) => setOperator(e.target.value)}
                  placeholder="your-name"
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="cal-tp">True Positives Found</label>
                <input
                  id="cal-tp"
                  type="number"
                  min={0}
                  value={tp}
                  onChange={(e) => setTp(Number(e.target.value))}
                />
              </div>
              <div className="field">
                <label htmlFor="cal-fp">False Positives Rejected</label>
                <input
                  id="cal-fp"
                  type="number"
                  min={0}
                  value={fpRejected}
                  onChange={(e) => setFpRejected(Number(e.target.value))}
                />
              </div>
              <div className="field">
                <label htmlFor="cal-poc">PoCs Reproduced</label>
                <input
                  id="cal-poc"
                  type="number"
                  min={0}
                  value={pocs}
                  onChange={(e) => setPocs(Number(e.target.value))}
                />
              </div>
            </div>
            <div className="field">
              <label htmlFor="cal-notes">Notes</label>
              <input
                id="cal-notes"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Cross-contract counterevidence verified"
              />
            </div>
            <div className="row-actions">
              <label style={{ fontSize: 13 }}>
                <input
                  type="checkbox"
                  checked={passed}
                  onChange={(e) => setPassed(e.target.checked)}
                />{" "}
                Mark calibration run as passed
              </label>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={busy || previewMode || !operator.trim()}
              >
                {busy ? "Recording…" : "Record Calibration Run"}
              </button>
            </div>
          </form>
        </>
      ) : (
        <p className="muted">Enter source and workspace folders above to load calibration status.</p>
      )}
    </div>
  );
}
