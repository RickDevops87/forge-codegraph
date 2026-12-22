import { convertFileSrc, invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import {
  DEMO_CALIBRATION,
  DEMO_FINDINGS,
  DEMO_REPORTS,
  DEMO_TRAINING_SCRIPTS,
  DEMO_WORKFLOW_STATUS,
} from "./demoData";
import type {
  AuditConfig,
  BackendHealth,
  CalibrationStatus,
  EmbeddedAssessmentReceipt,
  FindingDetail,
  MitigationReceipt,
  PocReceipt,
  PreflightReceipt,
  RecordCalibrationInput,
  RegisterFindingInput,
  Stage2RunResult,
  StageReportsBundle,
  WorkflowStatus,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

export function toAssetUrl(localPath: string): string {
  if (!isTauriRuntime()) {
    return "";
  }
  return convertFileSrc(localPath);
}

export async function pickDirectory(title: string): Promise<string | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  const selected = await open({
    directory: true,
    multiple: false,
    title,
  });
  return typeof selected === "string" ? selected : null;
}

function parseScopePaths(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

export async function checkBackend(): Promise<BackendHealth> {
  if (!isTauriRuntime()) {
    return {
      available: false,
      mode: "preview",
      command: "browser-preview",
      version: "demo-seed (Thunder Loan Phase C)",
      error: null,
    };
  }
  return invoke<BackendHealth>("check_backend");
}

export async function getWorkflowStatus(config: AuditConfig): Promise<WorkflowStatus> {
  if (!isTauriRuntime()) {
    return DEMO_WORKFLOW_STATUS;
  }
  return invoke<WorkflowStatus>("get_workflow_status", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    docsDir: config.docsDir || null,
    trainingRoot: config.trainingRoot || null,
    calibrationDir: config.calibrationDir || null,
    modelId: config.modelId || null,
  });
}

export async function getCalibrationStatus(config: AuditConfig): Promise<CalibrationStatus> {
  if (!isTauriRuntime()) {
    return DEMO_CALIBRATION;
  }
  return invoke<CalibrationStatus>("get_calibration_status", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    docsDir: config.docsDir || null,
    trainingRoot: config.trainingRoot || null,
    calibrationDir: config.calibrationDir || null,
    modelId: config.modelId || null,
  });
}

export async function recordCalibration(
  config: AuditConfig,
  input: RecordCalibrationInput,
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<Record<string, unknown>>("record_calibration", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    calibrationDir: config.calibrationDir || null,
    repoSlug: input.repoSlug,
    modelId: input.modelId,
    operator: input.operator,
    truePositivesFound: input.truePositivesFound,
    falsePositivesRejected: input.falsePositivesRejected,
    pocsReproduced: input.pocsReproduced,
    passed: input.passed,
    notes: input.notes,
  });
}

export async function runPreflight(config: AuditConfig): Promise<PreflightReceipt> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<PreflightReceipt>("run_preflight", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    toolchain: config.toolchain,
  });
}

export async function runStage2CodeGraph(config: AuditConfig): Promise<Stage2RunResult> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<Stage2RunResult>("run_stage2_codegraph", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    compiler: config.compilerPath || "solc",
    scopePaths: parseScopePaths(config.scopePaths),
  });
}

export async function runGraphQuery(
  config: AuditConfig,
  operation: string,
  subject: string,
  maxDepth: number,
  maxResults: number,
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) {
    return {
      operation,
      subject,
      preview: true,
      edges: [],
      note: "Connect to the native desktop sidecar to execute live SQLite graph queries.",
    };
  }
  return invoke<Record<string, unknown>>("run_graph_query", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    operation,
    subject,
    maxDepth,
    maxResults,
  });
}

export async function runEmbeddedAssess(config: AuditConfig): Promise<EmbeddedAssessmentReceipt> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<EmbeddedAssessmentReceipt>("run_embedded_assess", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    model: config.embeddingModel || "embeddinggemma",
    ollamaEndpoint: config.ollamaEndpoint || null,
  });
}

export async function recordPass1(
  config: AuditConfig,
  modelId: string,
  summaryText: string,
  candidatesJson: string,
  notes: string,
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<Record<string, unknown>>("record_pass1", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    modelId,
    summaryText,
    candidatesJson,
    notes,
  });
}

export async function buildPass2Bundle(
  config: AuditConfig,
  allowPartial: boolean,
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<Record<string, unknown>>("build_pass2_bundle", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    docsDir: config.docsDir || null,
    allowPartial,
  });
}

export async function registerFinding(
  config: AuditConfig,
  input: RegisterFindingInput,
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<Record<string, unknown>>("register_finding", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    findingId: input.findingId,
    title: input.title,
    severity: input.severity,
    contract: input.contract,
    filePath: input.filePath,
    line: input.line,
    rootCause: input.rootCause,
    impact: input.impact,
    pocFilename: input.pocFilename,
    pocCode: input.pocCode,
    mitigationTargetFile: input.mitigationTargetFile,
    mitigationCode: input.mitigationCode,
    modelId: input.modelId,
  });
}

export async function listFindings(config: AuditConfig): Promise<FindingDetail[]> {
  if (!isTauriRuntime()) {
    return DEMO_FINDINGS;
  }
  return invoke<FindingDetail[]>("list_findings", {
    workspaceDir: config.workspaceDir,
  });
}

export async function runFindingPoc(config: AuditConfig, findingId: string): Promise<PocReceipt> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<PocReceipt>("run_finding_poc", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    findingId,
    toolchain: config.toolchain,
  });
}

export async function verifyFindingMitigation(
  config: AuditConfig,
  findingId: string,
): Promise<MitigationReceipt> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<MitigationReceipt>("verify_finding_mitigation", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    findingId,
    toolchain: config.toolchain,
  });
}

export async function adjudicateFinding(
  config: AuditConfig,
  findingId: string,
  operator: string,
  decision: "validated" | "disproved",
  rationale: string,
  mitigationVerified: boolean,
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) {
    throw new Error("Preview mode is read-only. Run inside the native Forge CodeGraph app.");
  }
  return invoke<Record<string, unknown>>("adjudicate_finding", {
    sourceDir: config.sourceDir,
    workspaceDir: config.workspaceDir,
    findingId,
    operator,
    decision,
    rationale,
    mitigationVerified,
  });
}

export async function readStageReports(config: AuditConfig): Promise<StageReportsBundle> {
  if (!isTauriRuntime()) {
    return DEMO_REPORTS;
  }
  return invoke<StageReportsBundle>("read_stage_reports", {
    workspaceDir: config.workspaceDir,
  });
}

export async function readTrainingScript(
  trainingRoot: string,
  repoSlug: string,
): Promise<string> {
  if (!isTauriRuntime()) {
    return DEMO_TRAINING_SCRIPTS[repoSlug] ?? "Training script preview unavailable.";
  }
  return invoke<string>("read_training_script", {
    trainingRoot: trainingRoot || null,
    repoSlug,
  });
}
