export type WorkflowStepId =
  | "onboarding"
  | "stage1"
  | "stage2"
  | "stage3"
  | "stage4";

export interface AuditConfig {
  sourceDir: string;
  workspaceDir: string;
  calibrationDir: string;
  docsDir: string;
  trainingRoot: string;
  modelId: string;
  embeddingModel: string;
  ollamaEndpoint: string;
  compilerPath: string;
  scopePaths: string;
  toolchain: "auto" | "foundry" | "hardhat";
}

export interface BackendHealth {
  available: boolean;
  mode: string;
  command: string;
  version: string;
  error?: string | null;
}

export interface SolidityDocArtifact {
  filename: string;
  path: string;
  size_bytes: number;
  sha256: string;
}

export interface SolidityDocsStatus {
  docs_dir: string;
  ready: boolean;
  artifacts: SolidityDocArtifact[];
  download_instructions: string;
}

export interface CalibrationRunRecord {
  timestamp_utc: string;
  repo_slug: string;
  model_id: string;
  operator: string;
  true_positives_found: number;
  false_positives_rejected: number;
  pocs_reproduced: number;
  passed: boolean;
  notes: string;
}

export interface CalibrationRepoStatus {
  slug: string;
  title: string;
  toolchain: string;
  solidity_version: string;
  pinned_commit: string | null;
  focus_areas: string[];
  calibrated: boolean;
  latest_run: CalibrationRunRecord | null;
  estimated_minutes: number;
  estimated_tokens_k: number;
  training_video_path: string;
  training_video_present: boolean;
}

export interface CalibrationStatus {
  schema_version: number;
  calibration_scope: string;
  model_id: string | null;
  calibration_dir: string;
  scorecard_path: string;
  solidity_docs: SolidityDocsStatus;
  required_repos: number;
  calibrated_repos: number;
  total_estimated_minutes: number;
  total_estimated_tokens_k: number;
  remaining_estimated_minutes: number;
  remaining_estimated_tokens_k: number;
  onboarding_note: string;
  repos: CalibrationRepoStatus[];
  production_audit_unlocked: boolean;
}

export interface PreflightReceipt {
  schema_version: number;
  status: string;
  toolchain: string;
  toolchain_version: string;
  detected_toolchains?: string[];
  source_root: string;
  commit_hash: string | null;
  dirty: boolean | null;
  build_command?: string[];
  build_exit_code?: number;
  test_command?: string[];
  test_exit_code?: number;
  verified_at_utc: string;
  receipt_sha256: string;
  receipt_path?: string;
}

export interface Stage2Finding {
  id?: string;
  contract_name: string;
  bucket: string;
  title: string;
  severity: string;
  confidence: string;
  validation_status: string;
  file_path: string | null;
  line: number | null;
  analyzer: string;
  what: string;
  why: string;
}

export interface CoverageGap {
  id?: string;
  category: string;
  file_path: string | null;
  line: number | null;
  column_no?: number | null;
  detail: string;
  analyzer: string | null;
}

export interface CodeGraphReport {
  schema_version: number;
  exported_at_utc: string;
  workspace: string;
  analysis_run: {
    id?: string;
    snapshot_id?: string;
    scope_id?: string;
    commit_hash?: string;
    compiler_version?: string;
  } | null;
  summary: {
    finding_count: number;
    coverage_gap_count: number;
    security_nodes_by_category: Record<string, number>;
    security_edges_by_relationship: Record<string, number>;
  };
  findings: Stage2Finding[];
  coverage_gaps: CoverageGap[];
}

export interface Stage2RunResult {
  ingest: Record<string, unknown>;
  analyze: Record<string, unknown>;
  export: Record<string, unknown>;
}

export interface EmbeddingModelInfo {
  provider: string;
  requested_model: string;
  resolved_model: string;
  model_digest: string;
  dimension: number;
  normalization: string;
  is_live_embedding: boolean;
}

export interface EmbeddedHotspot {
  kind: string;
  file_path: string;
  start_line: number;
  end_line: number;
  pattern_id: string;
  pattern_title: string;
  pattern_category: string;
  score: number;
  already_flagged_by_codegraph: boolean;
  occurrence_count: number;
  snippet_preview: string;
  locations?: string[];
}

export interface EmbeddedAssessmentReport {
  schema_version: number;
  generated_at_utc: string;
  source_root: string;
  workspace: string;
  model: EmbeddingModelInfo;
  summary: {
    solidity_files_scanned: number;
    source_chunks_scanned: number;
    coverage_gaps_scanned: number;
    unique_coverage_gaps_embedded?: number;
    pattern_count: number;
    chunks_embedded_count: number;
    hotspot_count: number;
    missed_by_codegraph_count: number;
  };
  hotspots: EmbeddedHotspot[];
}

export interface EmbeddedAssessmentReceipt {
  json_path: string;
  markdown_path: string;
  report_sha256: string;
  model: EmbeddingModelInfo;
  is_live_embedding: boolean;
  requested_model: string;
  resolved_model: string;
  model_digest: string;
  chunks_embedded_count: number;
  hotspot_count: number;
  missed_by_codegraph_count: number;
  source_chunks_scanned: number;
  coverage_gaps_scanned: number;
}

export interface PocReceipt {
  schema_version: number;
  finding_id: string;
  toolchain: string;
  command: string[];
  exit_code: number;
  poc_passed: boolean;
  executed_at_utc: string;
  output_preview: string;
}

export interface MitigationReceipt {
  schema_version: number;
  finding_id: string;
  toolchain: string;
  exploit_poc_command: string[];
  exploit_poc_exit_code: number;
  exploit_blocked: boolean;
  protocol_suite_command: string[];
  protocol_suite_exit_code: number;
  protocol_suite_passed: boolean;
  mitigation_status: string;
  verified_at_utc: string;
}

export interface FindingRecord {
  schema_version: number;
  finding_id: string;
  title: string;
  severity: string;
  contract: string;
  file_path: string;
  line: number;
  root_cause: string;
  impact: string;
  model_id: string;
  poc_filename: string;
  poc_path: string;
  poc_sha256: string;
  mitigation_target_file: string;
  mitigation_path: string;
  mitigation_sha256: string;
  human_status: "awaiting_human_reproduction" | "validated" | "disproved" | string;
  mitigation_status: "unverified" | "verified" | "failed" | string;
  adjudicated_by?: string;
  adjudicated_at_utc?: string;
  created_at_utc: string;
}

export interface FindingDetail {
  finding: FindingRecord;
  poc_code: string;
  mitigation_code: string;
  poc_receipt: PocReceipt | null;
  mitigation_receipt: MitigationReceipt | null;
}

export interface StageReportsBundle {
  preflight: PreflightReceipt | null;
  codegraph_report: CodeGraphReport | null;
  embedded_report: EmbeddedAssessmentReport | null;
  pass1: {
    model_id: string;
    recorded_at_utc: string;
    summary: string;
    candidates: Array<Record<string, unknown>>;
  } | null;
  pass2_bundle_present: boolean;
}

export interface WorkflowStatus {
  schema_version: number;
  source_root: string;
  workspace: string;
  calibration: {
    production_audit_unlocked: boolean;
    calibrated_repos: number;
    required_repos: number;
    solidity_docs_ready: boolean;
    calibration_scope: string;
    model_id: string | null;
  };
  stage1_preflight: {
    present: boolean;
    status: string | null;
    toolchain: string | null;
  };
  stage2_codegraph: {
    db_present: boolean;
    report_present: boolean;
    finding_count: number | null;
    coverage_gap_count: number | null;
  };
  stage3_embedded: {
    report_present: boolean;
    hotspot_count: number | null;
    missed_by_codegraph_count: number | null;
  };
  stage4_pass1: {
    present: boolean;
    model_id: string | null;
    recorded_at_utc: string | null;
  };
  stage4_pass2_bundle: {
    present: boolean;
    bundle_path: string | null;
  };
  findings: {
    total: number;
    by_human_status: Record<string, number>;
    by_mitigation_status: Record<string, number>;
  };
}

export interface RecordCalibrationInput {
  repoSlug: string;
  modelId: string;
  operator: string;
  truePositivesFound: number;
  falsePositivesRejected: number;
  pocsReproduced: number;
  passed: boolean;
  notes: string;
}

export interface RegisterFindingInput {
  findingId: string;
  title: string;
  severity: string;
  contract: string;
  filePath: string;
  line: number;
  rootCause: string;
  impact: string;
  pocFilename: string;
  pocCode: string;
  mitigationTargetFile: string;
  mitigationCode: string;
  modelId: string;
}
