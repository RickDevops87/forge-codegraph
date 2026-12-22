pub mod sidecar;

use serde_json::Value;
use sidecar::{
    build_embedded_args, build_preflight_args, build_stage2_args, check_backend as probe_backend,
    invoke_json, list_findings_from_workspace, make_stage2_summary, push_common_args,
    read_stage_reports_from_workspace, read_training_script_from_root, validate_calibration_slug,
    validate_decision, validate_finding_id, validate_non_blank, validate_query_operation,
    validate_safe_filename, validate_severity, validate_toolchain, write_temp_file, BackendHealth,
    FindingDetail, StageReportsBundle,
};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

async fn run_blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(task)
        .await
        .map_err(|err| format!("background task failed: {err}"))?
}

fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
}

#[tauri::command]
async fn check_backend() -> Result<BackendHealth, String> {
    run_blocking(|| Ok(probe_backend())).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn get_workflow_status(
    source_dir: String,
    workspace_dir: String,
    docs_dir: Option<String>,
    training_root: Option<String>,
    calibration_dir: Option<String>,
    model_id: Option<String>,
) -> Result<Value, String> {
    run_blocking(move || {
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend(["workflow".to_string(), "status".to_string()]);
        if let Some(d) = docs_dir.filter(|s| !s.trim().is_empty()) {
            args.extend(["--docs-dir".to_string(), d]);
        }
        if let Some(t) = training_root.filter(|s| !s.trim().is_empty()) {
            args.extend(["--training-root".to_string(), t]);
        }
        if let Some(c) = calibration_dir.filter(|s| !s.trim().is_empty()) {
            args.extend(["--calibration-dir".to_string(), c]);
        }
        if let Some(m) = model_id.filter(|s| !s.trim().is_empty()) {
            args.extend(["--model-id".to_string(), m]);
        }
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn get_calibration_status(
    source_dir: String,
    workspace_dir: String,
    docs_dir: Option<String>,
    training_root: Option<String>,
    calibration_dir: Option<String>,
    model_id: Option<String>,
) -> Result<Value, String> {
    run_blocking(move || {
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend(["calibrate".to_string(), "status".to_string()]);
        if let Some(d) = docs_dir.filter(|s| !s.trim().is_empty()) {
            args.extend(["--docs-dir".to_string(), d]);
        }
        if let Some(t) = training_root.filter(|s| !s.trim().is_empty()) {
            args.extend(["--training-root".to_string(), t]);
        }
        if let Some(c) = calibration_dir.filter(|s| !s.trim().is_empty()) {
            args.extend(["--calibration-dir".to_string(), c]);
        }
        if let Some(m) = model_id.filter(|s| !s.trim().is_empty()) {
            args.extend(["--model-id".to_string(), m]);
        }
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn record_calibration(
    source_dir: String,
    workspace_dir: String,
    calibration_dir: Option<String>,
    repo_slug: String,
    model_id: String,
    operator: String,
    true_positives_found: u32,
    false_positives_rejected: u32,
    pocs_reproduced: u32,
    passed: bool,
    notes: String,
) -> Result<Value, String> {
    run_blocking(move || {
        let slug = validate_calibration_slug(&repo_slug)?;
        let mid = validate_non_blank("model_id", &model_id)?;
        let op = validate_non_blank("operator", &operator)?;
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend([
            "calibrate".to_string(),
            "record".to_string(),
            "--repo".to_string(),
            slug,
            "--model-id".to_string(),
            mid,
            "--operator".to_string(),
            op,
            "--true-positives".to_string(),
            true_positives_found.to_string(),
            "--false-positives-rejected".to_string(),
            false_positives_rejected.to_string(),
            "--pocs-reproduced".to_string(),
            pocs_reproduced.to_string(),
            "--notes".to_string(),
            notes,
        ]);
        if passed {
            args.push("--passed".to_string());
        }
        if let Some(c) = calibration_dir.filter(|s| !s.trim().is_empty()) {
            args.extend(["--calibration-dir".to_string(), c]);
        }
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
async fn run_preflight(
    source_dir: String,
    workspace_dir: String,
    toolchain: String,
) -> Result<Value, String> {
    run_blocking(move || {
        let args = build_preflight_args(&source_dir, &workspace_dir, &toolchain)?;
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
async fn run_stage2_codegraph(
    source_dir: String,
    workspace_dir: String,
    compiler: String,
    scope_paths: Vec<String>,
) -> Result<Value, String> {
    run_blocking(move || {
        let stage2 = build_stage2_args(&source_dir, &workspace_dir, &compiler, &scope_paths)?;
        let ingest = invoke_json(&stage2.ingest)?;
        let analyze = invoke_json(&stage2.analyze)?;
        let export = invoke_json(&stage2.export)?;
        Ok(make_stage2_summary(ingest, analyze, export))
    })
    .await
}

#[tauri::command]
async fn run_graph_query(
    source_dir: String,
    workspace_dir: String,
    operation: String,
    subject: String,
    max_depth: u32,
    max_results: u32,
) -> Result<Value, String> {
    run_blocking(move || {
        let op = validate_query_operation(&operation)?;
        let subj = validate_non_blank("subject", &subject)?;
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend([
            "query".to_string(),
            "--operation".to_string(),
            op,
            "--subject".to_string(),
            subj,
            "--max-depth".to_string(),
            max_depth.to_string(),
            "--max-results".to_string(),
            max_results.to_string(),
        ]);
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
async fn run_embedded_assess(
    source_dir: String,
    workspace_dir: String,
    model: String,
    ollama_endpoint: Option<String>,
) -> Result<Value, String> {
    run_blocking(move || {
        let args = build_embedded_args(
            &source_dir,
            &workspace_dir,
            &model,
            ollama_endpoint.as_deref(),
        )?;
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn record_pass1(
    source_dir: String,
    workspace_dir: String,
    model_id: String,
    summary_text: String,
    candidates_json: String,
    notes: String,
) -> Result<Value, String> {
    run_blocking(move || {
        let mid = validate_non_blank("model_id", &model_id)?;
        let sum = validate_non_blank("summary_text", &summary_text)?;
        let tmp = unique_temp_dir("forge-pass1");
        let summary_file = write_temp_file(&tmp, "pass1-summary.md", &sum)?;
        let candidates_file = write_temp_file(
            &tmp,
            "pass1-candidates.json",
            if candidates_json.trim().is_empty() {
                "[]"
            } else {
                candidates_json.trim()
            },
        )?;
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend([
            "workflow".to_string(),
            "record-pass1".to_string(),
            "--model-id".to_string(),
            mid,
            "--summary-file".to_string(),
            summary_file.to_string_lossy().into_owned(),
            "--candidates-file".to_string(),
            candidates_file.to_string_lossy().into_owned(),
            "--notes".to_string(),
            notes,
        ]);
        let res = invoke_json(&args);
        let _ = fs::remove_dir_all(&tmp);
        res
    })
    .await
}

#[tauri::command]
async fn build_pass2_bundle(
    source_dir: String,
    workspace_dir: String,
    docs_dir: Option<String>,
    allow_partial: bool,
) -> Result<Value, String> {
    run_blocking(move || {
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend(["workflow".to_string(), "build-pass2-bundle".to_string()]);
        if let Some(d) = docs_dir.filter(|s| !s.trim().is_empty()) {
            args.extend(["--docs-dir".to_string(), d]);
        }
        if allow_partial {
            args.push("--allow-partial".to_string());
        }
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn register_finding(
    source_dir: String,
    workspace_dir: String,
    finding_id: String,
    title: String,
    severity: String,
    contract: String,
    file_path: String,
    line: u32,
    root_cause: String,
    impact: String,
    poc_filename: String,
    poc_code: String,
    mitigation_target_file: String,
    mitigation_code: String,
    model_id: String,
) -> Result<Value, String> {
    run_blocking(move || {
        let fid = validate_finding_id(&finding_id)?;
        let sev = validate_severity(&severity)?;
        let poc_name = validate_safe_filename(&poc_filename)?;
        let tmp = unique_temp_dir("forge-finding");
        let poc_path = write_temp_file(&tmp, &poc_name, &poc_code)?;
        let mit_path = write_temp_file(&tmp, "mitigation.sol", &mitigation_code)?;
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend([
            "workflow".to_string(),
            "register-finding".to_string(),
            "--finding-id".to_string(),
            fid,
            "--title".to_string(),
            validate_non_blank("title", &title)?,
            "--severity".to_string(),
            sev,
            "--contract".to_string(),
            validate_non_blank("contract", &contract)?,
            "--file-path".to_string(),
            validate_non_blank("file_path", &file_path)?,
            "--line".to_string(),
            line.max(1).to_string(),
            "--root-cause".to_string(),
            root_cause,
            "--impact".to_string(),
            impact,
            "--poc-file".to_string(),
            poc_path.to_string_lossy().into_owned(),
            "--mitigation-target-file".to_string(),
            validate_non_blank("mitigation_target_file", &mitigation_target_file)?,
            "--mitigation-file".to_string(),
            mit_path.to_string_lossy().into_owned(),
            "--model-id".to_string(),
            validate_non_blank("model_id", &model_id)?,
        ]);
        let res = invoke_json(&args);
        let _ = fs::remove_dir_all(&tmp);
        res
    })
    .await
}

#[tauri::command]
async fn list_findings(workspace_dir: String) -> Result<Vec<FindingDetail>, String> {
    run_blocking(move || list_findings_from_workspace(&workspace_dir)).await
}

#[tauri::command]
async fn run_finding_poc(
    source_dir: String,
    workspace_dir: String,
    finding_id: String,
    toolchain: String,
) -> Result<Value, String> {
    run_blocking(move || {
        let fid = validate_finding_id(&finding_id)?;
        let tc = validate_toolchain(&toolchain)?;
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend([
            "workflow".to_string(),
            "run-poc".to_string(),
            "--finding-id".to_string(),
            fid,
            "--toolchain".to_string(),
            tc,
        ]);
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
async fn verify_finding_mitigation(
    source_dir: String,
    workspace_dir: String,
    finding_id: String,
    toolchain: String,
) -> Result<Value, String> {
    run_blocking(move || {
        let fid = validate_finding_id(&finding_id)?;
        let tc = validate_toolchain(&toolchain)?;
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend([
            "workflow".to_string(),
            "verify-mitigation".to_string(),
            "--finding-id".to_string(),
            fid,
            "--toolchain".to_string(),
            tc,
        ]);
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn adjudicate_finding(
    source_dir: String,
    workspace_dir: String,
    finding_id: String,
    operator: String,
    decision: String,
    rationale: String,
    mitigation_verified: bool,
) -> Result<Value, String> {
    run_blocking(move || {
        let fid = validate_finding_id(&finding_id)?;
        let dec = validate_decision(&decision)?;
        let op = validate_non_blank("operator", &operator)?;
        let rat = validate_non_blank("rationale", &rationale)?;
        let mut args = Vec::new();
        push_common_args(&mut args, &source_dir, &workspace_dir, &[])?;
        args.extend([
            "workflow".to_string(),
            "adjudicate".to_string(),
            "--finding-id".to_string(),
            fid,
            "--operator".to_string(),
            op,
            "--decision".to_string(),
            dec,
            "--rationale".to_string(),
            rat,
        ]);
        if mitigation_verified {
            args.push("--mitigation-verified".to_string());
        }
        invoke_json(&args)
    })
    .await
}

#[tauri::command]
async fn read_stage_reports(workspace_dir: String) -> Result<StageReportsBundle, String> {
    run_blocking(move || read_stage_reports_from_workspace(&workspace_dir)).await
}

#[tauri::command]
async fn read_training_script(
    training_root: Option<String>,
    repo_slug: String,
) -> Result<String, String> {
    run_blocking(move || read_training_script_from_root(training_root.as_deref(), &repo_slug)).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            check_backend,
            get_workflow_status,
            get_calibration_status,
            record_calibration,
            run_preflight,
            run_stage2_codegraph,
            run_graph_query,
            run_embedded_assess,
            record_pass1,
            build_pass2_bundle,
            register_finding,
            list_findings,
            run_finding_poc,
            verify_finding_mitigation,
            adjudicate_finding,
            read_stage_reports,
            read_training_script,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Forge CodeGraph desktop application");
}
