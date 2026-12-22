use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackendHealth {
    pub available: bool,
    pub mode: String,
    pub command: String,
    pub version: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SidecarSpec {
    pub program: String,
    pub prefix_args: Vec<String>,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingDetail {
    pub finding: Value,
    pub poc_code: String,
    pub mitigation_code: String,
    pub poc_receipt: Option<Value>,
    pub mitigation_receipt: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StageReportsBundle {
    pub preflight: Option<Value>,
    pub codegraph_report: Option<Value>,
    pub embedded_report: Option<Value>,
    pub pass1: Option<Value>,
    pub pass2_bundle_present: bool,
}

const ALLOWED_TOOLCHAINS: &[&str] = &["auto", "foundry", "hardhat"];
const ALLOWED_SEVERITIES: &[&str] = &["informational", "low", "medium", "high", "critical"];
const ALLOWED_DECISIONS: &[&str] = &["validated", "disproved"];
const ALLOWED_QUERY_OPS: &[&str] = &[
    "callers",
    "callees",
    "state-access",
    "external-calls",
    "privileged",
    "dependencies",
    "upgrade-paths",
];
const ALLOWED_CALIBRATION_SLUGS: &[&str] = &["thunder-loan", "t-swap", "boss-bridge"];

pub fn validate_non_blank(name: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{name} must not be blank"));
    }
    Ok(trimmed.to_string())
}

pub fn validate_finding_id(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("finding_id must be 1-64 characters".to_string());
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err("finding_id must not be empty".to_string());
    };
    if !first.is_ascii_alphanumeric() {
        return Err("finding_id must start with an ASCII letter or digit".to_string());
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err("finding_id may only contain ASCII letters, digits, '_' and '-'".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn validate_safe_filename(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("poc_filename must be 1-128 characters".to_string());
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err("poc_filename must not be empty".to_string());
    };
    if !first.is_ascii_alphanumeric() {
        return Err("poc_filename must start with an ASCII letter or digit".to_string());
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
        return Err("poc_filename contains unsafe characters".to_string());
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage2Args {
    pub ingest: Vec<String>,
    pub analyze: Vec<String>,
    pub export: Vec<String>,
}

pub fn validate_choice(name: &str, value: &str, allowed: &[&str]) -> Result<String, String> {
    let normalized = value.trim().to_ascii_lowercase();
    if allowed.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(format!(
            "unsupported {name} '{value}'; expected one of: {}",
            allowed.join(", ")
        ))
    }
}

pub fn validate_toolchain(value: &str) -> Result<String, String> {
    validate_choice("toolchain", value, ALLOWED_TOOLCHAINS)
}

pub fn validate_severity(value: &str) -> Result<String, String> {
    validate_choice("severity", value, ALLOWED_SEVERITIES)
}

pub fn validate_decision(value: &str) -> Result<String, String> {
    validate_choice("decision", value, ALLOWED_DECISIONS)
}

pub fn validate_query_operation(value: &str) -> Result<String, String> {
    validate_choice("operation", value, ALLOWED_QUERY_OPS)
}

pub fn validate_calibration_slug(value: &str) -> Result<String, String> {
    validate_choice("repo_slug", value, ALLOWED_CALIBRATION_SLUGS)
}

pub fn discover_sidecar() -> SidecarSpec {
    if let Ok(explicit) = std::env::var("FORGE_CODEGRAPH_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return SidecarSpec {
                program: trimmed.to_string(),
                prefix_args: vec![],
                mode: "env-binary".to_string(),
            };
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate_name = if cfg!(windows) {
                "forge-codegraph.exe"
            } else {
                "forge-codegraph"
            };
            let sibling = dir.join(candidate_name);
            if sibling.is_file() {
                return SidecarSpec {
                    program: sibling.to_string_lossy().into_owned(),
                    prefix_args: vec![],
                    mode: "bundled-sidecar".to_string(),
                };
            }
        }
    }

    if Command::new("forge-codegraph")
        .arg("--help")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return SidecarSpec {
            program: "forge-codegraph".to_string(),
            prefix_args: vec![],
            mode: "path-cli".to_string(),
        };
    }

    let python = if Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        "python3"
    } else {
        "python"
    };

    SidecarSpec {
        program: python.to_string(),
        prefix_args: vec!["-m".to_string(), "forge_codegraph.cli".to_string()],
        mode: "python-module".to_string(),
    }
}

pub fn check_backend() -> BackendHealth {
    let spec = discover_sidecar();
    let display = if spec.prefix_args.is_empty() {
        spec.program.clone()
    } else {
        format!("{} {}", spec.program, spec.prefix_args.join(" "))
    };
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.prefix_args).arg("--help");
    match cmd.output() {
        Ok(out) if out.status.success() => BackendHealth {
            available: true,
            mode: spec.mode,
            command: display,
            version: "forge-codegraph CLI ready".to_string(),
            error: None,
        },
        Ok(out) => BackendHealth {
            available: false,
            mode: spec.mode,
            command: display,
            version: String::new(),
            error: Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        },
        Err(err) => BackendHealth {
            available: false,
            mode: spec.mode,
            command: display,
            version: String::new(),
            error: Some(err.to_string()),
        },
    }
}

pub fn push_common_args(
    args: &mut Vec<String>,
    source_dir: &str,
    workspace_dir: &str,
    scope_paths: &[String],
) -> Result<(), String> {
    let src = validate_non_blank("source_dir", source_dir)?;
    let ws = validate_non_blank("workspace_dir", workspace_dir)?;
    args.push("--source".to_string());
    args.push(src);
    args.push("--workspace".to_string());
    args.push(ws);
    for raw in scope_paths {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            args.push("--scope-path".to_string());
            args.push(trimmed.to_string());
        }
    }
    args.push("--json".to_string());
    Ok(())
}

pub fn build_preflight_args(
    source_dir: &str,
    workspace_dir: &str,
    toolchain: &str,
) -> Result<Vec<String>, String> {
    let tc = validate_toolchain(toolchain)?;
    let mut args = Vec::new();
    push_common_args(&mut args, source_dir, workspace_dir, &[])?;
    args.extend(["preflight".to_string(), "--toolchain".to_string(), tc]);
    Ok(args)
}

pub fn build_stage2_args(
    source_dir: &str,
    workspace_dir: &str,
    compiler: &str,
    scope_paths: &[String],
) -> Result<Stage2Args, String> {
    let solc = validate_non_blank("compiler", compiler)?;
    let mut ingest = Vec::new();
    push_common_args(&mut ingest, source_dir, workspace_dir, scope_paths)?;
    ingest.extend([
        "fresh-ingest".to_string(),
        "--compiler".to_string(),
        solc,
        "--require-preflight".to_string(),
    ]);

    // Pass identical --scope-path flags to analyze so it stays coherent with ingest.
    let mut analyze = Vec::new();
    push_common_args(&mut analyze, source_dir, workspace_dir, scope_paths)?;
    analyze.push("analyze".to_string());

    let mut export = Vec::new();
    push_common_args(&mut export, source_dir, workspace_dir, &[])?;
    export.push("export-report".to_string());

    Ok(Stage2Args {
        ingest,
        analyze,
        export,
    })
}

pub fn build_embedded_args(
    source_dir: &str,
    workspace_dir: &str,
    model: &str,
    ollama_endpoint: Option<&str>,
) -> Result<Vec<String>, String> {
    let model_id = validate_non_blank("embedding model", model)?;
    let mut args = Vec::new();
    push_common_args(&mut args, source_dir, workspace_dir, &[])?;
    args.extend(["embedded-assess".to_string(), "--model".to_string(), model_id]);
    if let Some(ep) = ollama_endpoint.map(str::trim).filter(|s| !s.is_empty()) {
        args.extend(["--ollama-endpoint".to_string(), ep.to_string()]);
    }
    Ok(args)
}

pub fn invoke_json(args: &[String]) -> Result<Value, String> {
    let spec = discover_sidecar();
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.prefix_args).args(args);
    let output = cmd
        .output()
        .map_err(|err| format!("failed to execute forge-codegraph sidecar: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("sidecar exited with status {}", output.status)
        };
        return Err(detail);
    }
    serde_json::from_str::<Value>(&stdout)
        .map_err(|err| format!("sidecar returned invalid JSON ({err}): {stdout}"))
}

pub fn write_temp_file(dir: &Path, filename: &str, content: &str) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|err| format!("failed to create temp dir: {err}"))?;
    let path = dir.join(filename);
    let mut file = fs::File::create(&path).map_err(|err| format!("failed to create temp file: {err}"))?;
    file.write_all(content.as_bytes())
        .map_err(|err| format!("failed to write temp file: {err}"))?;
    Ok(path)
}

fn read_json_optional(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str::<Value>(&text).ok()
}

pub fn read_stage_reports_from_workspace(workspace_dir: &str) -> Result<StageReportsBundle, String> {
    let ws = PathBuf::from(validate_non_blank("workspace_dir", workspace_dir)?);
    let sidecar = ws.join(".forge-codegraph");
    Ok(StageReportsBundle {
        preflight: read_json_optional(&sidecar.join("preflight").join("latest.json")),
        codegraph_report: read_json_optional(
            &sidecar.join("reports").join("codegraph-findings-and-gaps.json"),
        ),
        embedded_report: read_json_optional(
            &sidecar.join("reports").join("embedded-assessment.json"),
        ),
        pass1: read_json_optional(&sidecar.join("workflow").join("pass1-audit.json")),
        pass2_bundle_present: sidecar
            .join("workflow")
            .join("pass2-synthesis-bundle.json")
            .is_file(),
    })
}

pub fn list_findings_from_workspace(workspace_dir: &str) -> Result<Vec<FindingDetail>, String> {
    let ws = PathBuf::from(validate_non_blank("workspace_dir", workspace_dir)?);
    let findings_dir = ws.join(".forge-codegraph").join("workflow").join("findings");
    if !findings_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(&findings_dir)
        .map_err(|err| format!("failed to read findings dir: {err}"))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    entries.sort();

    let mut out = Vec::new();
    for dir in entries {
        let Some(finding) = read_json_optional(&dir.join("finding.json")) else {
            continue;
        };
        let poc_code = finding
            .get("poc_path")
            .and_then(Value::as_str)
            .and_then(|p| fs::read_to_string(p).ok())
            .unwrap_or_default();
        let mitigation_code = finding
            .get("mitigation_path")
            .and_then(Value::as_str)
            .and_then(|p| fs::read_to_string(p).ok())
            .unwrap_or_default();
        out.push(FindingDetail {
            finding,
            poc_code,
            mitigation_code,
            poc_receipt: read_json_optional(&dir.join("poc-receipt.json")),
            mitigation_receipt: read_json_optional(&dir.join("mitigation-receipt.json")),
        });
    }
    Ok(out)
}

pub fn read_training_script_from_root(
    training_root: Option<&str>,
    repo_slug: &str,
) -> Result<String, String> {
    let slug = validate_calibration_slug(repo_slug)?;
    let root = training_root
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let script_path = root
        .join("training")
        .join("video-scripts")
        .join(format!("{slug}-script.md"));
    fs::read_to_string(&script_path).map_err(|err| {
        format!(
            "training script not found at {}: {err}",
            script_path.display()
        )
    })
}

pub fn make_stage2_summary(
    ingest: Value,
    analyze: Value,
    export: Value,
) -> Value {
    json!({
        "ingest": ingest,
        "analyze": analyze,
        "export": export
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_finding_ids_and_rejects_traversal() {
        assert_eq!(validate_finding_id("F-001").unwrap(), "F-001");
        assert!(validate_finding_id("../escape").is_err());
        assert!(validate_finding_id("").is_err());
        assert!(validate_finding_id("-bad").is_err());
    }

    #[test]
    fn validates_choices() {
        assert_eq!(validate_toolchain("AUTO").unwrap(), "auto");
        assert!(validate_toolchain("truffle").is_err());
        assert_eq!(validate_severity("high").unwrap(), "high");
        assert!(validate_severity("urgent").is_err());
        assert_eq!(validate_decision("validated").unwrap(), "validated");
        assert!(validate_decision("maybe").is_err());
        assert_eq!(validate_query_operation("external-calls").unwrap(), "external-calls");
        assert!(validate_query_operation("drop-table").is_err());
        assert_eq!(validate_calibration_slug("thunder-loan").unwrap(), "thunder-loan");
        assert!(validate_calibration_slug("../../etc").is_err());
    }

    #[test]
    fn stage2_passes_matching_scope_paths_to_ingest_and_analyze() {
        let scopes = vec!["src".to_string(), "contracts".to_string()];
        let stage2 = build_stage2_args("/repo", "/ws", "/bin/solc-0.8.20", &scopes).unwrap();
        assert!(stage2.ingest.contains(&"--require-preflight".to_string()));
        assert_eq!(
            stage2
                .ingest
                .windows(2)
                .filter(|w| w[0] == "--scope-path")
                .count(),
            2
        );
        assert_eq!(
            stage2
                .analyze
                .windows(2)
                .filter(|w| w[0] == "--scope-path")
                .count(),
            2
        );
        assert!(stage2.export.contains(&"export-report".to_string()));
    }

    #[test]
    fn embedded_args_support_customer_selected_model_and_endpoint() {
        let args = build_embedded_args(
            "/repo",
            "/ws",
            "nomic-embed-text",
            Some("http://127.0.0.1:11434"),
        )
        .unwrap();
        assert!(args.contains(&"nomic-embed-text".to_string()));
        assert!(args.contains(&"--ollama-endpoint".to_string()));
        assert!(build_embedded_args("/repo", "/ws", "   ", None).is_err());
    }

    #[test]
    fn loads_stage_reports_and_findings_from_workspace() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path();
        let wf = ws.join(".forge-codegraph").join("workflow");
        let fdir = wf.join("findings").join("F-001");
        let reports = ws.join(".forge-codegraph").join("reports");
        fs::create_dir_all(&fdir).unwrap();
        fs::create_dir_all(&reports).unwrap();

        let poc_path = fdir.join("poc.t.sol");
        let mit_path = fdir.join("patched.sol");
        fs::write(&poc_path, "contract Poc {}").unwrap();
        fs::write(&mit_path, "contract Patched {}").unwrap();
        fs::write(
            fdir.join("finding.json"),
            serde_json::to_string(&json!({
                "finding_id": "F-001",
                "title": "Storage collision",
                "poc_path": poc_path.to_string_lossy(),
                "mitigation_path": mit_path.to_string_lossy(),
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            reports.join("codegraph-findings-and-gaps.json"),
            serde_json::to_string(&json!({"summary": {"finding_count": 0}})).unwrap(),
        )
        .unwrap();

        let bundle = read_stage_reports_from_workspace(&ws.to_string_lossy()).unwrap();
        assert!(bundle.codegraph_report.is_some());
        assert!(!bundle.pass2_bundle_present);

        let findings = list_findings_from_workspace(&ws.to_string_lossy()).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].poc_code, "contract Poc {}");
        assert_eq!(findings[0].mitigation_code, "contract Patched {}");
    }

    #[test]
    fn reads_training_script_and_rejects_bad_slug() {
        let tmp = tempfile::tempdir().unwrap();
        let sdir = tmp.path().join("training").join("video-scripts");
        fs::create_dir_all(&sdir).unwrap();
        fs::write(sdir.join("thunder-loan-script.md"), "# Thunder Loan").unwrap();

        let text = read_training_script_from_root(
            Some(&tmp.path().to_string_lossy()),
            "thunder-loan",
        )
        .unwrap();
        assert_eq!(text, "# Thunder Loan");
        assert!(
            read_training_script_from_root(Some(&tmp.path().to_string_lossy()), "../secret")
                .is_err()
        );
    }
}
