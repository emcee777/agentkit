//! CI & Repository Scanner for shell scripts, Dockerfiles, Makefiles, and GitHub Actions YAML.
//!
//! Emits human-readable diagnostics, structured JSON, or SARIF 2.1.0 for GitHub Code Scanning.

use crate::engine::evaluate_command;
use crate::policy::Policy;
use crate::types::{Decision, EvalContext, Finding};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanFinding {
    pub file: String,
    pub line: usize,
    pub finding: Finding,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub files_scanned: usize,
    pub findings: Vec<ScanFinding>,
}

pub fn scan_paths(paths: &[PathBuf], ctx: &EvalContext, policy: &Policy) -> ScanResult {
    let mut files = Vec::new();
    for p in paths {
        collect_scannable_files(p, &mut files, 0);
    }

    let mut findings = Vec::new();
    for file in &files {
        let Ok(content) = agentkit_core::fs::read_regular_bounded(file, 4 * 1024 * 1024) else {
            continue;
        };
        let extracted = extract_commands_from_file(file, &content);
        for (line_no, snippet) in extracted {
            let report = evaluate_command(&snippet, ctx, policy, false);
            for mut f in report.findings {
                if f.decision >= Decision::Warn {
                    f.line = Some(line_no);
                    findings.push(ScanFinding {
                        file: file.display().to_string(),
                        line: line_no,
                        finding: f,
                    });
                }
            }
        }
    }

    ScanResult {
        files_scanned: files.len(),
        findings,
    }
}

fn collect_scannable_files(path: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 12 {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        if is_scannable_file(path) {
            out.push(path.to_path_buf());
        }
        return;
    }
    if meta.is_dir() {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(
            name,
            ".git"
                | "node_modules"
                | "target"
                | "dist"
                | "build"
                | ".venv"
                | "venv"
                | "__pycache__"
        ) {
            return;
        }
        if let Ok(entries) = fs::read_dir(path) {
            for e in entries.flatten() {
                collect_scannable_files(&e.path(), out, depth + 1);
            }
        }
    }
}

fn is_scannable_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let path_str = path.to_string_lossy();

    matches!(ext, "sh" | "bash" | "zsh" | "ksh")
        || name == "Makefile"
        || name == "makefile"
        || name == "Dockerfile"
        || name.starts_with("Dockerfile.")
        || (path_str.contains(".github/workflows/") && matches!(ext, "yml" | "yaml"))
}

fn extract_commands_from_file(path: &Path, content: &str) -> Vec<(usize, String)> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

    if name == "Dockerfile" || name.starts_with("Dockerfile.") {
        return extract_dockerfile_run_blocks(content);
    }
    if name == "Makefile" || name == "makefile" {
        return extract_makefile_recipes(content);
    }
    if matches!(ext, "yml" | "yaml") {
        return extract_github_actions_run_blocks(content);
    }

    // Shell script: evaluate line-by-line or whole script chunks cleanly
    // Whole-script analysis catches heredocs, while tracking approximate line numbers per non-comment command!
    let mut out = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let start_line = i + 1;
        let mut block = lines[i].to_string();
        // Join backslash-continued lines
        while block.trim_end().ends_with('\\') && i + 1 < lines.len() {
            i += 1;
            block.push('\n');
            block.push_str(lines[i]);
        }
        // Include heredoc body if line opens `<<`
        if block.contains("<<") && !block.contains("<<<") {
            let mut j = i + 1;
            while j < lines.len() && j < i + 200 {
                block.push('\n');
                block.push_str(lines[j]);
                if lines[j].trim() == "EOF"
                    || lines[j].trim() == "END"
                    || lines[j].trim() == "SCRIPT"
                {
                    i = j;
                    break;
                }
                j += 1;
            }
        }
        out.push((start_line, block));
        i += 1;
    }
    out
}

fn extract_dockerfile_run_blocks(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].trim();
        if let Some(rest) = t.strip_prefix("RUN ").or_else(|| t.strip_prefix("run ")) {
            let start_line = i + 1;
            let mut cmd = rest.trim().to_string();
            while cmd.ends_with('\\') && i + 1 < lines.len() {
                cmd.pop();
                i += 1;
                cmd.push(' ');
                cmd.push_str(lines[i].trim());
            }
            out.push((start_line, cmd));
        }
        i += 1;
    }
    out
}

fn extract_makefile_recipes(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if let Some(recipe) = line.strip_prefix('\t') {
            let cleaned = recipe.trim_start_matches(['@', '-', '+']).trim();
            if !cleaned.is_empty() && !cleaned.starts_with('#') {
                out.push((idx + 1, cleaned.to_string()));
            }
        }
    }
    out
}

fn extract_github_actions_run_blocks(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        let indent = lines[i].len() - trimmed.len();
        let rest_opt = trimmed
            .strip_prefix("run:")
            .or_else(|| trimmed.strip_prefix("- run:"));
        if let Some(rest) = rest_opt {
            let start_line = i + 1;
            let rest_t = rest.trim();
            if rest_t == "|" || rest_t == "|-" || rest_t == ">" || rest_t == ">-" {
                let mut block = String::new();
                let mut j = i + 1;
                while j < lines.len() {
                    let l = lines[j];
                    let l_trim = l.trim_start();
                    let l_indent = l.len() - l_trim.len();
                    if !l.trim().is_empty() && l_indent <= indent {
                        break;
                    }
                    block.push_str(l_trim);
                    block.push('\n');
                    j += 1;
                }
                if !block.trim().is_empty() {
                    out.push((start_line, block));
                }
                i = j;
                continue;
            } else if !rest_t.is_empty() {
                out.push((start_line, rest_t.to_string()));
            }
        }
        i += 1;
    }
    out
}

/// Convert ScanResult into SARIF 2.1.0 JSON for GitHub Code Scanning / CI pipelines.
pub fn to_sarif(result: &ScanResult) -> Value {
    let results: Vec<Value> = result
        .findings
        .iter()
        .map(|sf| {
            json!({
                "ruleId": sf.finding.rule_id,
                "level": sf.finding.severity.sarif_level(),
                "message": {
                    "text": format!("{}: {} (Suggestion: {})", sf.finding.title, sf.finding.reason, sf.finding.suggestion)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": sf.file },
                        "region": { "startLine": sf.line }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AgentShield",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/emcee777/agentkit"
                }
            },
            "results": results
        }]
    })
}
