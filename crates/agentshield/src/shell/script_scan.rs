//! Bounded, comment/string-aware inline script & heredoc analyzer.
//!
//! Covers Python, JavaScript/TypeScript (Node/Bun/Deno), Ruby, Perl, PowerShell,
//! and SQL without C FFI or tree-sitter grammars. Runs strictly in O(n) linear time.

use crate::types::{Decision, Finding, PackId, Severity};
use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptLang {
    Python,
    JavaScript,
    Ruby,
    Perl,
    PowerShell,
    Sql,
}

impl ScriptLang {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScriptLang::Python => "python",
            ScriptLang::JavaScript => "javascript",
            ScriptLang::Ruby => "ruby",
            ScriptLang::Perl => "perl",
            ScriptLang::PowerShell => "powershell",
            ScriptLang::Sql => "sql",
        }
    }
}

#[derive(Debug, Clone)]
pub struct InlineScript {
    pub lang: ScriptLang,
    pub code: String,
    pub origin: String,
}

struct ScriptRule {
    id: &'static str,
    pack: PackId,
    severity: Severity,
    decision: Decision,
    title: &'static str,
    reason: &'static str,
    suggestion: &'static str,
    regex: Regex,
}

/// Strip single-line comments so commented-out dangerous examples don't false-positive.
fn strip_line_comments(code: &str, lang: ScriptLang) -> String {
    let mut out = String::with_capacity(code.len());
    let comment_prefix = match lang {
        ScriptLang::Python | ScriptLang::Ruby | ScriptLang::Perl | ScriptLang::PowerShell => "#",
        ScriptLang::JavaScript => "//",
        ScriptLang::Sql => "--",
    };

    let prefix_bytes = comment_prefix.as_bytes();
    for line in code.lines() {
        let mut in_sq = false;
        let mut in_dq = false;
        let mut escaped = false;
        let bytes = line.as_bytes();
        let mut cut = line.len();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if (in_sq || in_dq) && b == b'\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if !in_dq && b == b'\'' {
                in_sq = !in_sq;
                i += 1;
                continue;
            }
            if !in_sq && b == b'"' {
                in_dq = !in_dq;
                i += 1;
                continue;
            }
            if !in_sq && !in_dq && bytes[i..].starts_with(prefix_bytes) {
                cut = i;
                break;
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

/// Check if the FIRST argument inside `func(<arg1>, ...)` unambiguously targets a safe `/tmp/...` literal.
/// Prevents bypasses like `shutil.rmtree("/", ignore_errors="/tmp/x")`.
fn targets_safe_tmp_literal(snippet: &str) -> bool {
    static FIRST_ARG_TMP_RE: OnceLock<Regex> = OnceLock::new();
    let re = FIRST_ARG_TMP_RE.get_or_init(|| {
        Regex::new(r#"(?:\(\s*|\s+)(?:[rR])?['"](/tmp/|/var/tmp/|/private/tmp/)[A-Za-z0-9._/@-]+['"]\s*(?:,|\)|$)"#)
            .unwrap()
    });
    let args_part = snippet
        .find('(')
        .map(|idx| &snippet[idx..])
        .unwrap_or(snippet);
    if let Some(m) = re.find(args_part) {
        if m.start() == 0 {
            let s = m.as_str();
            return !s.contains("..");
        }
    }
    false
}

/// Extract quoted shell strings inside `os.system(...)`, `subprocess.*(...)`, `execSync(...)`, etc.
/// so the main AST shell analyzer can recursively inspect them too!
pub fn extract_nested_shell_calls(script: &InlineScript) -> Vec<String> {
    let cleaned = strip_line_comments(&script.code, script.lang);
    let mut results = Vec::new();
    let re = match script.lang {
        ScriptLang::Python => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(
                    r#"(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_call|check_output))\s*\(\s*(?:[rfbRFB]{0,2})?(?:'([^'\n]{1,512})'|"([^"\n]{1,512})")"#,
                )
                .unwrap()
            })
        }
        ScriptLang::JavaScript => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(
                    r#"(?:execSync|exec|spawnSync)\s*\(\s*(?:'([^'\n]{1,512})'|"([^"\n]{1,512})"|`([^`\n]{1,512})`)"#,
                )
                .unwrap()
            })
        }
        ScriptLang::Ruby => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(
                    r#"(?:Kernel\.)?(?:system|exec)\s*\(?\s*(?:'([^'\n]{1,512})'|"([^"\n]{1,512})")"#,
                )
                .unwrap()
            })
        }
        ScriptLang::Perl => {
            static RE: OnceLock<Regex> = OnceLock::new();
            RE.get_or_init(|| {
                Regex::new(r#"(?:system|exec)\s*\(?\s*(?:'([^'\n]{1,512})'|"([^"\n]{1,512})")"#)
                    .unwrap()
            })
        }
        _ => return results,
    };

    for cap in re.captures_iter(&cleaned) {
        for idx in 1..cap.len() {
            if let Some(m) = cap.get(idx) {
                let s = m.as_str().trim();
                if !s.is_empty() {
                    results.push(s.to_string());
                }
            }
        }
    }
    results
}

pub fn analyze_inline_script(script: &InlineScript) -> Vec<Finding> {
    let cleaned = strip_line_comments(&script.code, script.lang);
    let mut findings = Vec::new();

    match script.lang {
        ScriptLang::Python => {
            static RULES: OnceLock<Vec<ScriptRule>> = OnceLock::new();
            let rules = RULES.get_or_init(|| {
                vec![
                    ScriptRule {
                        id: "fs.python-rmtree",
                        pack: PackId::CoreFilesystem,
                        severity: Severity::High,
                        decision: Decision::Deny,
                        title: "Recursive directory deletion in inline Python",
                        reason: "shutil.rmtree() permanently deletes an entire directory tree without moving files to trash.",
                        suggestion: "Verify the target path is strictly under /tmp or inspect its contents first before deleting.",
                        regex: Regex::new(r#"\bshutil\.rmtree\s*\(([^)\n]*)"#).unwrap(),
                    },
                    ScriptRule {
                        id: "fs.python-path-unlink-root",
                        pack: PackId::CoreFilesystem,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: "Critical/system path deletion in inline Python",
                        reason: "Inline Python deletes files under a protected system or credential path.",
                        suggestion: "Do not delete system, home-root, or credential directories from inline scripts.",
                        regex: Regex::new(
                            r#"\b(?:os\.remove|os\.unlink|os\.rmdir|Path\s*\([^)]*\)\.unlink)\s*\([^)]*(?:/etc/|/usr/|/System/|\.ssh|\.aws|\.gnupg|\.claude/secrets)"#,
                        )
                        .unwrap(),
                    },
                    ScriptRule {
                        id: "db.inline-sql-drop",
                        pack: PackId::Database,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: "Destructive SQL DDL inside inline Python",
                        reason: "Inline Python executes DROP TABLE/DATABASE/SCHEMA or TRUNCATE TABLE.",
                        suggestion: "Use reversible migrations or take a verified backup before dropping tables or schemas.",
                        regex: Regex::new(
                            r#"(?i)\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE)\b"#,
                        )
                        .unwrap(),
                    },
                ]
            });

            for rule in rules {
                for m in rule.regex.find_iter(&cleaned) {
                    if rule.id == "fs.python-rmtree" && targets_safe_tmp_literal(m.as_str()) {
                        continue;
                    }
                    findings.push(Finding {
                        rule_id: rule.id.to_string(),
                        pack: rule.pack,
                        severity: rule.severity,
                        decision: rule.decision,
                        title: rule.title.to_string(),
                        reason: rule.reason.to_string(),
                        suggestion: rule.suggestion.to_string(),
                        matched_command: m.as_str().trim().to_string(),
                        line: None,
                        origin: script.origin.clone(),
                    });
                    break;
                }
            }
        }
        ScriptLang::JavaScript => {
            static RULES: OnceLock<Vec<ScriptRule>> = OnceLock::new();
            let rules = RULES.get_or_init(|| {
                vec![
                    ScriptRule {
                        id: "fs.node-rm-recursive",
                        pack: PackId::CoreFilesystem,
                        severity: Severity::High,
                        decision: Decision::Deny,
                        title: "Recursive filesystem deletion in inline JavaScript/Node",
                        reason: "fs.rmSync/rm/rmdirSync with recursive: true permanently removes directory trees.",
                        suggestion: "Target a verified temporary directory under /tmp or review files before deleting.",
                        regex: Regex::new(
                            r#"\b(?:fs\.|fsp\.|promises\.)?(?:rmSync|rm|rmdirSync)\s*\([^)]*recursive\s*:\s*true"#,
                        )
                        .unwrap(),
                    },
                    ScriptRule {
                        id: "db.inline-sql-drop",
                        pack: PackId::Database,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: "Destructive SQL DDL inside inline JavaScript",
                        reason: "Inline script contains DROP DATABASE/SCHEMA/TABLE or TRUNCATE TABLE.",
                        suggestion: "Use explicit migrations and verify backups before running destructive DDL.",
                        regex: Regex::new(
                            r#"(?i)\b(?:DROP\s+(?:DATABASE|SCHEMA|TABLE)|TRUNCATE\s+TABLE)\b"#,
                        )
                        .unwrap(),
                    },
                ]
            });

            for rule in rules {
                for m in rule.regex.find_iter(&cleaned) {
                    if rule.id == "fs.node-rm-recursive" && targets_safe_tmp_literal(m.as_str()) {
                        continue;
                    }
                    findings.push(Finding {
                        rule_id: rule.id.to_string(),
                        pack: rule.pack,
                        severity: rule.severity,
                        decision: rule.decision,
                        title: rule.title.to_string(),
                        reason: rule.reason.to_string(),
                        suggestion: rule.suggestion.to_string(),
                        matched_command: m.as_str().trim().to_string(),
                        line: None,
                        origin: script.origin.clone(),
                    });
                    break;
                }
            }
        }
        ScriptLang::Ruby => {
            static RE: OnceLock<Regex> = OnceLock::new();
            let re = RE.get_or_init(|| Regex::new(r#"\bFileUtils\.rm_rf\s*\(?([^\n)]*)"#).unwrap());
            for m in re.find_iter(&cleaned) {
                if !targets_safe_tmp_literal(m.as_str()) {
                    findings.push(Finding {
                        rule_id: "fs.ruby-rm-rf".to_string(),
                        pack: PackId::CoreFilesystem,
                        severity: Severity::High,
                        decision: Decision::Deny,
                        title: "Recursive deletion via FileUtils.rm_rf in inline Ruby".to_string(),
                        reason: "FileUtils.rm_rf recursively removes files without confirmation."
                            .to_string(),
                        suggestion:
                            "Verify the path is a temporary directory under /tmp before deleting."
                                .to_string(),
                        matched_command: m.as_str().trim().to_string(),
                        line: None,
                        origin: script.origin.clone(),
                    });
                    break;
                }
            }
        }
        ScriptLang::Perl => {
            static RE: OnceLock<Regex> = OnceLock::new();
            let re = RE
                .get_or_init(|| Regex::new(r#"\b(?:rmtree|remove_tree)\s*\(?([^\n)]*)"#).unwrap());
            for m in re.find_iter(&cleaned) {
                if !targets_safe_tmp_literal(m.as_str()) {
                    findings.push(Finding {
                        rule_id: "fs.perl-rmtree".to_string(),
                        pack: PackId::CoreFilesystem,
                        severity: Severity::High,
                        decision: Decision::Deny,
                        title: "Recursive deletion via rmtree in inline Perl".to_string(),
                        reason:
                            "File::Path::rmtree recursively removes directories without recovery."
                                .to_string(),
                        suggestion: "Restrict recursive deletion to verified /tmp paths."
                            .to_string(),
                        matched_command: m.as_str().trim().to_string(),
                        line: None,
                        origin: script.origin.clone(),
                    });
                    break;
                }
            }
        }
        ScriptLang::PowerShell => {
            static RE: OnceLock<Regex> = OnceLock::new();
            let re = RE.get_or_init(|| {
                Regex::new(r#"(?i)\b(?:Remove-Item|ri|rm|del)\b[^\n]*(?:-Recurse|-Force)[^\n]*(?:-Force|-Recurse)"#).unwrap()
            });
            if let Some(m) = re.find(&cleaned) {
                findings.push(Finding {
                    rule_id: "fs.powershell-remove-item".to_string(),
                    pack: PackId::CoreFilesystem,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: "Recursive forced deletion in PowerShell".to_string(),
                    reason: "Remove-Item -Recurse -Force permanently deletes directory trees."
                        .to_string(),
                    suggestion: "Use -WhatIf first to preview affected paths.".to_string(),
                    matched_command: m.as_str().trim().to_string(),
                    line: None,
                    origin: script.origin.clone(),
                });
            }
        }
        ScriptLang::Sql => {
            findings.extend(crate::analyzers::database::analyze_sql_text(
                &cleaned,
                &script.origin,
            ));
        }
    }

    findings
}
