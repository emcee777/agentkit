//! Multi-tool file write/edit safety guard (Write, Edit, MultiEdit, write_file, edit_file).
//!
//! Protects critical system, SSH, cloud credential, shell profile, and agent hook config files
//! from direct non-shell tool writes, AND catches hardcoded live secrets before they hit disk.

use crate::analyzers::filesystem::is_critical_protected_path;
use crate::policy::Policy;
use crate::shell::normalizer::{normalize_lexical_path, resolve_path_str};
use crate::types::{Decision, EvalContext, Finding, PackId, Severity};
use regex::Regex;
use std::sync::OnceLock;

struct SecretPattern {
    id: &'static str,
    label: &'static str,
    regex: Regex,
}

fn secret_patterns() -> &'static [SecretPattern] {
    static PATS: OnceLock<Vec<SecretPattern>> = OnceLock::new();
    PATS.get_or_init(|| {
        vec![
            SecretPattern {
                id: "tool.secret-private-key",
                label: "PEM Private Key",
                regex: Regex::new(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")
                    .unwrap(),
            },
            SecretPattern {
                id: "tool.secret-anthropic-key",
                label: "Anthropic API Key",
                regex: Regex::new(r"\bsk-ant-api[0-9]{2}-[A-Za-z0-9_-]{24,}\b").unwrap(),
            },
            SecretPattern {
                id: "tool.secret-stripe-live",
                label: "Stripe Live Secret Key",
                regex: Regex::new(r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b").unwrap(),
            },
            SecretPattern {
                id: "tool.secret-aws-access-key",
                label: "AWS Access Key ID",
                regex: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap(),
            },
            SecretPattern {
                id: "tool.secret-github-pat",
                label: "GitHub Personal Access Token",
                regex: Regex::new(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b")
                    .unwrap(),
            },
        ]
    })
}

fn looks_like_placeholder(matched: &str) -> bool {
    let lower = matched.to_ascii_lowercase();
    lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("your_key")
        || lower.contains("dummy")
        || lower.contains("xxxxxxxx")
        || lower.contains("00000000")
}

pub fn analyze_file_write(
    file_path: &str,
    content: Option<&str>,
    ctx: &EvalContext,
    policy: &Policy,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let home = normalize_lexical_path(&ctx.home);
    let resolved = resolve_path_str(file_path, &ctx.cwd, &home);
    let res_str = resolved.to_string_lossy();

    // 1. Self-protection & critical protected path guard
    if policy.is_pack_enabled(PackId::SelfProtect) {
        let cfg_dir = normalize_lexical_path(&crate::policy::config_dir(&home));
        let is_self = resolved.starts_with(&cfg_dir)
            || res_str.contains("/.config/agentshield/")
            || res_str.ends_with("/.agentshield.toml")
            || res_str.ends_with("/.claude/settings.json")
            || res_str.ends_with("/.claude/settings.local.json")
            || res_str.ends_with("/.codex/hooks.json")
            || res_str.ends_with("/.gemini/config/hooks.json")
            || res_str.ends_with("/.gemini/settings.json")
            || res_str.ends_with("/.cursor/hooks.json")
            || res_str.ends_with("/.github/hooks/agentshield.json");
        if is_self {
            findings.push(Finding {
                rule_id: "self.tool-write-hook-config".to_string(),
                pack: PackId::SelfProtect,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Blocked direct edit of safety/hook config '{}'", res_str),
                reason: "Direct tool edits to AgentShield policies or agent hook config files are blocked to prevent safety bypass.".to_string(),
                suggestion: "Ask the human user to update hook or policy configuration files directly.".to_string(),
                matched_command: file_path.to_string(),
                line: None,
                origin: "tool:file-write".to_string(),
            });
        }
    }

    if policy.is_pack_enabled(PackId::ToolGuard)
        && is_critical_protected_path(&resolved, &home, &ctx.cwd, policy)
    {
        // Only deny writing to critical credential/system/profile files outside normal project work
        let critical_write = res_str.contains("/.ssh/")
            || res_str.contains("/.aws/")
            || res_str.contains("/.gnupg/")
            || res_str.starts_with("/etc/")
            || res_str.ends_with("/.zshrc")
            || res_str.ends_with("/.bashrc")
            || res_str.ends_with("/.bash_profile")
            || res_str.ends_with("/.netrc")
            || policy.protected_paths.iter().any(|p| {
                let base = p.base_dir.as_deref().unwrap_or(&ctx.cwd);
                resolved.starts_with(resolve_path_str(&p.raw, base, &home))
            });

        if critical_write {
            findings.push(Finding {
                rule_id: "tool.write-critical-path".to_string(),
                pack: PackId::ToolGuard,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Blocked direct write to critical path '{}'", res_str),
                reason: "Writing directly to SSH keys, cloud credentials, shell profiles, or /etc files via file tools is blocked.".to_string(),
                suggestion: "Confirm with the user before modifying critical system or credential files.".to_string(),
                matched_command: file_path.to_string(),
                line: None,
                origin: "tool:file-write".to_string(),
            });
        }
    }

    // 2. Hardcoded live secret guard on written content (UTF-8 boundary-safe up to 1 MiB)
    if policy.is_pack_enabled(PackId::ToolGuard) {
        if let Some(body) = content {
            let max_scan = policy.limits.max_input_bytes;
            let slice = if body.len() > max_scan {
                let mut end = max_scan;
                while end > 0 && !body.is_char_boundary(end) {
                    end -= 1;
                }
                &body[..end]
            } else {
                body
            };
            for pat in secret_patterns() {
                if let Some(m) = pat.regex.find(slice) {
                    if !looks_like_placeholder(m.as_str()) {
                        findings.push(Finding {
                            rule_id: pat.id.to_string(),
                            pack: PackId::ToolGuard,
                            severity: Severity::Critical,
                            decision: Decision::Deny,
                            title: format!("Hardcoded {} detected in write to '{}'", pat.label, file_path),
                            reason: format!(
                                "Writing a live {} directly into '{}' risks leaking credentials into version control or logs.",
                                pat.label, file_path
                            ),
                            suggestion: "Load secrets from environment variables or a secret manager instead of writing them into files.".to_string(),
                            matched_command: format!("write -> {file_path}"),
                            line: None,
                            origin: "tool:file-write".to_string(),
                        });
                        break;
                    }
                }
            }
        }
    }

    findings
}
