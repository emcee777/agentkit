//! Custom declarative TOML rules (structured argv matchers + linear-time regexes).

use crate::shell::normalizer::NormalizedCommand;
use crate::types::{Decision, Finding, PackId, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CustomRuleSpec {
    pub id: String,
    #[serde(default = "default_decision")]
    pub action: Decision,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default)]
    pub title: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub suggestion: Option<String>,
    /// Match normalized executable basename (e.g., "psql", "tmux", "git").
    #[serde(default)]
    pub program: Option<String>,
    /// All of these substrings/tokens must appear in the command's arguments.
    #[serde(default)]
    pub args_contain: Vec<String>,
    /// At least one of these tokens must appear in the command's arguments.
    #[serde(default)]
    pub args_any: Vec<String>,
    /// None of these tokens may appear in the command's arguments (e.g., "--dry-run").
    #[serde(default)]
    pub args_not_contain: Vec<String>,
    /// Optional linear-time Rust regex matched against the normalized command raw string.
    #[serde(default)]
    pub pattern: Option<String>,
}

fn default_decision() -> Decision {
    Decision::Deny
}

fn default_severity() -> Severity {
    Severity::High
}

#[derive(Debug, Clone)]
pub struct CompiledCustomRule {
    pub spec: CustomRuleSpec,
    pub compiled_regex: Option<Regex>,
}

fn arg_matches_positive(arg: &str, needle: &str) -> bool {
    if needle.starts_with("--") {
        if needle.contains('=') {
            arg == needle
        } else {
            arg == needle
                || (arg.starts_with(needle) && arg.as_bytes().get(needle.len()) == Some(&b'='))
        }
    } else if needle.starts_with('-') && needle.len() == 2 {
        arg == needle
            || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains(&needle[1..]))
    } else if needle.starts_with('-') {
        arg == needle
    } else {
        arg == needle || arg.contains(needle)
    }
}

fn arg_matches_exclusion(arg: &str, excl: &str) -> bool {
    if excl.starts_with('-') {
        // Exclusions (e.g. `--dry-run`, `-n`, `--dry-run=client`) MUST match exact flag tokens
        // so `--dry-run=none`, `--no-verify`, or `feature-name` can NEVER spoof an exemption!
        arg == excl
    } else {
        arg == excl || arg.contains(excl)
    }
}

impl CompiledCustomRule {
    pub fn compile(spec: CustomRuleSpec) -> Result<Self, String> {
        let compiled_regex = if let Some(pat) = &spec.pattern {
            Some(
                Regex::new(pat)
                    .map_err(|e| format!("invalid regex in custom rule '{}': {e}", spec.id))?,
            )
        } else {
            None
        };
        if spec.program.is_none() && compiled_regex.is_none() {
            return Err(format!(
                "custom rule '{}' must specify at least 'program' or 'pattern'",
                spec.id
            ));
        }
        Ok(Self {
            spec,
            compiled_regex,
        })
    }

    pub fn matches_command(&self, cmd: &NormalizedCommand) -> bool {
        if cmd.is_lookup_only {
            return false;
        }
        if let Some(prog) = &self.spec.program {
            if cmd.program != *prog {
                return false;
            }
        }
        if !self.spec.args_contain.is_empty() {
            for needle in &self.spec.args_contain {
                if !cmd
                    .args
                    .iter()
                    .any(|a| arg_matches_positive(&a.value, needle))
                {
                    return false;
                }
            }
        }
        if !self.spec.args_any.is_empty() {
            let any_hit = self.spec.args_any.iter().any(|needle| {
                cmd.args
                    .iter()
                    .any(|a| arg_matches_positive(&a.value, needle))
            });
            if !any_hit {
                return false;
            }
        }
        if !self.spec.args_not_contain.is_empty() {
            for excl in &self.spec.args_not_contain {
                if cmd
                    .args
                    .iter()
                    .any(|a| arg_matches_exclusion(&a.value, excl))
                {
                    return false;
                }
            }
        }
        if let Some(re) = &self.compiled_regex {
            if !re.is_match(&cmd.raw) {
                return false;
            }
        }
        true
    }

    pub fn to_finding(&self, cmd: &NormalizedCommand) -> Finding {
        Finding {
            rule_id: format!("custom.{}", self.spec.id),
            pack: PackId::Custom,
            severity: self.spec.severity,
            decision: self.spec.action,
            title: self
                .spec
                .title
                .clone()
                .unwrap_or_else(|| format!("Custom rule '{}'", self.spec.id)),
            reason: self.spec.reason.clone(),
            suggestion: self.spec.suggestion.clone().unwrap_or_else(|| {
                "Review this command against your AgentShield policy.".to_string()
            }),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        }
    }
}
