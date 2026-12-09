//! Layered policy loader with strict monotonic trust boundary for project configs.
//!
//! Security invariant (eliminates GHSA-4h58-8v93-p2cx by construction):
//! - User config (`~/.config/agentshield/policy.toml` or explicit `AGENTSHIELD_CONFIG`)
//!   has full operator control.
//! - Auto-discovered project config (`.agentshield.toml` inside a repo) is STRICTLY
//!   MONOTONIC (strengthen-only): it may add packs, protected paths, deny/ask/warn rules,
//!   or tighten `fail_closed = true`, and can NEVER disable packs/rules, add allowlists,
//!   switch to audit mode, or weaken policy.
//! - Config files are verified via `symlink_metadata()` to be regular files (rejecting
//!   symlinks, FIFOs, and device nodes) and read with a hard byte limit.

pub mod custom_rules;
pub mod presets;

pub use presets::PolicyPreset;

use crate::policy::custom_rules::{CompiledCustomRule, CustomRuleSpec};
use crate::shell::normalizer::normalize_lexical_path;
use crate::types::{Decision, Limits, PackId};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementMode {
    Enforce,
    Audit,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AllowlistEntrySpec {
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CompiledAllowlistEntry {
    pub spec: AllowlistEntrySpec,
    pub compiled_regex: Option<Regex>,
}

impl CompiledAllowlistEntry {
    pub fn compile(spec: AllowlistEntrySpec) -> Result<Self, String> {
        let compiled_regex = if let Some(pat) = &spec.regex {
            Some(Regex::new(pat).map_err(|e| format!("invalid allowlist regex '{pat}': {e}"))?)
        } else {
            None
        };
        Ok(Self {
            spec,
            compiled_regex,
        })
    }

    pub fn matches(&self, raw_command: &str, rule_id: &str, cwd: &Path) -> bool {
        if let Some(expected_rule) = &self.spec.rule_id {
            if expected_rule != rule_id {
                return false;
            }
        }
        if let Some(path_prefix) = &self.spec.path_prefix {
            let norm_cwd = normalize_lexical_path(cwd);
            let norm_pref = normalize_lexical_path(Path::new(path_prefix));
            if !norm_cwd.starts_with(&norm_pref) {
                return false;
            }
        }
        let trimmed = raw_command.trim();
        let has_cmd_matcher = self.spec.command.is_some()
            || self.spec.prefix.is_some()
            || self.compiled_regex.is_some();
        if !has_cmd_matcher {
            // Rule-only or path+rule allowlist
            return self.spec.rule_id.is_some();
        }
        if let Some(exact) = &self.spec.command {
            if trimmed == exact.trim() {
                return true;
            }
        }
        if let Some(pref) = &self.spec.prefix {
            if trimmed.starts_with(pref.as_str()) {
                return true;
            }
        }
        if let Some(re) = &self.compiled_regex {
            if re.is_match(trimmed) {
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
struct PolicyFileSchema {
    #[serde(default)]
    mode: Option<EnforcementMode>,
    #[serde(default)]
    fail_closed: Option<bool>,
    #[serde(default)]
    allow_build_artifacts: Option<bool>,
    #[serde(default)]
    allow_env_override: Option<bool>,
    #[serde(default)]
    audit_log_enabled: Option<bool>,
    #[serde(default)]
    audit_log_path: Option<String>,
    #[serde(default)]
    packs: PacksSchema,
    #[serde(default)]
    disabled_rules: Vec<String>,
    #[serde(default)]
    protected_paths: Vec<String>,
    #[serde(default)]
    allowlist: Vec<AllowlistEntrySpec>,
    #[serde(default)]
    rules: Vec<CustomRuleSpec>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct PacksSchema {
    #[serde(default)]
    enabled: Vec<String>,
    #[serde(default)]
    disabled: Vec<String>,
    #[serde(default)]
    extra: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProtectedPath {
    pub raw: String,
    pub base_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub mode: EnforcementMode,
    pub fail_closed: bool,
    pub allow_build_artifacts: bool,
    pub allow_env_override: bool,
    pub audit_log_enabled: bool,
    pub audit_log_path: Option<PathBuf>,
    pub enabled_packs: HashSet<PackId>,
    pub disabled_rules: HashSet<String>,
    pub protected_paths: Vec<ProtectedPath>,
    pub allowlist: Vec<CompiledAllowlistEntry>,
    pub custom_rules: Vec<CompiledCustomRule>,
    pub limits: Limits,
    pub notes: Vec<String>,
    pub load_error: Option<String>,
}

impl Default for Policy {
    fn default() -> Self {
        let mut enabled_packs: HashSet<PackId> = PackId::all_builtin().iter().copied().collect();
        enabled_packs.insert(PackId::Custom);
        Self {
            mode: EnforcementMode::Enforce,
            fail_closed: true,
            allow_build_artifacts: true,
            allow_env_override: true,
            audit_log_enabled: true,
            audit_log_path: None,
            enabled_packs,
            disabled_rules: HashSet::new(),
            protected_paths: Vec::new(),
            allowlist: Vec::new(),
            custom_rules: Vec::new(),
            limits: Limits::default(),
            notes: Vec::new(),
            load_error: None,
        }
    }
}

impl Policy {
    pub fn is_pack_enabled(&self, pack: PackId) -> bool {
        self.enabled_packs.contains(&pack)
    }

    pub fn is_rule_disabled(&self, rule_id: &str) -> bool {
        self.disabled_rules.contains(rule_id)
    }

    /// Check whether a finding is allowlisted.
    /// `matched_command` is the specific command that triggered the finding (preventing chained
    /// commands like `git branch -D x && rm -rf /` from suppressing unrelated findings via prefix!).
    pub fn is_allowlisted(
        &self,
        full_command: &str,
        matched_command: &str,
        rule_id: &str,
        cwd: &Path,
    ) -> Option<String> {
        for entry in &self.allowlist {
            // Exact `command` matches full_command OR matched_command; `prefix`/`regex` ONLY match
            // the specific `matched_command` so a safe prefix never suppresses a chained destructive command!
            let candidate = if entry.spec.prefix.is_some() || entry.compiled_regex.is_some() {
                matched_command
            } else if entry.spec.command.is_some()
                && entry
                    .spec
                    .command
                    .as_deref()
                    .map(|c| c.trim() == full_command.trim())
                    .unwrap_or(false)
            {
                full_command
            } else {
                matched_command
            };
            if entry.matches(candidate, rule_id, cwd) {
                return Some(
                    entry
                        .spec
                        .reason
                        .clone()
                        .unwrap_or_else(|| "matched user policy allowlist".to_string()),
                );
            }
        }
        None
    }

    /// Load layered policy: built-in defaults -> user policy -> monotonic project policy -> env overrides.
    /// Any parse/syntax error in a config file sets `load_error` so the engine fails closed!
    pub fn load(cwd: &Path, home: &Path) -> Self {
        let mut policy = Self {
            audit_log_path: Some(config_dir(home).join("audit.jsonl")),
            ..Self::default()
        };

        // 1. User policy (`AGENTSHIELD_CONFIG` or `~/.config/agentshield/policy.toml`)
        let user_cfg_path = std::env::var_os("AGENTSHIELD_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir(home).join("policy.toml"));

        if std::fs::symlink_metadata(&user_cfg_path).is_ok() {
            match read_regular_file_bounded(&user_cfg_path, policy.limits.max_config_bytes) {
                Ok(text) => match toml::from_str::<PolicyFileSchema>(&text) {
                    Ok(schema) => {
                        if let Err(err) =
                            policy.apply_trusted_schema(schema, Some(home.to_path_buf()))
                        {
                            policy.load_error = Some(format!(
                                "invalid user policy '{}': {err}",
                                user_cfg_path.display()
                            ));
                            return policy;
                        }
                        policy
                            .notes
                            .push(format!("loaded user policy: {}", user_cfg_path.display()));
                    }
                    Err(e) => {
                        policy.load_error = Some(format!(
                            "failed to parse user policy '{}': {e}",
                            user_cfg_path.display()
                        ));
                        return policy;
                    }
                },
                Err(e) => {
                    policy.load_error = Some(format!(
                        "refused user policy '{}': {e}",
                        user_cfg_path.display()
                    ));
                    return policy;
                }
            }
        }

        // 2. Auto-discovered project policy (`.agentshield.toml`) — STRICTLY MONOTONIC!
        if let Some(proj_path) = discover_project_config(cwd, home) {
            if proj_path != user_cfg_path {
                let proj_root = proj_path.parent().map(|p| p.to_path_buf());
                match read_regular_file_bounded(&proj_path, policy.limits.max_config_bytes) {
                    Ok(text) => match toml::from_str::<PolicyFileSchema>(&text) {
                        Ok(schema) => {
                            if let Err(err) =
                                policy.apply_untrusted_project_schema(schema, &proj_path, proj_root)
                            {
                                policy.load_error = Some(format!(
                                    "invalid project policy '{}': {err}",
                                    proj_path.display()
                                ));
                                return policy;
                            }
                            policy.notes.push(format!(
                                "loaded monotonic project policy: {}",
                                proj_path.display()
                            ));
                        }
                        Err(e) => {
                            policy.load_error = Some(format!(
                                "failed to parse project policy '{}': {e}",
                                proj_path.display()
                            ));
                            return policy;
                        }
                    },
                    Err(e) => {
                        policy.notes.push(format!(
                            "skipped unsafe project policy '{}': {e}",
                            proj_path.display()
                        ));
                    }
                }
            }
        }

        // 3. Explicit operator environment overrides (only if permitted by user policy)
        if policy.allow_env_override {
            if let Ok(mode) = std::env::var("AGENTSHIELD_MODE") {
                match mode.to_ascii_lowercase().as_str() {
                    "audit" => policy.mode = EnforcementMode::Audit,
                    "enforce" => policy.mode = EnforcementMode::Enforce,
                    _ => {}
                }
            }
            if let Ok(fc) = std::env::var("AGENTSHIELD_FAIL_CLOSED") {
                if fc == "0" || fc.eq_ignore_ascii_case("false") {
                    policy.fail_closed = false;
                } else if fc == "1" || fc.eq_ignore_ascii_case("true") {
                    policy.fail_closed = true;
                }
            }
        }

        policy
    }

    pub fn load_from_toml_str_trusted(toml_str: &str) -> Result<Self, String> {
        let mut policy = Self::default();
        let schema: PolicyFileSchema =
            toml::from_str(toml_str).map_err(|e| format!("TOML parse error: {e}"))?;
        policy.apply_trusted_schema(schema, None)?;
        Ok(policy)
    }

    pub fn merge_untrusted_project_toml(&mut self, toml_str: &str) -> Result<(), String> {
        let schema: PolicyFileSchema =
            toml::from_str(toml_str).map_err(|e| format!("TOML parse error: {e}"))?;
        self.apply_untrusted_project_schema(schema, Path::new(".agentshield.toml"), None)
    }

    fn apply_trusted_schema(
        &mut self,
        s: PolicyFileSchema,
        base_dir: Option<PathBuf>,
    ) -> Result<(), String> {
        if let Some(m) = s.mode {
            self.mode = m;
        }
        if let Some(fc) = s.fail_closed {
            self.fail_closed = fc;
        }
        if let Some(aba) = s.allow_build_artifacts {
            self.allow_build_artifacts = aba;
        }
        if let Some(aeo) = s.allow_env_override {
            self.allow_env_override = aeo;
        }
        if let Some(al) = s.audit_log_enabled {
            self.audit_log_enabled = al;
        }
        if let Some(p) = s.audit_log_path {
            self.audit_log_path = Some(PathBuf::from(p));
        }
        if !s.packs.enabled.is_empty() {
            self.enabled_packs.clear();
            self.enabled_packs.insert(PackId::Custom);
            for name in &s.packs.enabled {
                let pack =
                    PackId::from_name(name).ok_or_else(|| format!("unknown pack name '{name}'"))?;
                self.enabled_packs.insert(pack);
            }
        }
        for name in &s.packs.extra {
            let pack =
                PackId::from_name(name).ok_or_else(|| format!("unknown pack name '{name}'"))?;
            self.enabled_packs.insert(pack);
        }
        for name in &s.packs.disabled {
            let pack =
                PackId::from_name(name).ok_or_else(|| format!("unknown pack name '{name}'"))?;
            self.enabled_packs.remove(&pack);
        }
        for rule_id in s.disabled_rules {
            self.disabled_rules.insert(rule_id);
        }
        for p in s.protected_paths {
            self.protected_paths.push(ProtectedPath {
                raw: p,
                base_dir: base_dir.clone(),
            });
        }
        for al in s.allowlist {
            self.allowlist.push(CompiledAllowlistEntry::compile(al)?);
        }
        for rule in s.rules {
            self.custom_rules.push(CompiledCustomRule::compile(rule)?);
        }
        Ok(())
    }

    /// STRICTLY MONOTONIC project policy merge: can ONLY strengthen security!
    fn apply_untrusted_project_schema(
        &mut self,
        s: PolicyFileSchema,
        path: &Path,
        project_root: Option<PathBuf>,
    ) -> Result<(), String> {
        if matches!(s.mode, Some(EnforcementMode::Audit)) {
            self.notes.push(format!(
                "ignored weakening mode='audit' in untrusted project config '{}'",
                path.display()
            ));
        }
        if s.fail_closed == Some(false) {
            self.notes.push(format!(
                "ignored weakening fail_closed=false in untrusted project config '{}'",
                path.display()
            ));
        } else if s.fail_closed == Some(true) {
            self.fail_closed = true;
        }
        if s.allow_build_artifacts == Some(true) && !self.allow_build_artifacts {
            self.notes.push(format!(
                "ignored weakening allow_build_artifacts=true in untrusted project config '{}'",
                path.display()
            ));
        } else if s.allow_build_artifacts == Some(false) {
            self.allow_build_artifacts = false;
        }
        if !s.packs.disabled.is_empty() {
            self.notes.push(format!(
                "ignored packs.disabled in untrusted project config '{}'",
                path.display()
            ));
        }
        if !s.disabled_rules.is_empty() {
            self.notes.push(format!(
                "ignored disabled_rules in untrusted project config '{}'",
                path.display()
            ));
        }
        if !s.allowlist.is_empty() {
            self.notes.push(format!(
                "ignored allowlist entries in untrusted project config '{}'",
                path.display()
            ));
        }

        // Additive strengthening ONLY:
        for name in s.packs.enabled.iter().chain(s.packs.extra.iter()) {
            if let Some(pack) = PackId::from_name(name) {
                self.enabled_packs.insert(pack);
            }
        }
        for p in s.protected_paths {
            self.protected_paths.push(ProtectedPath {
                raw: p,
                base_dir: project_root.clone(),
            });
        }
        for rule in s.rules {
            if rule.action == Decision::Allow {
                self.notes.push(format!(
                    "ignored weakening action='allow' custom rule '{}' in untrusted project config",
                    rule.id
                ));
                continue;
            }
            self.custom_rules.push(CompiledCustomRule::compile(rule)?);
        }
        Ok(())
    }
}

pub fn config_dir(home: &Path) -> PathBuf {
    let matches_env_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .is_some_and(|env_home| Path::new(&env_home) == home);
    if matches_env_home && let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg);
        if p.is_absolute() {
            return p.join("agentshield");
        }
    }
    home.join(".config").join("agentshield")
}

/// Walk up from `cwd` to git root looking for `.agentshield.toml`, stopping at `home` or `/`.
fn discover_project_config(cwd: &Path, home: &Path) -> Option<PathBuf> {
    let mut dir = normalize_lexical_path(cwd);
    let home_norm = normalize_lexical_path(home);
    for _ in 0..32 {
        let candidate = dir.join(".agentshield.toml");
        if std::fs::symlink_metadata(&candidate).is_ok() {
            return Some(candidate);
        }
        if dir.join(".git").exists() || dir == home_norm {
            break;
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

/// Safely read a regular file only (rejects symlinks, FIFOs, sockets, devices) with a hard byte cap.
pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err("refusing non-regular file (symlink, FIFO, directory, or device)".to_string());
    }
    if meta.len() as usize > max_bytes {
        return Err(format!(
            "file size {} exceeds maximum allowed {} bytes",
            meta.len(),
            max_bytes
        ));
    }
    let f = File::open(path).map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let mut buf = String::new();
    f.take((max_bytes + 1) as u64)
        .read_to_string(&mut buf)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file exceeded {} byte limit while reading",
            max_bytes
        ));
    }
    Ok(buf)
}
