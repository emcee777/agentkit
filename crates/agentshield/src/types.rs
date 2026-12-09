//! Core domain types for AgentShield.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Hard resource bounds that guarantee O(n) execution and prevent DoS/timeout bypasses.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum raw input size in bytes (1 MiB).
    pub max_input_bytes: usize,
    /// Maximum AST / subshell / wrapper / base64 recursion depth.
    pub max_recursion_depth: usize,
    /// Maximum number of parsed commands evaluated per invocation.
    pub max_commands: usize,
    /// Maximum heredoc body size analyzed in bytes (256 KiB).
    pub max_heredoc_bytes: usize,
    /// Maximum policy config file size in bytes (512 KiB).
    pub max_config_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 1024 * 1024,
            max_recursion_depth: 16,
            max_commands: 2048,
            max_heredoc_bytes: 256 * 1024,
            max_config_bytes: 512 * 1024,
        }
    }
}

/// Severity of a detected risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }
}

/// Policy enforcement decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Warn,
    Ask,
    Deny,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Warn => "warn",
            Decision::Ask => "ask",
            Decision::Deny => "deny",
        }
    }
}

/// Logical rule pack category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackId {
    CoreFilesystem,
    CoreGit,
    Database,
    Containers,
    Kubernetes,
    CloudIac,
    NetworkSecrets,
    System,
    SelfProtect,
    ToolGuard,
    ExfilSupplyChain,
    Custom,
    Runtime,
}

impl PackId {
    pub fn as_str(&self) -> &'static str {
        match self {
            PackId::CoreFilesystem => "core.filesystem",
            PackId::CoreGit => "core.git",
            PackId::Database => "database",
            PackId::Containers => "containers",
            PackId::Kubernetes => "kubernetes",
            PackId::CloudIac => "cloud_iac",
            PackId::NetworkSecrets => "network_secrets",
            PackId::System => "system",
            PackId::SelfProtect => "self_protect",
            PackId::ToolGuard => "tool_guard",
            PackId::ExfilSupplyChain => "exfil_supply_chain",
            PackId::Custom => "custom",
            PackId::Runtime => "runtime",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "core.filesystem" | "filesystem" | "fs" => Some(PackId::CoreFilesystem),
            "core.git" | "git" => Some(PackId::CoreGit),
            "database" | "db" | "sql" => Some(PackId::Database),
            "containers" | "docker" | "podman" => Some(PackId::Containers),
            "kubernetes" | "k8s" | "kubectl" | "helm" => Some(PackId::Kubernetes),
            "cloud_iac" | "cloud" | "iac" | "terraform" | "aws" | "gcp" | "azure" => {
                Some(PackId::CloudIac)
            }
            "network_secrets" | "network" | "secrets" => Some(PackId::NetworkSecrets),
            "system" | "process" => Some(PackId::System),
            "self_protect" | "self-protect" => Some(PackId::SelfProtect),
            "tool_guard" | "tool-guard" | "files" => Some(PackId::ToolGuard),
            "exfil_supply_chain" | "exfil" | "supply_chain" | "supply-chain" | "macos_disk" => {
                Some(PackId::ExfilSupplyChain)
            }
            "custom" => Some(PackId::Custom),
            _ => None,
        }
    }

    pub fn all_builtin() -> &'static [PackId] {
        &[
            PackId::CoreFilesystem,
            PackId::CoreGit,
            PackId::Database,
            PackId::Containers,
            PackId::Kubernetes,
            PackId::CloudIac,
            PackId::NetworkSecrets,
            PackId::System,
            PackId::SelfProtect,
            PackId::ToolGuard,
            PackId::ExfilSupplyChain,
        ]
    }
}

/// A single structured rule match produced by an analyzer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub pack: PackId,
    pub severity: Severity,
    pub decision: Decision,
    pub title: String,
    pub reason: String,
    pub suggestion: String,
    pub matched_command: String,
    /// Optional line number (used in CI file scan mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Context where finding originated (e.g., "command", "heredoc:python", "base64-pipe", "subshell").
    pub origin: String,
}

/// Context passed into evaluation.
#[derive(Debug, Clone)]
pub struct EvalContext {
    pub cwd: PathBuf,
    pub home: PathBuf,
    pub agent: String,
    pub session_id: Option<String>,
    /// Environment hints available for variable resolution if safe.
    pub env_tmpdir: Option<String>,
}

impl EvalContext {
    pub fn from_env(cwd: Option<PathBuf>) -> Self {
        let cwd = cwd
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("/"));
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/root"));
        let env_tmpdir = std::env::var("TMPDIR").ok();
        Self {
            cwd,
            home,
            agent: "cli".to_string(),
            session_id: None,
            env_tmpdir,
        }
    }
}

/// A single normalized command trace entry for `agentshield explain`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracedCommand {
    pub raw: String,
    pub program: String,
    pub args: Vec<String>,
    pub wrappers: Vec<String>,
    pub virtual_cwd: Option<String>,
    pub origin: String,
    pub safe_temp_vars: Vec<String>,
    pub redirects: Vec<String>,
}

/// Complete evaluation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub decision: Decision,
    pub findings: Vec<Finding>,
    pub primary_finding: Option<Finding>,
    pub traced_commands: Vec<TracedCommand>,
    pub parse_warnings: Vec<String>,
    pub indeterminate: bool,
    pub approved_by: Option<String>,
    pub approval_code: Option<String>,
    pub command_sha256: String,
    pub elapsed_us: u64,
    pub policy_notes: Vec<String>,
    pub metadata: BTreeMap<String, String>,
}
