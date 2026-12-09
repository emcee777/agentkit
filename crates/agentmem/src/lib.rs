#![forbid(unsafe_code)]

//! `agentmem` — Local-first procedural memory MCP server and cross-agent `SKILL.md`
//! auditor, linter, and context-aware relevance ranker.

pub mod mcp_server;
pub mod memory;
pub mod skills;

use agentkit_core::agents::{AgentKind, detect_agent_env};
use memory::MemoryStore;
use serde::{Deserialize, Serialize};
use skills::{ScanOptions, resolve_skill_dirs, scan_skills};
use std::fs;
use std::path::{Path, PathBuf};

/// Diagnostic status of the procedural memory store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreDoctorCheck {
    pub path: String,
    pub exists: bool,
    pub healthy: bool,
    pub total_memories: usize,
    pub active_memories: usize,
    pub archived_memories: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Diagnostic status of scanned skill roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillsDoctorCheck {
    pub roots_checked: Vec<String>,
    pub existing_roots: Vec<String>,
    pub total_skills: usize,
    pub valid_skills: usize,
    pub error_count: usize,
    pub warning_count: usize,
}

/// Full `agentmem doctor` diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub version: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_agent_env: Option<String>,
    pub supported_agents: Vec<String>,
    pub store: StoreDoctorCheck,
    pub skills: SkillsDoctorCheck,
}

/// Run local health checks on the memory store and configured/workspace skill directories.
pub fn run_doctor(
    store_path: &Path,
    explicit_skill_dirs: &[PathBuf],
    include_home: bool,
    cwd: &Path,
) -> DoctorReport {
    let store_exists = fs::symlink_metadata(store_path).is_ok();
    let store_check = match MemoryStore::load(store_path) {
        Ok(store) => {
            let stats = store.stats();
            StoreDoctorCheck {
                path: store_path.display().to_string(),
                exists: store_exists,
                healthy: true,
                total_memories: stats.total,
                active_memories: stats.active,
                archived_memories: stats.archived,
                error: None,
            }
        }
        Err(err) => StoreDoctorCheck {
            path: store_path.display().to_string(),
            exists: store_exists,
            healthy: false,
            total_memories: 0,
            active_memories: 0,
            archived_memories: 0,
            error: Some(err),
        },
    };

    let dirs = resolve_skill_dirs(explicit_skill_dirs, include_home, cwd);
    let existing_roots: Vec<String> = dirs
        .iter()
        .filter(|d| {
            fs::symlink_metadata(d)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false)
        })
        .map(|d| d.display().to_string())
        .collect();

    let scan = scan_skills(&dirs, &ScanOptions::default());
    let skills_check = SkillsDoctorCheck {
        roots_checked: scan.scanned_roots,
        existing_roots,
        total_skills: scan.total_skills,
        valid_skills: scan.valid_skills,
        error_count: scan.error_count,
        warning_count: scan.warning_count,
    };

    let ok = store_check.healthy && skills_check.error_count == 0;
    let supported_agents = AgentKind::all()
        .iter()
        .map(|a| a.as_str().to_string())
        .collect();

    DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        ok,
        detected_agent_env: detect_agent_env().map(ToOwned::to_owned),
        supported_agents,
        store: store_check,
        skills: skills_check,
    }
}
