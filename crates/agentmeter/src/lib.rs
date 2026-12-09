//! `agentmeter` — pure-Rust, zero-unsafe AI coding agent usage telemetry,
//! real-time spend circuit-breaker hook, and safe multi-profile switcher.

#![forbid(unsafe_code)]

pub mod guard;
pub mod pricing;
pub mod profiles;
pub mod telemetry;

use agentkit_core::agents::AgentKind;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Diagnostic status of a single telemetry source directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySourceStatus {
    pub provider: String,
    pub path: String,
    pub exists: bool,
    pub session_files: usize,
}

/// Comprehensive local health check emitted by `agentmeter doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub pricing_builtin_count: usize,
    pub pricing_override_path: Option<String>,
    pub pricing_override_count: usize,
    pub pricing_error: Option<String>,
    pub telemetry_sources: Vec<TelemetrySourceStatus>,
    pub files_scanned: usize,
    pub records_matched: usize,
    pub parse_errors: usize,
    pub profile_store_path: String,
    pub profile_store_exists: bool,
    pub saved_profiles: usize,
    pub insecure_permission_findings: Vec<String>,
}

/// Run local diagnostics across pricing config, telemetry roots, and profile store permissions.
pub fn run_doctor(
    home: &Path,
    root_override: Option<&Path>,
    store_override: Option<&Path>,
    pricing_override: Option<&Path>,
) -> DoctorReport {
    let pricing_path = pricing_override
        .map(PathBuf::from)
        .unwrap_or_else(|| pricing::PricingTable::default_override_path(home));

    let (pricing_table, pricing_error) = if pricing_override.is_some() || pricing_path.exists() {
        match pricing::PricingTable::load_with_override_file(&pricing_path) {
            Ok(t) => (t, None),
            Err(e) => (pricing::PricingTable::builtin(), Some(e)),
        }
    } else {
        (pricing::PricingTable::builtin(), None)
    };

    let mut telemetry_sources = Vec::new();
    let scan_opts = if let Some(root) = root_override {
        let count = telemetry::count_session_files_with_home(root, home);
        telemetry_sources.push(TelemetrySourceStatus {
            provider: "custom-root".to_string(),
            path: root.display().to_string(),
            exists: root.exists(),
            session_files: count,
        });
        telemetry::ScanOptions::for_root(root.to_path_buf())
    } else {
        for kind in AgentKind::all() {
            for dir in kind.default_session_dirs(home) {
                let count = telemetry::count_session_files_with_home(&dir, home);
                telemetry_sources.push(TelemetrySourceStatus {
                    provider: kind.as_str().to_string(),
                    path: dir.display().to_string(),
                    exists: dir.exists(),
                    session_files: count,
                });
            }
        }
        telemetry::ScanOptions::for_default_home(home)
    };

    let scan = telemetry::scan_usage_with_home(&scan_opts, &pricing_table, home);

    let store_path = store_override
        .map(PathBuf::from)
        .unwrap_or_else(|| profiles::default_profile_store(home));
    let profile_store_exists = store_path.exists();
    let saved_profiles = profiles::list_profiles(&store_path, home, None)
        .map(|v| v.len())
        .unwrap_or(0);
    let insecure_permission_findings = profiles::audit_store_permissions(&store_path);

    let healthy = pricing_error.is_none() && insecure_permission_findings.is_empty();

    DoctorReport {
        healthy,
        pricing_builtin_count: pricing_table.builtin_count(),
        pricing_override_path: pricing_table
            .override_path()
            .map(|p| p.display().to_string()),
        pricing_override_count: pricing_table.override_count(),
        pricing_error,
        telemetry_sources,
        files_scanned: scan.files_scanned,
        records_matched: scan.records.len(),
        parse_errors: scan.parse_errors,
        profile_store_path: store_path.display().to_string(),
        profile_store_exists,
        saved_profiles,
        insecure_permission_findings,
    }
}
