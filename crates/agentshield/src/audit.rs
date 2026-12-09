//! Bounded, rotating append-only JSONL audit log and forensic analytics.
//!
//! Avoids SQLite write-lock contention and multi-gigabyte prune stalls (fixes dcg #695).
//! Rotates automatically at 10 MiB (`audit.jsonl` -> `audit.jsonl.1`) in O(1).
//! Forensic readers strictly reject symlinks/FIFOs/devices, cap memory to `MAX_AUDIT_BYTES`,
//! and tolerate malformed JSON lines or corrupted UTF-8 bytes without panicking.

use crate::types::EvalReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_AUDIT_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts_epoch: u64,
    pub ts_iso: String,
    pub agent: String,
    pub tool: String,
    pub cwd: String,
    pub decision: String,
    pub rule_id: Option<String>,
    pub severity: Option<String>,
    pub command_sha256: String,
    pub command_preview: String,
    pub elapsed_us: u64,
    pub approved_by: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub p50: u64,
    pub p95: u64,
    pub max: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditStats {
    pub total_events: usize,
    pub malformed_lines: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    pub allow_count: usize,
    pub warn_count: usize,
    pub ask_count: usize,
    pub deny_count: usize,
    pub other_count: usize,
    pub rule_breakdown: BTreeMap<String, usize>,
    pub agent_breakdown: BTreeMap<String, usize>,
    pub latency_us: LatencyStats,
}

pub fn append_entry(
    path: &Path,
    agent: &str,
    tool: &str,
    cwd: &Path,
    command_preview: &str,
    report: &EvalReport,
) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    // Reject symlinked audit logs to prevent arbitrary file overwrite/clobbering.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_file() {
            return;
        }
        if meta.len() >= MAX_AUDIT_BYTES {
            let rotated = path.with_extension("jsonl.1");
            let _ = fs::rename(path, rotated);
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let entry = AuditEntry {
        ts_epoch: now,
        ts_iso: format_utc_rfc3339(now),
        agent: agent.to_string(),
        tool: tool.to_string(),
        cwd: cwd.display().to_string(),
        decision: report.decision.as_str().to_string(),
        rule_id: report.primary_finding.as_ref().map(|f| f.rule_id.clone()),
        severity: report
            .primary_finding
            .as_ref()
            .map(|f| f.severity.as_str().to_string()),
        command_sha256: report.command_sha256.clone(),
        command_preview: command_preview.chars().take(200).collect(),
        elapsed_us: report.elapsed_us,
        approved_by: report.approved_by.clone(),
    };

    if let Ok(line) = serde_json::to_string(&entry) {
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            if f.metadata()
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

/// Safely read bounded raw bytes from a regular audit JSONL file (rejecting symlinks/FIFOs/devices)
/// and parse line-by-line without panicking on invalid UTF-8 or malformed JSON.
pub fn read_entries_bounded(
    path: &Path,
    since_epoch: Option<u64>,
) -> (Vec<AuditEntry>, usize, bool) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (Vec::new(), 0, false);
    };
    if !meta.file_type().is_file() {
        return (Vec::new(), 0, false);
    }
    let Ok(f) = File::open(path) else {
        return (Vec::new(), 0, false);
    };
    if !f
        .metadata()
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
    {
        return (Vec::new(), 0, false);
    }

    let cap = (MAX_AUDIT_BYTES + 1024) as usize;
    let mut raw = Vec::new();
    if f.take((cap as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
    {
        return (Vec::new(), 0, false);
    }

    let truncated = raw.len() > cap;
    if truncated {
        raw.truncate(cap);
    }

    let mut entries = Vec::new();
    let mut malformed_lines = 0usize;

    for raw_line in raw.split(|&b| b == b'\n') {
        let trimmed_bytes = trim_ascii_bytes(raw_line);
        if trimmed_bytes.is_empty() {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(trimmed_bytes) else {
            malformed_lines += 1;
            continue;
        };
        match serde_json::from_str::<AuditEntry>(line_str) {
            Ok(entry) => {
                if let Some(cutoff) = since_epoch {
                    if entry.ts_epoch < cutoff {
                        continue;
                    }
                }
                entries.push(entry);
            }
            Err(_) => {
                malformed_lines += 1;
            }
        }
    }

    (entries, malformed_lines, truncated)
}

fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

pub fn read_recent(path: &Path, limit: usize) -> Vec<AuditEntry> {
    let (mut entries, _, _) = read_entries_bounded(path, None);
    if entries.len() > limit {
        entries.drain(0..entries.len() - limit);
    }
    entries
}

/// Parse a relative lookback duration such as `24h`, `7d`, `30d`, `15m`, `60s`, or `2w` into seconds.
pub fn parse_since_duration(spec: &str) -> Result<u64, String> {
    let s = spec.trim();
    if s.len() < 2 {
        return Err(format!(
            "invalid --since duration '{spec}' (expected e.g. 24h, 7d, 30d)"
        ));
    }
    let unit_idx = s.len() - 1;
    if !s.is_char_boundary(unit_idx) {
        return Err(format!(
            "invalid --since duration '{spec}' (expected e.g. 24h, 7d, 30d)"
        ));
    }
    let num_str = &s[..unit_idx];
    let unit = s[unit_idx..].to_ascii_lowercase();
    let count: u64 = num_str.parse().map_err(|_| {
        format!(
            "invalid --since duration '{spec}': '{num_str}' is not a valid non-negative integer"
        )
    })?;
    let mult: u64 = match unit.as_str() {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => {
            return Err(format!(
                "invalid --since unit '{unit}' in '{spec}' (supported: s, m, h, d, w)"
            ));
        }
    };
    count
        .checked_mul(mult)
        .ok_or_else(|| format!("--since duration '{spec}' overflows u64 seconds"))
}

/// Compute nearest-rank percentile on a sorted slice (0 for empty slices, zero panics).
fn percentile_sorted(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (sorted.len().saturating_mul(pct)).div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Compute forensic analytics over parsed audit entries.
pub fn compute_stats(
    entries: &[AuditEntry],
    malformed_lines: usize,
    truncated: bool,
    since: Option<String>,
) -> AuditStats {
    let mut stats = AuditStats {
        total_events: entries.len(),
        malformed_lines,
        truncated,
        since,
        ..AuditStats::default()
    };

    let mut latencies: Vec<u64> = Vec::with_capacity(entries.len());
    for e in entries {
        match e.decision.to_ascii_lowercase().as_str() {
            "allow" => stats.allow_count += 1,
            "warn" => stats.warn_count += 1,
            "ask" => stats.ask_count += 1,
            "deny" => stats.deny_count += 1,
            _ => stats.other_count += 1,
        }
        if let Some(rule_id) = &e.rule_id {
            if !rule_id.is_empty() {
                *stats.rule_breakdown.entry(rule_id.clone()).or_insert(0) += 1;
            }
        }
        let agent_key = if e.agent.is_empty() {
            "unknown".to_string()
        } else {
            e.agent.clone()
        };
        *stats.agent_breakdown.entry(agent_key).or_insert(0) += 1;
        latencies.push(e.elapsed_us);
    }

    latencies.sort_unstable();
    stats.latency_us = LatencyStats {
        p50: percentile_sorted(&latencies, 50),
        p95: percentile_sorted(&latencies, 95),
        max: latencies.last().copied().unwrap_or(0),
    };

    stats
}

/// Read an audit log safely with optional `--since` filter and compute `AuditStats`.
pub fn analyze_log(
    path: &Path,
    since_spec: Option<&str>,
    now_epoch: u64,
) -> Result<AuditStats, String> {
    let since_epoch = match since_spec {
        Some(spec) => {
            let secs = parse_since_duration(spec)?;
            Some(now_epoch.saturating_sub(secs))
        }
        None => None,
    };
    let (entries, malformed, truncated) = read_entries_bounded(path, since_epoch);
    Ok(compute_stats(
        &entries,
        malformed,
        truncated,
        since_spec.map(|s| s.to_string()),
    ))
}

/// Render `AuditStats` as a readable terminal forensic summary table.
pub fn format_stats_table(stats: &AuditStats) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let window = stats.since.as_deref().unwrap_or("all time");
    let _ = writeln!(
        out,
        "════════════════════════════════════════════════════════════"
    );
    let _ = writeln!(
        out,
        "  AgentShield Forensic Audit Analytics (window: {window})"
    );
    let _ = writeln!(
        out,
        "════════════════════════════════════════════════════════════"
    );
    let _ = writeln!(out, "  Total events:   {}", stats.total_events);
    let _ = writeln!(out, "  Deny:           {}", stats.deny_count);
    let _ = writeln!(out, "  Ask:            {}", stats.ask_count);
    let _ = writeln!(out, "  Warn:           {}", stats.warn_count);
    let _ = writeln!(out, "  Allow:          {}", stats.allow_count);
    if stats.other_count > 0 {
        let _ = writeln!(out, "  Other:          {}", stats.other_count);
    }
    if stats.malformed_lines > 0 {
        let _ = writeln!(
            out,
            "  Malformed:      {} skipped line(s)",
            stats.malformed_lines
        );
    }
    if stats.truncated {
        let _ = writeln!(
            out,
            "  Note:           audit file exceeded 10 MiB safety cap (bounded read)"
        );
    }
    let _ = writeln!(
        out,
        "  Latency (µs):   p50={}  p95={}  max={}",
        stats.latency_us.p50, stats.latency_us.p95, stats.latency_us.max
    );

    if !stats.rule_breakdown.is_empty() {
        let _ = writeln!(
            out,
            "\n  Rule Breakdown:\n  {:<36} {:>8}",
            "RULE ID", "COUNT"
        );
        let _ = writeln!(out, "  {}", "─".repeat(45));
        let mut rules: Vec<(&String, &usize)> = stats.rule_breakdown.iter().collect();
        rules.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (rule, count) in rules {
            let _ = writeln!(out, "  {:<36} {:>8}", rule, count);
        }
    }

    if !stats.agent_breakdown.is_empty() {
        let _ = writeln!(
            out,
            "\n  Agent Breakdown:\n  {:<36} {:>8}",
            "AGENT", "EVENTS"
        );
        let _ = writeln!(out, "  {}", "─".repeat(45));
        let mut agents: Vec<(&String, &usize)> = stats.agent_breakdown.iter().collect();
        agents.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for (agent, count) in agents {
            let _ = writeln!(out, "  {:<36} {:>8}", agent, count);
        }
    }

    let _ = writeln!(
        out,
        "════════════════════════════════════════════════════════════"
    );
    out
}

/// Zero-dependency RFC 3339 UTC timestamp formatter (Howard Hinnant's civil-from-days algorithm).
pub fn format_utc_rfc3339(epoch_secs: u64) -> String {
    let secs_of_day = (epoch_secs % 86400) as u32;
    let h = secs_of_day / 3600;
    let m = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;

    let z = (epoch_secs / 86400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };

    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}
