//! Bounded, rotating append-only JSONL audit log and forensic analytics.
//!
//! Avoids SQLite write-lock contention and multi-gigabyte prune stalls (fixes dcg #695).
//! Rotates automatically at 10 MiB (`audit.jsonl` -> `audit.jsonl.1`) in O(1).
//! Forensic readers strictly reject symlinks/FIFOs/devices, cap memory to `MAX_AUDIT_BYTES`,
//! and tolerate malformed JSON lines or corrupted UTF-8 bytes without panicking.

use crate::types::EvalReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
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
    let home = agentkit_core::fs::home_dir();
    append_entry_inner(
        path,
        &home,
        MAX_AUDIT_BYTES,
        agent,
        tool,
        cwd,
        command_preview,
        report,
    );
}

#[allow(clippy::too_many_arguments)]
fn append_entry_inner(
    path: &Path,
    home: &Path,
    max_bytes: u64,
    agent: &str,
    tool: &str,
    cwd: &Path,
    command_preview: &str,
    report: &EvalReport,
) {
    if prepare_audit_parent_dir(path, home).is_err() {
        return;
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

    let Ok(line) = serde_json::to_string(&entry) else {
        return;
    };

    if let Some(mut f) = open_audit_for_append(path, max_bytes) {
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(unix)]
fn unix_o_nofollow() -> Option<i32> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        Some(0x0100)
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x"
        )
    ))]
    {
        Some(0o400_000)
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        Some(0o100_000)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "aarch64",
                target_arch = "arm"
            )
        )
    )))]
    {
        None
    }
}

fn create_dir_mode_0700(dir: &Path) -> Result<(), String> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir)
                .map_err(|se| format!("cannot stat '{}': {se}", dir.display()))?;
            if meta.file_type().is_dir() {
                Ok(())
            } else {
                Err(format!(
                    "refusing non-directory or symlink at '{}'",
                    dir.display()
                ))
            }
        }
        Err(e) => Err(format!("cannot create directory '{}': {e}", dir.display())),
    }
}

#[cfg(unix)]
fn tighten_dir_permissions_fd(dir: &Path, pre_meta: &fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    if (pre_meta.permissions().mode() & 0o077) == 0 {
        return Ok(());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    if let Some(flag) = unix_o_nofollow() {
        opts.custom_flags(flag);
    }
    let f = opts
        .open(dir)
        .map_err(|e| format!("cannot open audit dir '{}': {e}", dir.display()))?;
    let fd_meta = f
        .metadata()
        .map_err(|e| format!("cannot fstat audit dir '{}': {e}", dir.display()))?;
    if !fd_meta.file_type().is_dir()
        || fd_meta.dev() != pre_meta.dev()
        || fd_meta.ino() != pre_meta.ino()
    {
        return Err(format!(
            "refusing audit dir '{}' after symlink/inode race",
            dir.display()
        ));
    }
    f.set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot tighten permissions on '{}': {e}", dir.display()))
}

#[cfg(unix)]
fn should_tighten_outside_parent(parent: &Path) -> bool {
    let temp_dir = std::env::temp_dir();
    if parent == Path::new("/")
        || parent == Path::new("/tmp")
        || parent == Path::new("/private/tmp")
        || parent == temp_dir
    {
        return false;
    }
    if let (Ok(cp), Ok(ct)) = (fs::canonicalize(parent), fs::canonicalize(&temp_dir))
        && (cp == ct
            || cp == Path::new("/")
            || cp == Path::new("/tmp")
            || cp == Path::new("/private/tmp"))
    {
        return false;
    }
    true
}

fn ensure_home_audit_dir_component(
    cur: &Path,
    home: &Path,
    canon_home: Option<&Path>,
) -> Result<(), String> {
    match fs::symlink_metadata(cur) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let allowed_in_home = canon_home.is_some_and(|ch| {
                    fs::canonicalize(cur).is_ok_and(|cc| cc.starts_with(ch) && cc.is_dir())
                });
                if !allowed_in_home {
                    return Err(format!(
                        "refusing symlinked audit parent directory '{}' escaping home '{}'",
                        cur.display(),
                        home.display()
                    ));
                }
            } else if !meta.file_type().is_dir() {
                return Err(format!(
                    "expected directory at '{}', found non-directory",
                    cur.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_dir_mode_0700(cur),
        Err(e) => Err(format!("cannot stat '{}': {e}", cur.display())),
    }
}

/// Validate and create the parent directory for `audit.jsonl` with `0700` permissions on Unix,
/// refusing symlinked parent directories escaping `$HOME`, `..` traversal, or non-directories.
fn prepare_audit_parent_dir(path: &Path, home: &Path) -> Result<(), String> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refusing parent-traversal '..' in audit path '{}'",
            path.display()
        ));
    }

    let Some(parent) = path.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }

    let canon_home = fs::canonicalize(home).ok();
    let in_home_walk: Option<(PathBuf, PathBuf)> = if let Ok(rel) = parent.strip_prefix(home) {
        Some((home.to_path_buf(), rel.to_path_buf()))
    } else if let Some(ch) = canon_home.as_ref() {
        parent
            .strip_prefix(ch)
            .ok()
            .map(|rel| (ch.clone(), rel.to_path_buf()))
    } else {
        None
    };

    if let Some((base, rel)) = in_home_walk {
        let mut cur = base;
        for comp in rel.components() {
            match comp {
                Component::CurDir => continue,
                Component::Normal(seg) => {
                    cur.push(seg);
                    ensure_home_audit_dir_component(&cur, home, canon_home.as_deref())?;
                }
                _ => {
                    return Err(format!(
                        "refusing unexpected component in audit parent '{}'",
                        parent.display()
                    ));
                }
            }
        }

        #[cfg(unix)]
        if !rel.as_os_str().is_empty() {
            let meta = fs::symlink_metadata(parent)
                .map_err(|e| format!("cannot stat '{}': {e}", parent.display()))?;
            if meta.file_type().is_dir() {
                tighten_dir_permissions_fd(parent, &meta)?;
            } else if meta.file_type().is_symlink() {
                let target = fs::canonicalize(parent)
                    .map_err(|e| format!("cannot canonicalize '{}': {e}", parent.display()))?;
                let inside_home = canon_home
                    .as_deref()
                    .is_some_and(|ch| target.starts_with(ch) && target != ch);
                if inside_home {
                    let target_meta = fs::symlink_metadata(&target)
                        .map_err(|e| format!("cannot stat '{}': {e}", target.display()))?;
                    if target_meta.file_type().is_dir() {
                        tighten_dir_permissions_fd(&target, &target_meta)?;
                    }
                }
            }
        }

        return Ok(());
    }

    // Outside `$HOME`: walk every component of `parent`, allowing only top-level OS root
    // symlinks (such as `/var -> /private/var` or `/tmp -> /private/tmp` on macOS) and
    // rejecting all deeper symlinks or non-directory ancestors.
    let is_absolute = parent.is_absolute();
    let mut cur = PathBuf::new();
    let mut normal_depth = 0usize;
    for comp in parent.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Path::new("/")),
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(format!(
                    "refusing parent-traversal '..' in audit parent '{}'",
                    parent.display()
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                normal_depth += 1;
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            if is_absolute && normal_depth == 1 {
                                if !fs::metadata(&cur).is_ok_and(|m| m.is_dir()) {
                                    return Err(format!(
                                        "expected directory at '{}'",
                                        cur.display()
                                    ));
                                }
                            } else {
                                return Err(format!(
                                    "refusing symlinked audit parent directory '{}'",
                                    cur.display()
                                ));
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(format!(
                                "expected directory at '{}', found non-directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        create_dir_mode_0700(&cur)?;
                    }
                    Err(e) => return Err(format!("cannot stat '{}': {e}", cur.display())),
                }
            }
        }
    }

    #[cfg(unix)]
    if should_tighten_outside_parent(parent) {
        let meta = fs::symlink_metadata(parent)
            .map_err(|e| format!("cannot stat '{}': {e}", parent.display()))?;
        if meta.file_type().is_dir() {
            tighten_dir_permissions_fd(parent, &meta)?;
        }
    }

    Ok(())
}

fn verify_and_harden_audit_file(f: &File, expected_pre: Option<&fs::Metadata>) -> bool {
    let Ok(fd_meta) = f.metadata() else {
        return false;
    };
    if !fd_meta.file_type().is_file() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if let Some(pre) = expected_pre
            && (fd_meta.dev() != pre.dev() || fd_meta.ino() != pre.ino())
        {
            return false;
        }
        // Tighten any existing regular file that has group/other or execute bits via fchmod(fd)
        // so it can never chmod through a symlink.
        if (fd_meta.permissions().mode() & 0o177) != 0
            && f.set_permissions(fs::Permissions::from_mode(0o600))
                .is_err()
        {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = expected_pre;

    true
}

fn rotate_audit_file(path: &Path, pre_meta: &fs::Metadata) -> bool {
    let rotated = path.with_extension("jsonl.1");
    if rotated == path {
        return false;
    }

    // Refuse to rotate onto a symlink, directory, FIFO, or device at `audit.jsonl.1`.
    match fs::symlink_metadata(&rotated) {
        Ok(rot_meta) if !rot_meta.file_type().is_file() => return false,
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }

    // Ensure the file being rotated is strictly `0600` BEFORE `rename` so `audit.jsonl.1`
    // never exists with looser permissions even transiently.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        if (pre_meta.permissions().mode() & 0o177) != 0 {
            let mut opts = OpenOptions::new();
            opts.read(true);
            if let Some(flag) = unix_o_nofollow() {
                opts.custom_flags(flag);
            }
            let Ok(f) = opts.open(path) else {
                return false;
            };
            if !verify_and_harden_audit_file(&f, Some(pre_meta)) {
                return false;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = pre_meta;

    match fs::rename(path, &rotated) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn open_audit_for_append(path: &Path, max_bytes: u64) -> Option<File> {
    for _attempt in 0..3 {
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut opts = OpenOptions::new();
                opts.append(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                    if let Some(flag) = unix_o_nofollow() {
                        opts.custom_flags(flag);
                    }
                }
                match opts.open(path) {
                    Ok(f) => {
                        if verify_and_harden_audit_file(&f, None) {
                            return Some(f);
                        }
                        return None;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(_) => return None,
                }
            }
            Ok(pre_meta) => {
                // Reject symlinks, FIFOs, directories, sockets, and devices.
                if !pre_meta.file_type().is_file() {
                    return None;
                }

                if pre_meta.len() >= max_bytes {
                    if !rotate_audit_file(path, &pre_meta) {
                        return None;
                    }
                    continue;
                }

                let mut opts = OpenOptions::new();
                opts.append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                    if let Some(flag) = unix_o_nofollow() {
                        opts.custom_flags(flag);
                    }
                }
                match opts.open(path) {
                    Ok(f) => {
                        if verify_and_harden_audit_file(&f, Some(&pre_meta)) {
                            return Some(f);
                        }
                        if f.metadata().is_ok_and(|m| m.file_type().is_file()) {
                            continue;
                        }
                        return None;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return None,
                }
            }
            Err(_) => return None,
        }
    }
    None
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
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(flag) = unix_o_nofollow() {
            opts.custom_flags(flag);
        }
    }
    let Ok(f) = opts.open(path) else {
        return (Vec::new(), 0, false);
    };
    let Ok(fd_meta) = f.metadata() else {
        return (Vec::new(), 0, false);
    };
    if !fd_meta.file_type().is_file() {
        return (Vec::new(), 0, false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino() {
            return (Vec::new(), 0, false);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Decision;
    use std::sync::atomic::{AtomicU64, Ordering};

    static AUDIT_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_audit_workspace(label: &str) -> PathBuf {
        let seq = AUDIT_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentshield-audit-unit-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp workspace");
        dir
    }

    fn dummy_report() -> EvalReport {
        EvalReport {
            decision: Decision::Allow,
            findings: Vec::new(),
            primary_finding: None,
            traced_commands: Vec::new(),
            parse_warnings: Vec::new(),
            indeterminate: false,
            approved_by: None,
            approval_code: None,
            command_sha256: "0123456789abcdef".to_string(),
            elapsed_us: 42,
            policy_notes: Vec::new(),
            metadata: Default::default(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn append_entry_hardens_new_and_existing_dir_0700_and_file_0600() {
        use std::os::unix::fs::PermissionsExt;

        let ws = temp_audit_workspace("perms");
        let home = ws.join("home");
        fs::create_dir_all(&home).unwrap();
        let cfg_dir = home.join(".config").join("agentshield");
        let log_path = cfg_dir.join("audit.jsonl");

        append_entry_inner(
            &log_path,
            &home,
            MAX_AUDIT_BYTES,
            "claude-code",
            "Bash",
            &home,
            "git status",
            &dummy_report(),
        );

        let dir_mode = fs::symlink_metadata(&cfg_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::symlink_metadata(&log_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "newly created audit dir must be 0700");
        assert_eq!(file_mode, 0o600, "newly created audit.jsonl must be 0600");

        let (entries, malformed, _) = read_entries_bounded(&log_path, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(malformed, 0);

        // Loosen permissions to simulate legacy 0755/0644 install, then append again.
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&log_path, fs::Permissions::from_mode(0o644)).unwrap();

        append_entry_inner(
            &log_path,
            &home,
            MAX_AUDIT_BYTES,
            "claude-code",
            "Bash",
            &home,
            "ls -la",
            &dummy_report(),
        );

        let dir_mode_after = fs::symlink_metadata(&cfg_dir).unwrap().permissions().mode() & 0o777;
        let file_mode_after = fs::symlink_metadata(&log_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            dir_mode_after, 0o700,
            "pre-existing 0755 audit dir must be tightened to 0700"
        );
        assert_eq!(
            file_mode_after, 0o600,
            "pre-existing 0644 regular audit.jsonl must be tightened to 0600"
        );
        let (entries_after, _, _) = read_entries_bounded(&log_path, None);
        assert_eq!(entries_after.len(), 2);

        let _ = fs::remove_dir_all(&ws);
    }

    #[cfg(unix)]
    #[test]
    fn append_entry_refuses_symlink_audit_file_without_writing_or_chmodding_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let ws = temp_audit_workspace("symlink-file");
        let home = ws.join("home");
        let cfg_dir = home.join(".config").join("agentshield");
        fs::create_dir_all(&cfg_dir).unwrap();

        let victim = ws.join("victim.txt");
        fs::write(&victim, "original-secret\n").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();

        let log_path = cfg_dir.join("audit.jsonl");
        symlink(&victim, &log_path).unwrap();

        append_entry_inner(
            &log_path,
            &home,
            MAX_AUDIT_BYTES,
            "claude-code",
            "Bash",
            &home,
            "echo pwned",
            &dummy_report(),
        );

        assert_eq!(
            fs::read_to_string(&victim).unwrap(),
            "original-secret\n",
            "symlink target must never be written to"
        );
        let victim_mode = fs::symlink_metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            victim_mode, 0o644,
            "symlink target permissions must never be modified via chmod"
        );

        // Forensic reader must also refuse symlinked audit logs.
        let (entries, malformed, truncated) = read_entries_bounded(&log_path, None);
        assert!(entries.is_empty());
        assert_eq!(malformed, 0);
        assert!(!truncated);

        let _ = fs::remove_dir_all(&ws);
    }

    #[cfg(unix)]
    #[test]
    fn rotation_preserves_0600_and_refuses_symlinked_rotated_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let ws = temp_audit_workspace("rotation");
        let home = ws.join("home");
        let cfg_dir = home.join(".config").join("agentshield");
        fs::create_dir_all(&cfg_dir).unwrap();
        let log_path = cfg_dir.join("audit.jsonl");
        let rotated_path = log_path.with_extension("jsonl.1");

        // 1. Seed a legacy 0644 file above the small test rotation threshold.
        fs::write(&log_path, "legacy-line-payload-exceeding-threshold\n").unwrap();
        fs::set_permissions(&log_path, fs::Permissions::from_mode(0o644)).unwrap();

        append_entry_inner(
            &log_path,
            &home,
            16, // tiny rotation threshold
            "claude-code",
            "Bash",
            &home,
            "git status",
            &dummy_report(),
        );

        let rot_mode = fs::symlink_metadata(&rotated_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let cur_mode = fs::symlink_metadata(&log_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(rot_mode, 0o600, "rotated audit.jsonl.1 must be 0600");
        assert_eq!(
            cur_mode, 0o600,
            "fresh post-rotation audit.jsonl must be 0600"
        );
        assert_eq!(read_entries_bounded(&log_path, None).0.len(), 1);

        // 2. Plant a hostile symlink at `audit.jsonl.1 -> victim.txt` and trigger rotation.
        fs::remove_file(&rotated_path).unwrap();
        let victim = ws.join("victim-rot.txt");
        fs::write(&victim, "untouched-victim\n").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&victim, &rotated_path).unwrap();

        let pre_len = fs::symlink_metadata(&log_path).unwrap().len();
        assert!(pre_len >= 16);

        append_entry_inner(
            &log_path,
            &home,
            16,
            "claude-code",
            "Bash",
            &home,
            "echo should-refuse-rotation",
            &dummy_report(),
        );

        assert!(
            fs::symlink_metadata(&rotated_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlinked audit.jsonl.1 must be refused rather than clobbered"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched-victim\n");
        assert_eq!(
            fs::symlink_metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            fs::symlink_metadata(&log_path).unwrap().len(),
            pre_len,
            "log must not grow past cap when rotation target is a hostile symlink"
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[cfg(unix)]
    #[test]
    fn parent_dir_rejects_escaping_symlinks_and_allows_home_contained_dotfiles_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let ws = temp_audit_workspace("parent-symlinks");
        let home = ws.join("home");
        let outside = ws.join("outside");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // 1. Symlinked parent escaping `$HOME` (`~/.config -> outside`) must be refused.
        symlink(&outside, home.join(".config")).unwrap();
        let escaped_log = home.join(".config").join("agentshield").join("audit.jsonl");
        append_entry_inner(
            &escaped_log,
            &home,
            MAX_AUDIT_BYTES,
            "claude-code",
            "Bash",
            &home,
            "git status",
            &dummy_report(),
        );
        assert!(
            !outside.join("agentshield").exists(),
            "escaping parent symlink under $HOME must be refused"
        );

        // 2. Symlinked parent outside `$HOME` must also be refused.
        let outside_link = ws.join("outside-link");
        symlink(&outside, &outside_link).unwrap();
        let outside_log = outside_link.join("audit.jsonl");
        append_entry_inner(
            &outside_log,
            &home,
            MAX_AUDIT_BYTES,
            "claude-code",
            "Bash",
            &home,
            "git status",
            &dummy_report(),
        );
        assert!(
            !outside.join("audit.jsonl").exists(),
            "symlinked parent outside $HOME must be refused"
        );

        // 3. Parent-traversal `..` must be refused.
        let traversal_log = home
            .join(".config")
            .join("..")
            .join("agentshield")
            .join("audit.jsonl");
        append_entry_inner(
            &traversal_log,
            &home,
            MAX_AUDIT_BYTES,
            "claude-code",
            "Bash",
            &home,
            "git status",
            &dummy_report(),
        );
        assert!(!home.join("agentshield").exists());

        // 4. `$HOME`-contained dotfiles symlink (`~/.config -> ~/dotfiles/config`) must succeed
        //    with `0700` dir and `0600` file permissions.
        fs::remove_file(home.join(".config")).unwrap();
        let dotfiles_cfg = home.join("dotfiles").join("config");
        fs::create_dir_all(&dotfiles_cfg).unwrap();
        symlink(&dotfiles_cfg, home.join(".config")).unwrap();

        append_entry_inner(
            &escaped_log,
            &home,
            MAX_AUDIT_BYTES,
            "claude-code",
            "Bash",
            &home,
            "git status",
            &dummy_report(),
        );
        let real_dir = dotfiles_cfg.join("agentshield");
        let real_log = real_dir.join("audit.jsonl");
        assert!(real_log.is_file());
        assert_eq!(
            fs::symlink_metadata(&real_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&real_log)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let _ = fs::remove_dir_all(&ws);
    }
}
