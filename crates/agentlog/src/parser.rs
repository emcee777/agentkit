//! Multi-provider local coding-agent session discovery and parsing.
//!
//! Normalizes session transcripts from Claude Code, Codex CLI, Antigravity CLI,
//! Gemini CLI, Cursor, and Copilot into a single canonical intermediate
//! representation (`NormalizedSession`).
//!
//! Safety guarantees:
//! - Never follows symlinks (neither directories nor files).
//! - Caps individual file reads to [`MAX_SESSION_BYTES`] (16 MiB).
//! - Caps directory traversal depth to [`MAX_WALK_DEPTH`].
//! - Gracefully skips malformed JSONL lines and unreadable/non-UTF-8 files without panicking.

use agentkit_core::agents::AgentKind;
use agentkit_core::fs::{home_dir, read_regular_bounded, resolve_home_contained_root};
use agentkit_core::time_hash::{format_utc_rfc3339, short_sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Maximum session file size read into memory (16 MiB).
pub const MAX_SESSION_BYTES: usize = 16 * 1024 * 1024;

/// Maximum recursive directory walk depth.
pub const MAX_WALK_DEPTH: usize = 16;

/// Non-transcript subdirectories inside Antigravity (`agy` v1.5+) brain directories.
const ANTIGRAVITY_SKIP_DIRS: &[&str] = &[
    "chunks",
    "scratch",
    "steps",
    "tasks",
    "messages",
    "subagents",
    "swarm",
    ".user_uploaded",
];

/// Default maximum number of session files scanned in a single discovery pass.
pub const DEFAULT_MAX_FILES: usize = 10_000;

/// Default maximum cumulative bytes read across all session files (256 MiB).
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;

/// Corpus-level resource bounds for local session discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOptions {
    pub max_files: usize,
    pub max_total_bytes: usize,
    pub max_file_bytes: usize,
    pub max_walk_depth: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_file_bytes: MAX_SESSION_BYTES,
            max_walk_depth: MAX_WALK_DEPTH,
        }
    }
}

/// A single normalized conversational turn inside a coding-agent session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Turn {
    pub role: String,
    pub timestamp: Option<String>,
    pub text: String,
    pub tool_calls: Vec<String>,
}

/// Canonical provider-agnostic representation of a coding-agent session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedSession {
    pub id: String,
    pub provider: AgentKind,
    pub source_path: PathBuf,
    pub title: String,
    pub cwd: Option<String>,
    pub started_at: Option<String>,
    pub updated_at: Option<String>,
    pub turns: Vec<Turn>,
}

/// Diagnostic status of a scanned root directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootStatus {
    pub path: PathBuf,
    pub provider_hint: Option<AgentKind>,
    pub exists: bool,
    pub is_symlink: bool,
    pub readable: bool,
    pub sessions_found: usize,
    pub error: Option<String>,
}

/// Result of parsing a single file.
#[derive(Debug, Clone, Default)]
pub struct FileParseOutcome {
    pub sessions: Vec<NormalizedSession>,
    pub malformed_lines: usize,
}

/// Aggregate result of discovering and parsing sessions across one or more roots.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub sessions: Vec<NormalizedSession>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_read: usize,
    pub limit_reached: bool,
    pub malformed_lines: usize,
    pub symlinks_skipped: usize,
    pub oversized_files: usize,
    pub provider_counts: BTreeMap<String, usize>,
    pub roots_checked: Vec<RootStatus>,
    pub warnings: Vec<String>,
}

/// Discover sessions either under an explicit `--root` path or across all
/// standard provider session directories under the user's home directory,
/// using default [`ScanOptions`].
pub fn discover_sessions(
    root: Option<&Path>,
    provider_filter: Option<AgentKind>,
) -> Result<DiscoveryReport, String> {
    discover_sessions_with_options(root, provider_filter, ScanOptions::default())
}

/// Discover sessions either under an explicit `--root` path or across all
/// standard provider session directories using caller-specified [`ScanOptions`].
pub fn discover_sessions_with_options(
    root: Option<&Path>,
    provider_filter: Option<AgentKind>,
    options: ScanOptions,
) -> Result<DiscoveryReport, String> {
    let home = home_dir();
    if let Some(custom_root) = root {
        resolve_root_entry(custom_root, &home)?;
        let hint = detect_provider_from_path(custom_root);
        let report = discover_sessions_in_roots_with_home_and_options(
            &[(custom_root.to_path_buf(), hint)],
            provider_filter,
            &home,
            options,
        );
        return Ok(report);
    }

    let mut roots = Vec::new();
    for &kind in AgentKind::all() {
        if let Some(filter) = provider_filter
            && filter != kind
        {
            continue;
        }
        for dir in kind.default_session_dirs(&home) {
            roots.push((dir, Some(kind)));
        }
    }
    Ok(discover_sessions_in_roots_with_home_and_options(
        &roots,
        provider_filter,
        &home,
        options,
    ))
}

/// Discover sessions across an explicit list of `(path, optional_provider_hint)` roots
/// using default [`ScanOptions`].
pub fn discover_sessions_in_roots(
    roots: &[(PathBuf, Option<AgentKind>)],
    provider_filter: Option<AgentKind>,
) -> DiscoveryReport {
    discover_sessions_in_roots_with_options(roots, provider_filter, ScanOptions::default())
}

/// Discover sessions across an explicit list of `(path, optional_provider_hint)` roots
/// bounded by [`ScanOptions`].
pub fn discover_sessions_in_roots_with_options(
    roots: &[(PathBuf, Option<AgentKind>)],
    provider_filter: Option<AgentKind>,
    options: ScanOptions,
) -> DiscoveryReport {
    let home = home_dir();
    discover_sessions_in_roots_with_home_and_options(roots, provider_filter, &home, options)
}

enum ResolvedRoot {
    Dir(PathBuf),
    File(PathBuf),
}

fn resolve_root_entry(root_path: &Path, home: &Path) -> Result<ResolvedRoot, String> {
    match resolve_home_contained_root(root_path, home) {
        Ok(dir) => Ok(ResolvedRoot::Dir(dir)),
        Err(dir_err) => {
            if let Ok(meta) = fs::symlink_metadata(root_path)
                && meta.file_type().is_file()
                && let Some(file_name) = root_path.file_name()
            {
                let parent = root_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let resolved_parent = resolve_home_contained_root(parent, home)?;
                let resolved_file = resolved_parent.join(file_name);
                let fmeta = fs::symlink_metadata(&resolved_file)
                    .map_err(|e| format!("cannot stat '{}': {e}", resolved_file.display()))?;
                if !fmeta.file_type().is_file() {
                    return Err(format!(
                        "refusing non-regular file '{}'",
                        resolved_file.display()
                    ));
                }
                return Ok(ResolvedRoot::File(resolved_file));
            }
            Err(dir_err)
        }
    }
}

fn discover_sessions_in_roots_with_home_and_options(
    roots: &[(PathBuf, Option<AgentKind>)],
    provider_filter: Option<AgentKind>,
    home: &Path,
    options: ScanOptions,
) -> DiscoveryReport {
    let mut report = DiscoveryReport::default();

    for (root_path, provider_hint) in roots {
        if report.limit_reached {
            break;
        }

        let mut status = RootStatus {
            path: root_path.clone(),
            provider_hint: *provider_hint,
            exists: false,
            is_symlink: false,
            readable: false,
            sessions_found: 0,
            error: None,
        };

        let meta = match fs::symlink_metadata(root_path) {
            Ok(m) => m,
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    status.error = Some(format!("cannot stat: {e}"));
                }
                report.roots_checked.push(status);
                continue;
            }
        };

        status.exists = true;
        let resolved = match resolve_root_entry(root_path, home) {
            Ok(r) => r,
            Err(err) => {
                let is_sym = meta.file_type().is_symlink() || err.contains("symlink");
                status.is_symlink = is_sym;
                if is_sym {
                    report.symlinks_skipped += 1;
                }
                status.error = Some(err.clone());
                report
                    .warnings
                    .push(format!("skipped root '{}': {err}", root_path.display()));
                report.roots_checked.push(status);
                continue;
            }
        };

        let before_count = report.sessions.len();
        match resolved {
            ResolvedRoot::File(resolved_file) => {
                status.readable = true;
                let effective_hint = (*provider_hint)
                    .or_else(|| detect_provider_from_path(root_path))
                    .or_else(|| detect_provider_from_path(&resolved_file));
                ingest_candidate_file(
                    &resolved_file,
                    effective_hint,
                    provider_filter,
                    options,
                    &mut report,
                );
            }
            ResolvedRoot::Dir(resolved_dir) => {
                let effective_hint = (*provider_hint)
                    .or_else(|| detect_provider_from_path(root_path))
                    .or_else(|| detect_provider_from_path(&resolved_dir));
                match fs::read_dir(&resolved_dir) {
                    Ok(_) => {
                        status.readable = true;
                        walk_directory(
                            &resolved_dir,
                            effective_hint,
                            provider_filter,
                            0,
                            options,
                            &mut report,
                        );
                    }
                    Err(e) => {
                        status.error = Some(format!("cannot read directory: {e}"));
                        report.warnings.push(format!(
                            "cannot read directory '{}': {e}",
                            resolved_dir.display()
                        ));
                    }
                }
            }
        }

        status.sessions_found = report.sessions.len().saturating_sub(before_count);
        report.roots_checked.push(status);
    }

    // Sort deterministically: most recently updated first, then started_at desc, then id asc.
    report.sessions.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| b.started_at.cmp(&a.started_at))
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.source_path.cmp(&b.source_path))
    });

    report.provider_counts.clear();
    for s in &report.sessions {
        *report
            .provider_counts
            .entry(s.provider.as_str().to_string())
            .or_insert(0) += 1;
    }

    report
}

fn is_antigravity_non_transcript_dir(
    dir_path: &Path,
    dir_name: &str,
    inherited_hint: Option<AgentKind>,
) -> bool {
    if !ANTIGRAVITY_SKIP_DIRS.contains(&dir_name) {
        return false;
    }
    if inherited_hint == Some(AgentKind::Antigravity) || dir_name == ".user_uploaded" {
        return true;
    }
    dir_path.ancestors().skip(1).any(|a| {
        a.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == ".system_generated")
    })
}

/// When both `transcript.jsonl` and `transcript_full.jsonl` exist as regular files in the same
/// directory (Antigravity `.system_generated/logs/`), decide which sibling to skip so a single
/// conversation is never emitted twice.
fn redundant_antigravity_transcript_name(
    children: &[PathBuf],
    max_file_bytes: usize,
) -> Option<&'static str> {
    let mut compact_meta: Option<fs::Metadata> = None;
    let mut full_meta: Option<fs::Metadata> = None;

    for child in children {
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "transcript.jsonl" {
            if let Ok(m) = fs::symlink_metadata(child)
                && m.file_type().is_file()
            {
                compact_meta = Some(m);
            }
        } else if name == "transcript_full.jsonl"
            && let Ok(m) = fs::symlink_metadata(child)
            && m.file_type().is_file()
        {
            full_meta = Some(m);
        }
    }

    let (compact, full) = (compact_meta?, full_meta?);
    let full_usable = full.len() > 0 && full.len() <= max_file_bytes as u64;
    if full_usable {
        Some("transcript.jsonl")
    } else if compact.len() > 0 && compact.len() <= max_file_bytes as u64 {
        Some("transcript_full.jsonl")
    } else if full.len() <= max_file_bytes as u64 {
        Some("transcript.jsonl")
    } else {
        Some("transcript_full.jsonl")
    }
}

fn walk_directory(
    dir: &Path,
    inherited_hint: Option<AgentKind>,
    provider_filter: Option<AgentKind>,
    depth: usize,
    options: ScanOptions,
    report: &mut DiscoveryReport,
) {
    if report.limit_reached {
        return;
    }

    if depth > options.max_walk_depth {
        report.warnings.push(format!(
            "max walk depth ({}) reached at '{}'",
            options.max_walk_depth,
            dir.display()
        ));
        return;
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) => {
            report
                .warnings
                .push(format!("cannot read directory '{}': {e}", dir.display()));
            return;
        }
    };

    let mut children: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        match entry_res {
            Ok(entry) => children.push(entry.path()),
            Err(e) => {
                report
                    .warnings
                    .push(format!("directory entry error in '{}': {e}", dir.display()));
            }
        }
    }
    children.sort();

    let skip_sibling_transcript =
        redundant_antigravity_transcript_name(&children, options.max_file_bytes);

    for path in children {
        if report.limit_reached {
            return;
        }

        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                report.files_skipped += 1;
                report
                    .warnings
                    .push(format!("cannot stat '{}': {e}", path.display()));
                continue;
            }
        };

        let ft = meta.file_type();
        if ft.is_symlink() {
            report.symlinks_skipped += 1;
            continue;
        }

        if ft.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && (matches!(name, ".git" | "node_modules" | "target")
                    || is_antigravity_non_transcript_dir(&path, name, inherited_hint))
            {
                continue;
            }
            let child_hint = detect_provider_from_path(&path).or(inherited_hint);
            walk_directory(
                &path,
                child_hint,
                provider_filter,
                depth + 1,
                options,
                report,
            );
        } else if ft.is_file() && is_session_extension(&path) {
            if let Some(skip_name) = skip_sibling_transcript
                && path.file_name().and_then(|n| n.to_str()) == Some(skip_name)
            {
                continue;
            }
            let file_hint = detect_provider_from_path(&path).or(inherited_hint);
            ingest_candidate_file(&path, file_hint, provider_filter, options, report);
        }
    }
}

fn is_session_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl") || ext.eq_ignore_ascii_case("json"))
}

fn ingest_candidate_file(
    path: &Path,
    provider_hint: Option<AgentKind>,
    provider_filter: Option<AgentKind>,
    options: ScanOptions,
    report: &mut DiscoveryReport,
) {
    if report.limit_reached {
        return;
    }

    if report.files_scanned >= options.max_files {
        report.limit_reached = true;
        report.files_skipped += 1;
        report.warnings.push(format!(
            "corpus scan cap reached: max_files ({}) exceeded; stopping discovery",
            options.max_files
        ));
        return;
    }

    let file_len: usize = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                report.symlinks_skipped += 1;
                report.files_skipped += 1;
                return;
            }
            if !meta.file_type().is_file() {
                report.files_skipped += 1;
                return;
            }
            if meta.len() > options.max_file_bytes as u64 {
                report.files_scanned += 1;
                report.oversized_files += 1;
                report.files_skipped += 1;
                report.warnings.push(format!(
                    "skipped oversized file '{}' ({} bytes > {} byte limit)",
                    path.display(),
                    meta.len(),
                    options.max_file_bytes
                ));
                return;
            }
            meta.len() as usize
        }
        Err(e) => {
            report.files_skipped += 1;
            report
                .warnings
                .push(format!("cannot stat '{}': {e}", path.display()));
            return;
        }
    };

    let remaining_bytes = options.max_total_bytes.saturating_sub(report.bytes_read);
    if file_len > remaining_bytes {
        report.limit_reached = true;
        report.files_skipped += 1;
        report.warnings.push(format!(
            "corpus scan cap reached: max_total_bytes ({} bytes) would be exceeded by '{}' ({} bytes); stopping discovery",
            options.max_total_bytes,
            path.display(),
            file_len
        ));
        return;
    }

    report.files_scanned += 1;
    let read_cap = options.max_file_bytes.min(remaining_bytes);

    match parse_session_file_bounded(path, provider_hint, read_cap) {
        Ok((outcome, bytes)) => {
            report.bytes_read = report.bytes_read.saturating_add(bytes);
            report.malformed_lines += outcome.malformed_lines;
            for session in outcome.sessions {
                if let Some(filter) = provider_filter
                    && session.provider != filter
                {
                    continue;
                }
                report.sessions.push(session);
            }
        }
        Err(err) => {
            report.files_skipped += 1;
            if err.contains("exceeds maximum") || err.contains("exceeded") {
                if read_cap < options.max_file_bytes {
                    report.limit_reached = true;
                } else {
                    report.oversized_files += 1;
                }
            } else if err.contains("non-regular file") {
                report.symlinks_skipped += 1;
            }
            report.warnings.push(err);
        }
    }
}

/// Parse a single local session file safely using bounded regular-file reads (no symlinks).
pub fn parse_session_file(
    path: &Path,
    provider_hint: Option<AgentKind>,
) -> Result<FileParseOutcome, String> {
    parse_session_file_bounded(path, provider_hint, MAX_SESSION_BYTES).map(|(outcome, _)| outcome)
}

fn parse_session_file_bounded(
    path: &Path,
    provider_hint: Option<AgentKind>,
    max_bytes: usize,
) -> Result<(FileParseOutcome, usize), String> {
    let raw = read_regular_bounded(path, max_bytes)?;
    let bytes = raw.len();
    let mtime = file_mtime_rfc3339(path);
    let hint = provider_hint.or_else(|| detect_provider_from_path(path));
    let mut outcome = parse_session_content(&raw, path, hint);
    for session in &mut outcome.sessions {
        if session.started_at.is_none() {
            session.started_at.clone_from(&mtime);
        }
        if session.updated_at.is_none() {
            session.updated_at.clone_from(&mtime);
        }
    }
    Ok((outcome, bytes))
}

/// Parse raw session file text into one or more [`NormalizedSession`] records.
pub fn parse_session_content(
    raw: &str,
    path: &Path,
    provider_hint: Option<AgentKind>,
) -> FileParseOutcome {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return FileParseOutcome::default();
    }

    let is_jsonl_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"));

    // For `.json` files, try single-document JSON first (unless it's actually multi-line JSONL).
    if !is_jsonl_ext && let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let sessions = parse_json_document(&val, path, provider_hint);
        return FileParseOutcome {
            sessions,
            malformed_lines: 0,
        };
    }

    // Parse as JSONL (also fallback when a `.json` file contains newline-delimited JSON objects).
    let mut values = Vec::new();
    let mut malformed_lines = 0usize;
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(l) {
            Ok(v) if v.is_object() => values.push(v),
            Ok(_) => {
                malformed_lines += 1;
            }
            Err(_) => {
                malformed_lines += 1;
            }
        }
    }

    // If it was a single valid JSON document stored with a `.jsonl` extension containing a
    // top-level `messages`, `chats`, or `turns` array, parse as JSON document.
    if values.len() == 1
        && (values[0]
            .get("messages")
            .and_then(Value::as_array)
            .is_some()
            || values[0].get("chats").and_then(Value::as_array).is_some()
            || values[0].get("turns").and_then(Value::as_array).is_some())
    {
        let sessions = parse_json_document(&values[0], path, provider_hint);
        return FileParseOutcome {
            sessions,
            malformed_lines,
        };
    }

    if values.is_empty() {
        return FileParseOutcome {
            sessions: Vec::new(),
            malformed_lines,
        };
    }

    let provider = detect_jsonl_provider(&values, provider_hint);
    let session_opt = match provider {
        AgentKind::ClaudeCode => parse_claude_jsonl(&values, path),
        AgentKind::Codex => parse_codex_jsonl(&values, path),
        AgentKind::Antigravity => parse_antigravity_jsonl(&values, path),
        AgentKind::GeminiCli => parse_generic_jsonl(&values, path, AgentKind::GeminiCli),
        AgentKind::Cursor => parse_generic_jsonl(&values, path, AgentKind::Cursor),
        AgentKind::Copilot => parse_generic_jsonl(&values, path, AgentKind::Copilot),
    };

    FileParseOutcome {
        sessions: session_opt.into_iter().collect(),
        malformed_lines,
    }
}

/// Detect likely provider from path components.
///
/// Checks `antigravity` before `gemini` because `~/.gemini/antigravity-cli`
/// contains `.gemini` as an ancestor directory.
pub fn detect_provider_from_path(path: &Path) -> Option<AgentKind> {
    let lower_parts: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if lower_parts
        .iter()
        .any(|p| p.contains("antigravity") || p == "agy")
    {
        return Some(AgentKind::Antigravity);
    }
    if lower_parts
        .iter()
        .any(|p| p == ".claude" || p == "claude" || p == "claude-code")
    {
        return Some(AgentKind::ClaudeCode);
    }
    if lower_parts
        .iter()
        .any(|p| p == ".codex" || p == "codex" || p == "codex-cli")
    {
        return Some(AgentKind::Codex);
    }
    if lower_parts
        .iter()
        .any(|p| p == ".gemini" || p == "gemini" || p == "gemini-cli")
    {
        return Some(AgentKind::GeminiCli);
    }
    if lower_parts
        .iter()
        .any(|p| p == ".cursor" || p == "cursor" || p == "agent-transcripts")
    {
        return Some(AgentKind::Cursor);
    }
    if lower_parts
        .iter()
        .any(|p| p == ".copilot" || p == "copilot")
    {
        return Some(AgentKind::Copilot);
    }
    None
}

/// Detect provider for a JSONL file from structural markers with path fallback.
pub fn detect_jsonl_provider(values: &[Value], path_hint: Option<AgentKind>) -> AgentKind {
    let mut codex_score = 0u32;
    let mut claude_score = 0u32;
    let mut agy_score = 0u32;
    let mut cursor_score = 0u32;

    for v in values.iter().take(64) {
        let typ = v.get("type").and_then(Value::as_str).unwrap_or("");
        match typ {
            "session_meta" => {
                if v.get("payload").is_some() {
                    codex_score += 5;
                } else if v.get("session_id").is_some() {
                    agy_score += 3;
                }
            }
            "response_item" | "event_msg" | "turn_context" => {
                codex_score += 5;
            }
            "compacted" => {
                if v.get("payload").is_some() {
                    codex_score += 3;
                }
            }
            "user_message" | "model_response" | "tool_call" | "tool_response"
            | "system_message" | "USER_INPUT" | "PLANNER_RESPONSE" | "SYSTEM_MESSAGE" => {
                agy_score += 5;
            }
            "GENERIC" => {
                if v.get("step_index").is_some() || v.get("source").is_some() {
                    agy_score += 4;
                }
            }
            "summary" | "file-history-snapshot" | "progress" => {
                claude_score += 3;
            }
            "user" | "assistant" | "system" | "tool" => {
                if v.get("message").and_then(Value::as_object).is_some() {
                    claude_score += 5;
                }
                if v.get("sessionId").is_some() || v.get("parentUuid").is_some() {
                    claude_score += 3;
                }
            }
            _ => {}
        }

        if v.get("payload")
            .and_then(Value::as_object)
            .is_some_and(|p| p.contains_key("role") || p.contains_key("content"))
        {
            codex_score += 4;
        }
        if v.get("author").is_some() {
            agy_score += 4;
        }
        if v.get("chatId").is_some() || v.get("bubbleId").is_some() {
            cursor_score += 4;
        }
    }

    let best = [
        (AgentKind::ClaudeCode, claude_score),
        (AgentKind::Codex, codex_score),
        (AgentKind::Antigravity, agy_score),
        (AgentKind::Cursor, cursor_score),
    ]
    .into_iter()
    .max_by_key(|(_, s)| *s);

    if let Some((winner, score)) = best
        && score >= 3
    {
        return winner;
    }

    path_hint.unwrap_or(AgentKind::Codex)
}

/// Detect provider for a single JSON document from structural markers with path fallback.
pub fn detect_json_provider(value: &Value, path_hint: Option<AgentKind>) -> AgentKind {
    if let Some(prov) = value
        .get("provider")
        .and_then(Value::as_str)
        .and_then(AgentKind::from_name)
    {
        return prov;
    }

    if value.get("chats").and_then(Value::as_array).is_some() {
        return path_hint.unwrap_or(AgentKind::GeminiCli);
    }

    if let Some(msgs) = value.get("messages").and_then(Value::as_array) {
        let has_gemini_msg = msgs.iter().any(|m| {
            m.get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("gemini"))
                || m.get("parts").and_then(Value::as_array).is_some()
                || m.get("toolCalls").is_some()
        });
        if has_gemini_msg || value.get("sessionId").is_some() || value.get("projectHash").is_some()
        {
            return match path_hint {
                Some(AgentKind::Cursor) => AgentKind::Cursor,
                _ => AgentKind::GeminiCli,
            };
        }
        if value.get("id").is_some() || value.get("chatId").is_some() {
            return path_hint.unwrap_or(AgentKind::Cursor);
        }
    }

    path_hint.unwrap_or(AgentKind::GeminiCli)
}

fn parse_claude_jsonl(values: &[Value], path: &Path) -> Option<NormalizedSession> {
    let mut id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut explicit_title: Option<String> = None;
    let mut turns = Vec::new();

    for v in values {
        if id.is_none() {
            id = extract_str(v, &["sessionId", "session_id", "id"]);
        }
        if cwd.is_none() {
            cwd = extract_str(v, &["cwd", "workingDirectory"]);
        }

        let typ = v.get("type").and_then(Value::as_str).unwrap_or("");
        if typ == "summary" {
            if explicit_title.is_none() {
                explicit_title = extract_str(v, &["summary", "title"]);
            }
            continue;
        }
        if matches!(
            typ,
            "file-history-snapshot" | "progress" | "queue-operation"
        ) {
            continue;
        }

        let ts = extract_timestamp(v, &["timestamp", "createdAt", "created_at"]);

        if let Some(msg) = v.get("message").and_then(Value::as_object) {
            let raw_role = msg
                .get("role")
                .and_then(Value::as_str)
                .or(if matches!(typ, "user" | "assistant" | "system" | "tool") {
                    Some(typ)
                } else {
                    None
                })
                .unwrap_or("user");
            let mut role = normalize_role(raw_role);
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();
            let mut only_tool_results = false;

            if let Some(content) = msg.get("content") {
                extract_content_and_tools(
                    content,
                    &mut text_parts,
                    &mut tool_calls,
                    &mut only_tool_results,
                );
            }
            if only_tool_results && tool_calls.is_empty() {
                role = "tool".to_string();
            }

            let text = join_text_parts(&text_parts);
            if !text.is_empty() || !tool_calls.is_empty() {
                turns.push(Turn {
                    role,
                    timestamp: ts,
                    text,
                    tool_calls,
                });
            }
        } else if matches!(typ, "user" | "assistant" | "system" | "tool") {
            let role = normalize_role(typ);
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();
            let mut only_tool_results = false;
            if let Some(content) = v.get("content").or_else(|| v.get("text")) {
                extract_content_and_tools(
                    content,
                    &mut text_parts,
                    &mut tool_calls,
                    &mut only_tool_results,
                );
            }
            let text = join_text_parts(&text_parts);
            if !text.is_empty() || !tool_calls.is_empty() {
                turns.push(Turn {
                    role,
                    timestamp: ts,
                    text,
                    tool_calls,
                });
            }
        }
    }

    finalize_session(
        id,
        AgentKind::ClaudeCode,
        path,
        explicit_title,
        cwd,
        None,
        None,
        turns,
    )
}

fn parse_codex_jsonl(values: &[Value], path: &Path) -> Option<NormalizedSession> {
    let mut id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut explicit_title: Option<String> = None;
    let mut started_at: Option<String> = None;
    let mut turns: Vec<Turn> = Vec::new();

    for v in values {
        let top_ts = extract_timestamp(v, &["timestamp", "created_at", "ts"]);
        let typ = v.get("type").and_then(Value::as_str).unwrap_or("");
        let payload = v.get("payload");

        if typ == "session_meta" {
            if let Some(p) = payload {
                if id.is_none() {
                    id = extract_str(p, &["id", "session_id", "sessionId", "thread_id"]);
                }
                if cwd.is_none() {
                    cwd = extract_str(p, &["cwd", "workdir", "working_dir"]);
                }
                if explicit_title.is_none() {
                    explicit_title = extract_str(p, &["title", "summary"]);
                }
                if started_at.is_none() {
                    started_at = extract_timestamp(p, &["timestamp", "created_at"]).or(top_ts);
                }
            }
            if id.is_none() {
                id = extract_str(v, &["id", "session_id", "sessionId"]);
            }
            if cwd.is_none() {
                cwd = extract_str(v, &["cwd"]);
            }
            continue;
        }

        if id.is_none() {
            id = extract_str(v, &["session_id", "sessionId", "thread_id"]);
        }
        if cwd.is_none() {
            cwd = extract_str(v, &["cwd"]);
        }

        if typ == "turn_context" {
            if let Some(p) = payload
                && cwd.is_none()
            {
                cwd = extract_str(p, &["cwd", "workdir", "working_dir"]);
            }
            continue;
        }

        if typ == "compacted" {
            let summary_src = payload.unwrap_or(v);
            if let Some(text) = extract_codex_message_text(summary_src) {
                push_turn_dedup(
                    &mut turns,
                    Turn {
                        role: "system".to_string(),
                        timestamp: extract_timestamp(summary_src, &["timestamp"]).or(top_ts),
                        text,
                        tool_calls: Vec::new(),
                    },
                );
            }
            continue;
        }

        if typ == "response_item"
            && let Some(p) = payload
        {
            let p_type = p.get("type").and_then(Value::as_str).unwrap_or("");
            let ts = extract_timestamp(p, &["timestamp"]).or(top_ts);
            match p_type {
                "function_call" | "custom_tool_call" | "tool_call" | "local_shell_call"
                | "web_search_call" => {
                    let tool_name = extract_str(p, &["name", "tool", "tool_name"])
                        .unwrap_or_else(|| p_type.to_string());
                    attach_tool_call(&mut turns, tool_name, ts);
                }
                "function_call_output" | "custom_tool_call_output" => {
                    let mut text_parts = Vec::new();
                    let mut tool_calls = Vec::new();
                    let mut unused = false;
                    if let Some(out_val) = p
                        .get("output")
                        .or_else(|| p.get("content"))
                        .or_else(|| p.get("text"))
                    {
                        extract_content_and_tools(
                            out_val,
                            &mut text_parts,
                            &mut tool_calls,
                            &mut unused,
                        );
                    }
                    let output = join_text_parts(&text_parts);
                    if !output.is_empty() {
                        push_turn_dedup(
                            &mut turns,
                            Turn {
                                role: "tool".to_string(),
                                timestamp: ts,
                                text: output,
                                tool_calls: Vec::new(),
                            },
                        );
                    }
                }
                "agent_message" | "assistant_message" | "user_message" | "system_message" => {
                    let role = normalize_role(p_type);
                    let mut text_parts = Vec::new();
                    let mut tool_calls = Vec::new();
                    let mut unused = false;
                    if let Some(content) = p
                        .get("message")
                        .or_else(|| p.get("content"))
                        .or_else(|| p.get("text"))
                        .or_else(|| p.get("parts"))
                    {
                        extract_content_and_tools(
                            content,
                            &mut text_parts,
                            &mut tool_calls,
                            &mut unused,
                        );
                    }
                    extract_tool_call_list(p, &mut tool_calls);
                    let text = join_text_parts(&text_parts);
                    if !text.is_empty() || !tool_calls.is_empty() {
                        push_turn_dedup(
                            &mut turns,
                            Turn {
                                role,
                                timestamp: ts,
                                text,
                                tool_calls,
                            },
                        );
                    }
                }
                "compacted" => {
                    if let Some(text) = extract_codex_message_text(p) {
                        push_turn_dedup(
                            &mut turns,
                            Turn {
                                role: "system".to_string(),
                                timestamp: ts,
                                text,
                                tool_calls: Vec::new(),
                            },
                        );
                    }
                }
                "reasoning" => {}
                _ => {
                    if let Some(turn) = parse_role_content_object(p, ts) {
                        push_turn_dedup(&mut turns, turn);
                    }
                }
            }
            continue;
        }

        if typ == "event_msg"
            && let Some(p) = payload
        {
            let p_type = p.get("type").and_then(Value::as_str).unwrap_or("");
            let ts = extract_timestamp(p, &["timestamp"]).or(top_ts);
            let inferred_role = match p_type {
                "user_message" => Some("user"),
                "agent_message" | "assistant_message" => Some("assistant"),
                "system_message" => Some("system"),
                _ => p.get("role").and_then(Value::as_str),
            };
            if let Some(raw_role) = inferred_role {
                let mut text_parts = Vec::new();
                let mut tool_calls = Vec::new();
                let mut only_tool_results = false;
                if let Some(content) = p
                    .get("message")
                    .or_else(|| p.get("content"))
                    .or_else(|| p.get("text"))
                {
                    extract_content_and_tools(
                        content,
                        &mut text_parts,
                        &mut tool_calls,
                        &mut only_tool_results,
                    );
                }
                extract_tool_call_list(p, &mut tool_calls);
                let text = join_text_parts(&text_parts);
                if !text.is_empty() || !tool_calls.is_empty() {
                    push_turn_dedup(
                        &mut turns,
                        Turn {
                            role: normalize_role(raw_role),
                            timestamp: ts,
                            text,
                            tool_calls,
                        },
                    );
                }
            }
            continue;
        }

        // Generic `{payload: {role, content}}`
        if let Some(p) = payload
            && p.is_object()
        {
            let ts = extract_timestamp(p, &["timestamp"]).or(top_ts.clone());
            if let Some(turn) = parse_role_content_object(p, ts) {
                push_turn_dedup(&mut turns, turn);
                continue;
            }
        }

        // Flat `{role, content}`
        if let Some(turn) = parse_role_content_object(v, top_ts) {
            push_turn_dedup(&mut turns, turn);
        }
    }

    finalize_session(
        id,
        AgentKind::Codex,
        path,
        explicit_title,
        cwd,
        started_at,
        None,
        turns,
    )
}

fn extract_codex_message_text(v: &Value) -> Option<String> {
    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();
    let mut unused = false;
    if let Some(content) = v
        .get("message")
        .or_else(|| v.get("content"))
        .or_else(|| v.get("text"))
        .or_else(|| v.get("summary"))
    {
        extract_content_and_tools(content, &mut text_parts, &mut tool_calls, &mut unused);
    }
    let joined = join_text_parts(&text_parts);
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

/// Derive an Antigravity `<conv-id>` session identifier from `.system_generated/logs/transcript*.jsonl`
/// or `<conv-id>/transcript*.jsonl` paths when the JSON lines omit an explicit session ID.
fn antigravity_session_id_from_path(path: &Path) -> Option<String> {
    let parent = path.parent()?;
    let parent_name = parent.file_name().and_then(|n| n.to_str())?;

    // Standard `agy` v1.5+ layout: `<brain>/<conv-id>/.system_generated/logs/transcript[_full].jsonl`
    if parent_name == "logs"
        && let Some(grandparent) = parent.parent()
        && grandparent.file_name().and_then(|n| n.to_str()) == Some(".system_generated")
        && let Some(conv_dir) = grandparent.parent()
        && let Some(conv_id) = conv_dir.file_name().and_then(|n| n.to_str())
    {
        let trimmed = conv_id.trim();
        if !trimmed.is_empty() && trimmed != "brain" {
            return Some(trimmed.to_string());
        }
    }

    // Simplified layout: `<brain>/<conv-id>/transcript[_full].jsonl`
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        && (stem.eq_ignore_ascii_case("transcript") || stem.eq_ignore_ascii_case("transcript_full"))
        && !matches!(parent_name, "logs" | "brain" | ".system_generated")
    {
        let trimmed = parent_name.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    None
}

fn parse_antigravity_jsonl(values: &[Value], path: &Path) -> Option<NormalizedSession> {
    let mut id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut explicit_title: Option<String> = None;
    let mut started_at: Option<String> = None;
    let mut turns: Vec<Turn> = Vec::new();

    for v in values {
        if id.is_none() {
            id = extract_str(
                v,
                &[
                    "session_id",
                    "sessionId",
                    "conversation_id",
                    "conversationId",
                    "id",
                ],
            );
        }
        if cwd.is_none() {
            cwd = extract_str(v, &["cwd", "workspace", "workdir"]);
        }
        if explicit_title.is_none() {
            explicit_title = extract_str(v, &["title", "summary"]);
        }

        let ts = extract_timestamp(v, &["timestamp", "created_at", "createdAt", "ts"]);
        let typ = v.get("type").and_then(Value::as_str).unwrap_or("");

        if typ == "session_meta" {
            if started_at.is_none() {
                started_at = ts;
            }
            continue;
        }

        // Antigravity (`agy` v1.5+) structured transcript event types.
        if typ == "SYSTEM_MESSAGE" {
            continue;
        }

        if typ == "USER_INPUT" {
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();
            let mut unused = false;
            if let Some(c) = v
                .get("content")
                .or_else(|| v.get("text"))
                .or_else(|| v.get("message"))
                .or_else(|| v.get("parts"))
            {
                extract_content_and_tools(c, &mut text_parts, &mut tool_calls, &mut unused);
            }
            let text = join_text_parts(&text_parts);
            if !text.is_empty() {
                turns.push(Turn {
                    role: "user".to_string(),
                    timestamp: ts,
                    text,
                    tool_calls,
                });
            }
            continue;
        }

        if typ == "PLANNER_RESPONSE" {
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();
            let mut unused = false;
            if let Some(c) = v
                .get("content")
                .or_else(|| v.get("text"))
                .or_else(|| v.get("message"))
                .or_else(|| v.get("parts"))
            {
                extract_content_and_tools(c, &mut text_parts, &mut tool_calls, &mut unused);
            }
            extract_tool_call_list(v, &mut tool_calls);
            let mut text = join_text_parts(&text_parts);
            if text.is_empty()
                && tool_calls.is_empty()
                && let Some(thinking) = extract_str(v, &["thinking"])
            {
                text = thinking;
            }
            if !text.is_empty() || !tool_calls.is_empty() {
                turns.push(Turn {
                    role: "assistant".to_string(),
                    timestamp: ts,
                    text,
                    tool_calls,
                });
            }
            continue;
        }

        if typ == "GENERIC" {
            let source = v.get("source").and_then(Value::as_str).unwrap_or("");
            let role = match source.trim().to_ascii_uppercase().as_str() {
                "SYSTEM" | "SYSTEM_SDK" => continue,
                "USER" | "USER_EXPLICIT" => "user",
                "TOOL" => "tool",
                _ => "assistant",
            };
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();
            let mut unused = false;
            if let Some(c) = v
                .get("content")
                .or_else(|| v.get("text"))
                .or_else(|| v.get("message"))
                .or_else(|| v.get("parts"))
            {
                extract_content_and_tools(c, &mut text_parts, &mut tool_calls, &mut unused);
            }
            extract_tool_call_list(v, &mut tool_calls);
            let text = join_text_parts(&text_parts);
            if !text.is_empty() || !tool_calls.is_empty() {
                turns.push(Turn {
                    role: role.to_string(),
                    timestamp: ts,
                    text,
                    tool_calls,
                });
            }
            continue;
        }

        if typ == "tool_call" {
            let tool_name = extract_str(v, &["name", "tool", "tool_name"])
                .or_else(|| v.get("function").and_then(|f| extract_str(f, &["name"])))
                .or_else(|| {
                    v.get("payload")
                        .and_then(|p| extract_str(p, &["name", "tool"]))
                })
                .unwrap_or_else(|| "tool_call".to_string());
            let mut text_parts = Vec::new();
            let mut tool_calls = Vec::new();
            let mut unused = false;
            if let Some(c) = v.get("text").or_else(|| v.get("content")) {
                extract_content_and_tools(c, &mut text_parts, &mut tool_calls, &mut unused);
            }
            let text = join_text_parts(&text_parts);
            if text.is_empty() && tool_calls.is_empty() {
                attach_tool_call(&mut turns, tool_name, ts);
            } else {
                tool_calls.insert(0, tool_name);
                turns.push(Turn {
                    role: "assistant".to_string(),
                    timestamp: ts,
                    text,
                    tool_calls,
                });
            }
            continue;
        }

        let raw_role = v
            .get("role")
            .and_then(Value::as_str)
            .or_else(|| v.get("author").and_then(Value::as_str))
            .or(match typ {
                "user_message" => Some("user"),
                "model_response" | "assistant_message" | "agent_response" => Some("assistant"),
                "tool_response" | "tool_result" => Some("tool"),
                "system_message" => Some("system"),
                _ => None,
            });

        let Some(raw_role) = raw_role else {
            continue;
        };

        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        let mut unused = false;
        if let Some(c) = v
            .get("text")
            .or_else(|| v.get("content"))
            .or_else(|| v.get("message"))
            .or_else(|| v.get("parts"))
        {
            extract_content_and_tools(c, &mut text_parts, &mut tool_calls, &mut unused);
        }
        extract_tool_call_list(v, &mut tool_calls);

        let text = join_text_parts(&text_parts);
        if !text.is_empty() || !tool_calls.is_empty() {
            turns.push(Turn {
                role: normalize_role(raw_role),
                timestamp: ts,
                text,
                tool_calls,
            });
        }
    }

    let resolved_id = id.or_else(|| antigravity_session_id_from_path(path));

    finalize_session(
        resolved_id,
        AgentKind::Antigravity,
        path,
        explicit_title,
        cwd,
        started_at,
        None,
        turns,
    )
}

fn parse_generic_jsonl(
    values: &[Value],
    path: &Path,
    provider: AgentKind,
) -> Option<NormalizedSession> {
    let mut id: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut explicit_title: Option<String> = None;
    let mut turns = Vec::new();

    for v in values {
        if id.is_none() {
            id = extract_str(v, &["sessionId", "session_id", "chatId", "id"]);
        }
        if cwd.is_none() {
            cwd = extract_str(v, &["cwd", "workspace"]);
        }
        if explicit_title.is_none() {
            explicit_title = extract_str(v, &["title", "summary"]);
        }
        let ts = extract_timestamp(v, &["timestamp", "createdAt", "created_at"]);
        if let Some(turn) = parse_role_content_object(v, ts) {
            turns.push(turn);
        }
    }

    finalize_session(id, provider, path, explicit_title, cwd, None, None, turns)
}

fn parse_json_document(
    val: &Value,
    path: &Path,
    provider_hint: Option<AgentKind>,
) -> Vec<NormalizedSession> {
    // 1. Canonical NormalizedSession JSON (supports lossless re-import).
    if val.get("turns").and_then(Value::as_array).is_some()
        && val.get("provider").is_some()
        && let Ok(mut session) = serde_json::from_value::<NormalizedSession>(val.clone())
        && !session.turns.is_empty()
    {
        session.source_path = path.to_path_buf();
        return vec![session];
    }

    let provider = detect_json_provider(val, provider_hint);

    // 2. Gemini `{chats: [...]}` container.
    if let Some(chats) = val.get("chats").and_then(Value::as_array) {
        let contains_nested_sessions = chats
            .iter()
            .any(|c| c.get("messages").and_then(Value::as_array).is_some());

        if contains_nested_sessions {
            let mut out = Vec::new();
            for (idx, chat) in chats.iter().enumerate() {
                if let Some(mut session) = parse_messages_object(chat, provider, path) {
                    if session.id == default_id_from_path(path) {
                        session.id = format!("{}-{}", session.id, idx + 1);
                    }
                    out.push(session);
                }
            }
            return out;
        }

        // Flat `{chats: [{role/type, content, timestamp}, ...]}`
        let mut synthetic = val.clone();
        if let Some(obj) = synthetic.as_object_mut()
            && !obj.contains_key("messages")
            && let Some(c) = obj.get("chats").cloned()
        {
            obj.insert("messages".to_string(), c);
        }
        return parse_messages_object(&synthetic, provider, path)
            .into_iter()
            .collect();
    }

    // 3. Standard `{sessionId/id, messages: [...]}` (Gemini CLI, Cursor, Copilot).
    if val.get("messages").and_then(Value::as_array).is_some() {
        return parse_messages_object(val, provider, path)
            .into_iter()
            .collect();
    }

    // 4. Top-level array of message objects.
    if let Some(arr) = val.as_array() {
        let mut turns = Vec::new();
        for item in arr {
            let ts = extract_timestamp(item, &["timestamp", "createdAt", "created_at"]);
            if let Some(turn) = parse_role_content_object(item, ts) {
                turns.push(turn);
            }
        }
        return finalize_session(None, provider, path, None, None, None, None, turns)
            .into_iter()
            .collect();
    }

    Vec::new()
}

fn parse_messages_object(
    obj: &Value,
    provider: AgentKind,
    path: &Path,
) -> Option<NormalizedSession> {
    let id = extract_str(
        obj,
        &["sessionId", "session_id", "chatId", "conversationId", "id"],
    );
    let cwd = extract_str(obj, &["cwd", "workspace", "projectPath"]);
    let explicit_title = extract_str(obj, &["title", "name", "summary"]);
    let started_at =
        extract_timestamp(obj, &["startTime", "started_at", "createdAt", "created_at"]);
    let updated_at = extract_timestamp(
        obj,
        &["lastUpdated", "updated_at", "updatedAt", "modifiedAt"],
    );

    let msgs = obj.get("messages").and_then(Value::as_array)?;
    let mut turns = Vec::new();
    for m in msgs {
        let ts = extract_timestamp(m, &["timestamp", "createdAt", "created_at", "time"]);
        if let Some(turn) = parse_role_content_object(m, ts) {
            turns.push(turn);
        }
    }

    finalize_session(
        id,
        provider,
        path,
        explicit_title,
        cwd,
        started_at,
        updated_at,
        turns,
    )
}

fn parse_role_content_object(v: &Value, timestamp: Option<String>) -> Option<Turn> {
    let raw_role = v
        .get("role")
        .and_then(Value::as_str)
        .or_else(|| v.get("author").and_then(Value::as_str))
        .or_else(|| v.get("type").and_then(Value::as_str))?;

    // Skip structural non-role types like "message" when no role field is present.
    if raw_role.eq_ignore_ascii_case("message") || raw_role.eq_ignore_ascii_case("session_meta") {
        return None;
    }

    let mut role = normalize_role(raw_role);
    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();
    let mut only_tool_results = false;

    if let Some(content) = v
        .get("content")
        .or_else(|| v.get("text"))
        .or_else(|| v.get("parts"))
        .or_else(|| v.get("message"))
    {
        extract_content_and_tools(
            content,
            &mut text_parts,
            &mut tool_calls,
            &mut only_tool_results,
        );
    }
    extract_tool_call_list(v, &mut tool_calls);
    if let Some(msg) = v.get("message") {
        extract_tool_call_list(msg, &mut tool_calls);
    }

    if only_tool_results && tool_calls.is_empty() {
        role = "tool".to_string();
    }

    let text = join_text_parts(&text_parts);
    if text.is_empty() && tool_calls.is_empty() {
        return None;
    }

    Some(Turn {
        role,
        timestamp,
        text,
        tool_calls,
    })
}

fn extract_content_and_tools(
    value: &Value,
    text_parts: &mut Vec<String>,
    tool_calls: &mut Vec<String>,
    only_tool_results: &mut bool,
) {
    match value {
        Value::String(s) => {
            let t = s.trim();
            if !t.is_empty() {
                text_parts.push(t.to_string());
            }
        }
        Value::Array(items) => {
            let mut saw_tool_result = false;
            let mut saw_non_tool_result = false;
            for item in items {
                match item {
                    Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() {
                            saw_non_tool_result = true;
                            text_parts.push(t.to_string());
                        }
                    }
                    Value::Object(map) => {
                        let btype = map.get("type").and_then(Value::as_str).unwrap_or("");
                        match btype {
                            "tool_use" | "tool_call" | "function_call" => {
                                saw_non_tool_result = true;
                                if let Some(name) =
                                    map.get("name").and_then(Value::as_str).or_else(|| {
                                        map.get("function")
                                            .and_then(|f| f.get("name"))
                                            .and_then(Value::as_str)
                                    })
                                    && !name.trim().is_empty()
                                {
                                    tool_calls.push(name.trim().to_string());
                                }
                            }
                            "tool_result" => {
                                saw_tool_result = true;
                                if let Some(inner) = map.get("content") {
                                    let mut dummy = false;
                                    extract_content_and_tools(
                                        inner, text_parts, tool_calls, &mut dummy,
                                    );
                                }
                            }
                            "thinking" => {
                                // Skip internal reasoning blocks to keep transcripts crisp.
                            }
                            _ => {
                                if let Some(fc) = map.get("functionCall")
                                    && let Some(name) = fc.get("name").and_then(Value::as_str)
                                    && !name.trim().is_empty()
                                {
                                    saw_non_tool_result = true;
                                    tool_calls.push(name.trim().to_string());
                                }
                                if let Some(txt) = map
                                    .get("text")
                                    .or_else(|| map.get("content"))
                                    .and_then(Value::as_str)
                                {
                                    let t = txt.trim();
                                    if !t.is_empty() {
                                        saw_non_tool_result = true;
                                        text_parts.push(t.to_string());
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            if saw_tool_result && !saw_non_tool_result {
                *only_tool_results = true;
            }
        }
        Value::Object(map) => {
            if let Some(inner) = map
                .get("text")
                .or_else(|| map.get("content"))
                .or_else(|| map.get("parts"))
            {
                extract_content_and_tools(inner, text_parts, tool_calls, only_tool_results);
            }
        }
        _ => {}
    }
}

fn extract_tool_call_list(v: &Value, tool_calls: &mut Vec<String>) {
    for key in ["toolCalls", "tool_calls"] {
        if let Some(arr) = v.get(key).and_then(Value::as_array) {
            for item in arr {
                match item {
                    Value::String(name) if !name.trim().is_empty() => {
                        tool_calls.push(name.trim().to_string());
                    }
                    Value::Object(map) => {
                        if let Some(name) = map
                            .get("name")
                            .and_then(Value::as_str)
                            .or_else(|| {
                                map.get("function")
                                    .and_then(|f| f.get("name"))
                                    .and_then(Value::as_str)
                            })
                            .or_else(|| {
                                map.get("functionCall")
                                    .and_then(|f| f.get("name"))
                                    .and_then(Value::as_str)
                            })
                            && !name.trim().is_empty()
                        {
                            tool_calls.push(name.trim().to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn attach_tool_call(turns: &mut Vec<Turn>, tool_name: String, timestamp: Option<String>) {
    if let Some(last) = turns.last_mut()
        && last.role == "assistant"
    {
        last.tool_calls.push(tool_name);
        return;
    }
    turns.push(Turn {
        role: "assistant".to_string(),
        timestamp,
        text: String::new(),
        tool_calls: vec![tool_name],
    });
}

fn push_turn_dedup(turns: &mut Vec<Turn>, turn: Turn) {
    if let Some(last) = turns.last_mut()
        && last.role == turn.role
        && last.text == turn.text
        && !turn.text.is_empty()
    {
        for tc in turn.tool_calls {
            if !last.tool_calls.contains(&tc) {
                last.tool_calls.push(tc);
            }
        }
        if last.timestamp.is_none() {
            last.timestamp = turn.timestamp;
        }
        return;
    }
    turns.push(turn);
}

#[allow(clippy::too_many_arguments)]
fn finalize_session(
    id: Option<String>,
    provider: AgentKind,
    path: &Path,
    explicit_title: Option<String>,
    cwd: Option<String>,
    started_at: Option<String>,
    updated_at: Option<String>,
    turns: Vec<Turn>,
) -> Option<NormalizedSession> {
    if turns.is_empty() {
        return None;
    }

    let session_id = id.unwrap_or_else(|| default_id_from_path(path));

    let turn_timestamps: Vec<&str> = turns
        .iter()
        .filter_map(|t| t.timestamp.as_deref())
        .collect();
    let derived_start = turn_timestamps.iter().min().map(|s| (*s).to_string());
    let derived_end = turn_timestamps.iter().max().map(|s| (*s).to_string());

    let started = started_at.or(derived_start);
    let updated = updated_at.or(derived_end).or_else(|| started.clone());

    let title = explicit_title
        .map(|t| collapse_and_truncate(&t, 100))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| derive_title_from_turns(&turns));

    Some(NormalizedSession {
        id: session_id,
        provider,
        source_path: path.to_path_buf(),
        title,
        cwd,
        started_at: started,
        updated_at: updated,
        turns,
    })
}

fn default_id_from_path(path: &Path) -> String {
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
        let trimmed = stem.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    format!(
        "session-{}",
        short_sha256(path.to_string_lossy().as_bytes(), 12)
    )
}

fn derive_title_from_turns(turns: &[Turn]) -> String {
    if let Some(user_turn) = turns
        .iter()
        .find(|t| t.role == "user" && !t.text.trim().is_empty())
    {
        return collapse_and_truncate(&user_turn.text, 80);
    }
    if let Some(any_turn) = turns.iter().find(|t| !t.text.trim().is_empty()) {
        return collapse_and_truncate(&any_turn.text, 80);
    }
    "(untitled session)".to_string()
}

fn collapse_and_truncate(input: &str, max_chars: usize) -> String {
    let mut collapsed = String::with_capacity(input.len().min(max_chars + 16));
    let mut prev_ws = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                collapsed.push(' ');
                prev_ws = true;
            }
        } else {
            collapsed.push(ch);
            prev_ws = false;
        }
    }
    let trimmed = collapsed.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_string();
    }
    let cut: String = trimmed.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{}...", cut.trim_end())
}

fn normalize_role(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" | "human" | "user_message" => "user".to_string(),
        "assistant" | "model" | "gemini" | "ai" | "bot" | "agent" | "model_response"
        | "agent_message" | "assistant_message" => "assistant".to_string(),
        "system" | "developer" | "system_message" => "system".to_string(),
        "tool" | "tool_result" | "tool_response" | "function" | "function_response" => {
            "tool".to_string()
        }
        other => other.to_string(),
    }
}

fn extract_str(v: &Value, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(s) = v.get(k).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn normalize_epoch_secs(raw: u64) -> u64 {
    if raw >= 1_000_000_000_000_000_000 {
        raw / 1_000_000_000
    } else if raw >= 1_000_000_000_000_000 {
        raw / 1_000_000
    } else if raw >= 1_000_000_000_000 {
        raw / 1_000
    } else {
        raw
    }
}

fn extract_timestamp(v: &Value, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(val) = v.get(k) {
            match val {
                Value::String(s) => {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
                Value::Number(n) => {
                    if let Some(raw) = n.as_u64() {
                        return Some(format_utc_rfc3339(normalize_epoch_secs(raw)));
                    } else if let Some(f) = n.as_f64()
                        && f.is_finite()
                        && f >= 0.0
                        && f <= u64::MAX as f64
                    {
                        return Some(format_utc_rfc3339(normalize_epoch_secs(f as u64)));
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn join_text_parts(parts: &[String]) -> String {
    parts
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn file_mtime_rfc3339(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let secs = modified.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(format_utc_rfc3339(secs))
}

/// Resolve a session by exact ID match, or unique prefix match.
pub fn resolve_session<'a>(
    sessions: &'a [NormalizedSession],
    id_query: &str,
) -> Result<&'a NormalizedSession, String> {
    let query = id_query.trim();
    if query.is_empty() {
        return Err("session ID cannot be empty".to_string());
    }

    if let Some(exact) = sessions.iter().find(|s| s.id == query) {
        return Ok(exact);
    }

    let matches: Vec<&NormalizedSession> = sessions
        .iter()
        .filter(|s| s.id.starts_with(query))
        .collect();

    match matches.len() {
        0 => Err(format!("session '{query}' not found")),
        1 => Ok(matches[0]),
        n => {
            let preview: Vec<&str> = matches.iter().take(5).map(|s| s.id.as_str()).collect();
            Err(format!(
                "ambiguous session ID prefix '{query}' matches {n} sessions: {}",
                preview.join(", ")
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_claude_code_jsonl_with_blocks_and_malformed_lines() {
        let raw = r#"
{"type":"summary","summary":"Implement red-black tree","sessionId":"claude-123"}
not-valid-json-line
{"type":"user","sessionId":"claude-123","cwd":"/workspace/algo","timestamp":"2026-02-01T10:00:00Z","message":{"role":"user","content":"Implement a balanced tree"}}
{"type":"assistant","sessionId":"claude-123","cwd":"/workspace/algo","timestamp":"2026-02-01T10:00:05Z","message":{"role":"assistant","content":[{"type":"text","text":"I will inspect src/tree.rs first."},{"type":"tool_use","id":"toolu_1","name":"Read","input":{"file_path":"src/tree.rs"}}]}}
{"truncated":
"#;
        let outcome = parse_session_content(raw, Path::new("/tmp/s.jsonl"), None);
        assert_eq!(outcome.malformed_lines, 2);
        assert_eq!(outcome.sessions.len(), 1);
        let s = &outcome.sessions[0];
        assert_eq!(s.provider, AgentKind::ClaudeCode);
        assert_eq!(s.id, "claude-123");
        assert_eq!(s.title, "Implement red-black tree");
        assert_eq!(s.cwd.as_deref(), Some("/workspace/algo"));
        assert_eq!(s.turns.len(), 2);
        assert_eq!(s.turns[0].role, "user");
        assert_eq!(s.turns[1].role, "assistant");
        assert_eq!(s.turns[1].tool_calls, vec!["Read"]);
    }

    #[test]
    fn parses_codex_jsonl_with_meta_response_item_and_event_msg() {
        let raw = r#"
{"type":"session_meta","timestamp":"2026-02-02T08:00:00Z","payload":{"id":"codex-77","cwd":"/workspace/srv"}}
{"type":"response_item","timestamp":"2026-02-02T08:00:01Z","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Fix deadlock in worker pool"}]}}
{"type":"event_msg","timestamp":"2026-02-02T08:00:01Z","payload":{"type":"user_message","message":"Fix deadlock in worker pool"}}
{"type":"response_item","timestamp":"2026-02-02T08:00:05Z","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Checking mutex acquisition order."}]}}
{"type":"response_item","timestamp":"2026-02-02T08:00:06Z","payload":{"type":"function_call","name":"shell_command","arguments":"{}"}}
"#;
        let outcome = parse_session_content(raw, Path::new("/tmp/rollout.jsonl"), None);
        assert_eq!(outcome.malformed_lines, 0);
        assert_eq!(outcome.sessions.len(), 1);
        let s = &outcome.sessions[0];
        assert_eq!(s.provider, AgentKind::Codex);
        assert_eq!(s.id, "codex-77");
        assert_eq!(s.cwd.as_deref(), Some("/workspace/srv"));
        // Duplicate event_msg mirroring response_item is deduplicated.
        assert_eq!(s.turns.len(), 2);
        assert_eq!(s.turns[1].tool_calls, vec!["shell_command"]);
    }

    #[test]
    fn parses_antigravity_jsonl() {
        let raw = r#"
{"type":"user_message","session_id":"agy-42","cwd":"/workspace/search","timestamp":"2026-02-03T12:00:00Z","text":"Tune BM25 ranking"}
{"type":"model_response","session_id":"agy-42","timestamp":"2026-02-03T12:00:04Z","text":"Adjusting k1 and b parameters."}
{"type":"tool_call","session_id":"agy-42","timestamp":"2026-02-03T12:00:05Z","name":"edit_file"}
"#;
        let outcome = parse_session_content(raw, Path::new("/tmp/agy.jsonl"), None);
        assert_eq!(outcome.sessions.len(), 1);
        let s = &outcome.sessions[0];
        assert_eq!(s.provider, AgentKind::Antigravity);
        assert_eq!(s.id, "agy-42");
        assert_eq!(s.turns.len(), 2);
        assert_eq!(s.turns[1].tool_calls, vec!["edit_file"]);
    }

    #[test]
    fn parses_gemini_json_and_chats_variants() {
        let raw = r#"{
            "sessionId": "gem-09",
            "startTime": "2026-02-04T09:00:00Z",
            "messages": [
                {"type": "user", "content": "Explain zero-copy parsing", "timestamp": "2026-02-04T09:00:00Z"},
                {"type": "gemini", "content": "Borrow slices from the input buffer.", "timestamp": "2026-02-04T09:00:02Z", "toolCalls": [{"name": "read_file"}]}
            ]
        }"#;
        let outcome = parse_session_content(raw, Path::new("/tmp/gem.json"), None);
        assert_eq!(outcome.sessions.len(), 1);
        let s = &outcome.sessions[0];
        assert_eq!(s.provider, AgentKind::GeminiCli);
        assert_eq!(s.id, "gem-09");
        assert_eq!(s.turns.len(), 2);
        assert_eq!(s.turns[1].role, "assistant");
        assert_eq!(s.turns[1].tool_calls, vec!["read_file"]);

        let chats_raw = r#"{
            "sessionId": "gem-chats",
            "chats": [
                {"role": "user", "content": "Hello Gemini", "timestamp": 1700000000},
                {"role": "model", "content": "Hello developer", "timestamp": 1700000010}
            ]
        }"#;
        let chats_outcome = parse_session_content(chats_raw, Path::new("/tmp/chats.json"), None);
        assert_eq!(chats_outcome.sessions.len(), 1);
        assert_eq!(
            chats_outcome.sessions[0].turns[0].timestamp.as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
    }

    #[test]
    fn parses_cursor_json() {
        let raw = r#"{
            "id": "cursor-55",
            "title": "Add retry logic",
            "workspace": "/workspace/client",
            "messages": [
                {"role": "user", "text": "Add exponential backoff"},
                {"role": "assistant", "text": "Added backoff helper."}
            ]
        }"#;
        let outcome = parse_session_content(raw, Path::new("/tmp/chat.json"), None);
        assert_eq!(outcome.sessions.len(), 1);
        let s = &outcome.sessions[0];
        assert_eq!(s.provider, AgentKind::Cursor);
        assert_eq!(s.id, "cursor-55");
        assert_eq!(s.title, "Add retry logic");
        assert_eq!(s.turns.len(), 2);
    }

    #[test]
    fn path_detection_prefers_antigravity_over_gemini() {
        let p = Path::new("/home/user/.gemini/antigravity-cli/brain/conv-1/session.jsonl");
        assert_eq!(detect_provider_from_path(p), Some(AgentKind::Antigravity));
        let g = Path::new("/home/user/.gemini/tmp/proj/chats/session.json");
        assert_eq!(detect_provider_from_path(g), Some(AgentKind::GeminiCli));
    }

    #[test]
    fn resolve_session_supports_exact_and_unique_prefix() {
        let sessions = vec![
            NormalizedSession {
                id: "sess-alpha-001".to_string(),
                provider: AgentKind::ClaudeCode,
                source_path: PathBuf::from("/tmp/a.jsonl"),
                title: "A".to_string(),
                cwd: None,
                started_at: None,
                updated_at: None,
                turns: vec![],
            },
            NormalizedSession {
                id: "sess-beta-002".to_string(),
                provider: AgentKind::Codex,
                source_path: PathBuf::from("/tmp/b.jsonl"),
                title: "B".to_string(),
                cwd: None,
                started_at: None,
                updated_at: None,
                turns: vec![],
            },
        ];
        assert_eq!(
            resolve_session(&sessions, "sess-alpha-001").unwrap().id,
            "sess-alpha-001"
        );
        assert_eq!(
            resolve_session(&sessions, "sess-beta").unwrap().id,
            "sess-beta-002"
        );
        assert!(resolve_session(&sessions, "sess-").is_err());
        assert!(resolve_session(&sessions, "unknown").is_err());
    }

    #[test]
    fn parses_codex_flat_and_payload_role_content_jsonl() {
        let flat = r#"
{"role":"user","content":"Audit TLS cipher suites","timestamp":"2026-02-05T08:00:00Z"}
{"role":"assistant","content":"Checking rustls default provider."}
"#;
        let out_flat = parse_session_content(flat, Path::new("/tmp/flat-codex.jsonl"), None);
        assert_eq!(out_flat.sessions.len(), 1);
        assert_eq!(out_flat.sessions[0].provider, AgentKind::Codex);
        assert_eq!(out_flat.sessions[0].turns.len(), 2);

        let wrapped = r#"
{"payload":{"role":"user","content":"Review SQL index selectivity"},"timestamp":"2026-02-05T09:00:00Z"}
{"payload":{"role":"assistant","content":"Composite btree index on (tenant_id, created_at) is optimal."}}
"#;
        let out_wrapped =
            parse_session_content(wrapped, Path::new("/tmp/wrapped-codex.jsonl"), None);
        assert_eq!(out_wrapped.sessions.len(), 1);
        assert_eq!(out_wrapped.sessions[0].provider, AgentKind::Codex);
        assert_eq!(out_wrapped.sessions[0].turns.len(), 2);
    }

    #[test]
    fn parses_antigravity_author_and_gemini_nested_chats() {
        let agy = r#"
{"author":"user","message":"Summarize memory layout","timestamp":"2026-02-06T10:00:00Z"}
{"author":"model","content":"Struct fields are aligned to 8-byte boundaries."}
"#;
        let agy_out = parse_session_content(agy, Path::new("/tmp/author.jsonl"), None);
        assert_eq!(agy_out.sessions.len(), 1);
        assert_eq!(agy_out.sessions[0].provider, AgentKind::Antigravity);
        assert_eq!(agy_out.sessions[0].turns.len(), 2);
        assert_eq!(agy_out.sessions[0].turns[1].role, "assistant");

        let nested_chats = r#"{
            "chats": [
                {
                    "sessionId": "gem-nested-1",
                    "messages": [
                        {"role": "user", "content": "First chat"},
                        {"role": "model", "content": "First reply"}
                    ]
                },
                {
                    "sessionId": "gem-nested-2",
                    "messages": [
                        {"role": "user", "content": "Second chat"},
                        {"role": "model", "content": "Second reply"}
                    ]
                }
            ]
        }"#;
        let nested_out = parse_session_content(nested_chats, Path::new("/tmp/multi.json"), None);
        assert_eq!(nested_out.sessions.len(), 2);
        assert_eq!(nested_out.sessions[0].id, "gem-nested-1");
        assert_eq!(nested_out.sessions[1].id, "gem-nested-2");
        assert_eq!(nested_out.sessions[0].provider, AgentKind::GeminiCli);
    }

    #[test]
    fn truncates_multibyte_utf8_titles_safely() {
        let long_unicode = "🦀".repeat(120);
        let collapsed = collapse_and_truncate(&long_unicode, 20);
        assert_eq!(collapsed.chars().count(), 20);
        assert!(collapsed.ends_with("..."));
    }

    #[test]
    fn normalizes_numeric_timestamps_across_sec_ms_us_ns() {
        let expected = Some("2023-11-14T22:13:20Z".to_string());
        let sec = serde_json::json!({"timestamp": 1_700_000_000_u64});
        let ms = serde_json::json!({"timestamp": 1_700_000_000_000_u64});
        let us = serde_json::json!({"timestamp": 1_700_000_000_000_000_u64});
        let ns = serde_json::json!({"timestamp": 1_700_000_000_000_000_000_u64});
        let flt_us = serde_json::json!({"timestamp": 1_700_000_000_000_000.0_f64});

        assert_eq!(extract_timestamp(&sec, &["timestamp"]), expected);
        assert_eq!(extract_timestamp(&ms, &["timestamp"]), expected);
        assert_eq!(extract_timestamp(&us, &["timestamp"]), expected);
        assert_eq!(extract_timestamp(&ns, &["timestamp"]), expected);
        assert_eq!(extract_timestamp(&flt_us, &["timestamp"]), expected);
    }

    #[test]
    fn scan_options_enforces_max_files_and_max_total_bytes_caps() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("agentlog-unit-caps-{pid}"));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        for i in 0..5 {
            let line = format!(
                "{{\"type\":\"user_message\",\"session_id\":\"cap-{i}\",\"timestamp\":\"2026-06-01T00:00:0{i}Z\",\"text\":\"Session payload {i} with padding {}\"}}\n",
                "x".repeat(120)
            );
            fs::write(base.join(format!("s-{i}.jsonl")), line).unwrap();
        }

        // 1. max_files cap stops at 2 files with clean warning
        let file_cap = discover_sessions_with_options(
            Some(&base),
            None,
            ScanOptions {
                max_files: 2,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(file_cap.files_scanned, 2);
        assert_eq!(file_cap.sessions.len(), 2);
        assert!(file_cap.limit_reached);
        assert!(
            file_cap
                .warnings
                .iter()
                .any(|w| w.contains("max_files (2) exceeded"))
        );

        // 2. max_total_bytes cap stops cleanly before exceeding cumulative byte budget
        let one_file_len = fs::metadata(base.join("s-0.jsonl")).unwrap().len() as usize;
        let byte_cap = discover_sessions_with_options(
            Some(&base),
            None,
            ScanOptions {
                max_total_bytes: one_file_len * 2 + 10,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(byte_cap.sessions.len(), 2);
        assert!(byte_cap.bytes_read <= one_file_len * 2 + 10);
        assert!(byte_cap.limit_reached);
        assert!(
            byte_cap
                .warnings
                .iter()
                .any(|w| w.contains("max_total_bytes"))
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_real_antigravity_v15_schema_and_derives_conv_id() {
        let raw = concat!(
            r#"{"step_index":0,"source":"SYSTEM_SDK","type":"SYSTEM_MESSAGE","status":"DONE","created_at":"2026-12-09T06:35:22Z","content":"SessionStart hook"}"#,
            "\n",
            r#"{"step_index":1,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-12-09T06:35:12Z","content":"Audit symlink containment across crates."}"#,
            "\n",
            r#"{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-09T06:35:26Z","model":"gemini-4-neon-xhigh","input_tokens":12942,"cache_read_tokens":0,"output_tokens":1956,"thinking":"Inspecting fs.rs first.","tool_calls":[{"name":"read_file","args":{"Path":"fs.rs"}}]}"#,
            "\n",
            r#"{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","created_at":"2026-12-09T06:35:41Z","content":"Read 176 lines of fs.rs"}"#,
            "\n",
            r#"{"step_index":4,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-09T06:36:00Z","model":"gemini-4-neon-xhigh","input_tokens":500,"cache_read_tokens":10000,"output_tokens":120,"thinking":"Pure thinking step with no content or tools."}"#,
            "\n",
            r#"{"step_index":5,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-09T06:36:14Z","model":"gemini-4-neon-xhigh","input_tokens":400,"cache_read_tokens":12000,"output_tokens":200,"content":"All symlink checks verified."}"#,
            "\n",
        );

        let path = Path::new(
            "/Users/example/.gemini/antigravity-cli/brain/97039c52-5c42-4d30-95ad-36f6ad1ddedf/.system_generated/logs/transcript_full.jsonl",
        );
        // Pass provider_hint = None to verify structural detection works without path hints too.
        let outcome = parse_session_content(raw, path, None);
        assert_eq!(outcome.malformed_lines, 0);
        assert_eq!(outcome.sessions.len(), 1);
        let s = &outcome.sessions[0];
        assert_eq!(s.provider, AgentKind::Antigravity);
        assert_eq!(s.id, "97039c52-5c42-4d30-95ad-36f6ad1ddedf");
        // SYSTEM_MESSAGE skipped; USER_INPUT + 3 PLANNER_RESPONSE + GENERIC = 5 turns.
        assert_eq!(s.turns.len(), 5);
        assert_eq!(s.turns[0].role, "user");
        assert_eq!(s.turns[0].text, "Audit symlink containment across crates.");
        assert_eq!(s.turns[1].role, "assistant");
        assert_eq!(s.turns[1].tool_calls, vec!["read_file"]);
        assert_eq!(s.turns[2].role, "assistant");
        assert_eq!(s.turns[2].text, "Read 176 lines of fs.rs");
        assert_eq!(s.turns[3].role, "assistant");
        assert_eq!(
            s.turns[3].text,
            "Pure thinking step with no content or tools."
        );
        assert_eq!(s.turns[4].role, "assistant");
        assert_eq!(s.turns[4].text, "All symlink checks verified.");
    }

    #[test]
    fn antigravity_brain_walk_skips_transient_dirs_and_deduplicates_transcripts() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("agentlog-agy-dedup-{pid}"));
        let _ = fs::remove_dir_all(&base);
        let conv = base
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join("conv-dedup-123");
        let logs = conv.join(".system_generated").join("logs");
        fs::create_dir_all(logs.join("chunks").join("transcript")).unwrap();
        for noisy in [
            conv.join(".system_generated").join("messages"),
            conv.join(".system_generated").join("steps"),
            conv.join(".system_generated").join("tasks"),
            conv.join(".system_generated").join("swarm"),
            conv.join(".system_generated").join("subagents"),
            conv.join("scratch"),
            conv.join(".user_uploaded"),
        ] {
            fs::create_dir_all(&noisy).unwrap();
            fs::write(noisy.join("corrupt.jsonl"), b"{{{not valid json\n").unwrap();
        }
        fs::write(
            logs.join("chunks")
                .join("transcript")
                .join("00000000.jsonl"),
            b"{{{chunk garbage\n",
        )
        .unwrap();

        let compact = concat!(
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-09T06:00:00Z","content":"Compact prompt"}"#,
            "\n"
        );
        let full = concat!(
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-09T06:00:00Z","content":"Full prompt with extra detail"}"#,
            "\n",
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","created_at":"2026-12-09T06:00:05Z","model":"gemini-4-neon-xhigh","input_tokens":100,"output_tokens":50,"content":"Full reply"}"#,
            "\n"
        );
        fs::write(logs.join("transcript.jsonl"), compact).unwrap();
        fs::write(logs.join("transcript_full.jsonl"), full).unwrap();

        // 1. Default cap: prefers `transcript_full.jsonl`, emits 1 session, 0 malformed lines.
        let report =
            discover_sessions_with_options(Some(&conv), None, ScanOptions::default()).unwrap();
        assert_eq!(report.sessions.len(), 1);
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.malformed_lines, 0);
        assert_eq!(report.sessions[0].provider, AgentKind::Antigravity);
        assert_eq!(report.sessions[0].id, "conv-dedup-123");
        assert!(
            report.sessions[0]
                .source_path
                .ends_with("transcript_full.jsonl")
        );
        assert_eq!(report.sessions[0].turns.len(), 2);

        // 2. Tight cap where `transcript_full.jsonl` exceeds `max_file_bytes` but `transcript.jsonl` fits:
        //    cleanly falls back to `transcript.jsonl` with 1 session and 0 malformed lines.
        let fallback_cap = compact.len() + 8;
        assert!(full.len() > fallback_cap);
        let fallback_report = discover_sessions_with_options(
            Some(&conv),
            None,
            ScanOptions {
                max_file_bytes: fallback_cap,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(fallback_report.sessions.len(), 1);
        assert_eq!(fallback_report.malformed_lines, 0);
        assert_eq!(fallback_report.oversized_files, 0);
        assert!(
            fallback_report.sessions[0]
                .source_path
                .ends_with("transcript.jsonl")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_codex_v0154_response_item_agent_message_custom_tool_call_and_compacted() {
        let raw = concat!(
            r#"{"type":"session_meta","timestamp":"2026-12-08T10:00:00Z","payload":{"id":"codex-v154-01","cwd":"/work/core"}}"#,
            "\n",
            r#"{"type":"turn_context","timestamp":"2026-12-08T10:00:01Z","payload":{"cwd":"/work/core","model":"gpt-5.4"}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-12-08T10:00:02Z","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Patch the parser."}]}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-12-08T10:00:03Z","payload":{"type":"reasoning","summary":[{"type":"summary_text","text":"private chain of thought"}]}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-12-08T10:00:04Z","payload":{"type":"agent_message","message":"Applying the parser fix now."}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-12-08T10:00:05Z","payload":{"type":"custom_tool_call","name":"apply_patch","input":"*** Begin Patch"}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-12-08T10:00:06Z","payload":{"type":"custom_tool_call_output","output":"Success. Updated 1 file."}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-12-08T10:00:07Z","payload":{"type":"function_call","name":"exec_command","arguments":"{\"cmd\":\"cargo test\"}"}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-12-08T10:00:08Z","payload":{"type":"function_call_output","output":[{"type":"input_text","text":"12 passed"}]}}"#,
            "\n",
            r#"{"type":"compacted","timestamp":"2026-12-08T10:00:09Z","payload":{"message":"Earlier context compacted.","replacement_history":[]}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-12-08T10:00:10Z","payload":{"type":"compacted","message":""}}"#,
            "\n",
        );

        let outcome = parse_session_content(raw, Path::new("/tmp/rollout-v154.jsonl"), None);
        assert_eq!(outcome.malformed_lines, 0);
        assert_eq!(outcome.sessions.len(), 1);
        let s = &outcome.sessions[0];
        assert_eq!(s.provider, AgentKind::Codex);
        assert_eq!(s.id, "codex-v154-01");
        // Verify no bogus `reasoning` or `compacted` roles exist.
        assert!(
            s.turns
                .iter()
                .all(|t| matches!(t.role.as_str(), "user" | "assistant" | "tool" | "system"))
        );
        // user -> assistant(agent_message + apply_patch) -> tool(Success) -> assistant(exec_command) -> tool(12 passed) -> system(compacted)
        assert_eq!(s.turns.len(), 6);
        assert_eq!(s.turns[0].role, "user");
        assert_eq!(s.turns[1].role, "assistant");
        assert_eq!(s.turns[1].text, "Applying the parser fix now.");
        assert_eq!(s.turns[1].tool_calls, vec!["apply_patch"]);
        assert_eq!(s.turns[2].role, "tool");
        assert_eq!(s.turns[2].text, "Success. Updated 1 file.");
        assert_eq!(s.turns[3].role, "assistant");
        assert_eq!(s.turns[3].tool_calls, vec!["exec_command"]);
        assert_eq!(s.turns[4].role, "tool");
        assert_eq!(s.turns[4].text, "12 passed");
        assert_eq!(s.turns[5].role, "system");
        assert_eq!(s.turns[5].text, "Earlier context compacted.");
    }

    #[test]
    fn parses_cursor_agent_transcripts_role_only_jsonl() {
        let raw = concat!(
            r#"{"role":"user","message":{"content":[{"type":"text","text":"Refactor router middleware"}]}}"#,
            "\n",
            r#"{"role":"assistant","message":{"content":[{"type":"text","text":"Updated router middleware handlers."}]}}"#,
            "\n",
            r#"{"role":"user","content":"Add unit coverage"}"#,
            "\n",
        );
        let path = Path::new(
            "/Users/example/.cursor/projects/demo-repo/agent-transcripts/cur-sid-42/cur-sid-42.jsonl",
        );
        let hint = detect_provider_from_path(path);
        assert_eq!(hint, Some(AgentKind::Cursor));

        let outcome = parse_session_content(raw, path, hint);
        assert_eq!(outcome.malformed_lines, 0);
        assert_eq!(outcome.sessions.len(), 1);
        let s = &outcome.sessions[0];
        assert_eq!(s.provider, AgentKind::Cursor);
        assert_eq!(s.id, "cur-sid-42");
        assert_eq!(s.turns.len(), 3);
        assert_eq!(s.turns[0].role, "user");
        assert_eq!(s.turns[0].text, "Refactor router middleware");
        assert_eq!(s.turns[1].role, "assistant");
        assert_eq!(s.turns[1].text, "Updated router middleware handlers.");
        assert_eq!(s.turns[2].role, "user");
        assert_eq!(s.turns[2].text, "Add unit coverage");
    }

    #[cfg(unix)]
    #[test]
    fn discovery_allows_in_home_symlink_root_and_rejects_escape_and_descendant_symlinks() {
        use std::os::unix::fs::symlink;

        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("agentlog-symlink-roots-{pid}"));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let real_claude = home.join("personal-os").join("infra").join("claude");
        let real_projects = real_claude.join("projects");
        let outside = base.join("outside");
        fs::create_dir_all(&real_projects).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(
            real_projects.join("good.jsonl"),
            r#"{"type":"user","sessionId":"stow-ok-1","timestamp":"2026-12-09T01:00:00Z","message":{"role":"user","content":"Hello from GNU Stow home"}}"#,
        )
        .unwrap();
        let outside_file = outside.join("secret.jsonl");
        fs::write(
            &outside_file,
            r#"{"type":"user","sessionId":"secret-outside","timestamp":"2026-12-09T01:00:00Z","message":{"role":"user","content":"MUST NOT BE READ"}}"#,
        )
        .unwrap();

        // In-home Stow symlinked ancestor `~/.claude -> ~/personal-os/infra/claude`
        let dot_claude = home.join(".claude");
        symlink(&real_claude, &dot_claude).unwrap();
        // Descendant symlink inside the allowed root must still be skipped!
        symlink(&outside_file, real_projects.join("descendant-link.jsonl")).unwrap();
        // Escaping symlink root `~/.escape -> outside`
        let escape_root = home.join(".escape");
        symlink(&outside, &escape_root).unwrap();

        let report = discover_sessions_in_roots_with_home_and_options(
            &[
                (dot_claude.join("projects"), Some(AgentKind::ClaudeCode)),
                (escape_root.clone(), Some(AgentKind::Codex)),
            ],
            None,
            &home,
            ScanOptions::default(),
        );

        assert_eq!(report.sessions.len(), 1);
        assert_eq!(report.sessions[0].id, "stow-ok-1");
        assert_eq!(report.sessions[0].provider, AgentKind::ClaudeCode);
        // 1 descendant symlink + 1 rejected escaping root symlink
        assert_eq!(report.symlinks_skipped, 2);
        assert!(report.roots_checked[0].readable);
        assert!(report.roots_checked[0].error.is_none());
        assert!(report.roots_checked[1].is_symlink);
        assert!(report.roots_checked[1].error.is_some());

        let _ = fs::remove_dir_all(&base);
    }
}
