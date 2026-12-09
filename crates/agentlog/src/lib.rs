//! `agentlog` — unified cross-agent session search and lossless cross-provider session resume.
//!
//! Pure Rust, zero unsafe code, zero C FFI, zero network calls.
//! Discovers local transcripts from Claude Code, Codex CLI, Antigravity CLI,
//! Gemini CLI, Cursor, and Copilot; indexes them with Okapi BM25; and exports
//! context-portable continuation transcripts across providers.

#![forbid(unsafe_code)]

pub mod parser;
pub mod resume;

pub use parser::{
    DEFAULT_MAX_FILES, DEFAULT_MAX_TOTAL_BYTES, DiscoveryReport, FileParseOutcome,
    MAX_SESSION_BYTES, MAX_WALK_DEPTH, NormalizedSession, RootStatus, ScanOptions, Turn,
    discover_sessions, discover_sessions_in_roots, discover_sessions_in_roots_with_options,
    discover_sessions_with_options, parse_session_content, parse_session_file, resolve_session,
};
pub use resume::{ResumeOptions, ResumeResult, TargetFormat, convert_session, write_resume_output};

use agentkit_core::agents::AgentKind;
use agentkit_core::bm25::Bm25Index;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// A single ranked session hit returned by [`search_sessions`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSearchHit {
    pub session_id: String,
    pub provider: AgentKind,
    pub title: String,
    pub timestamp: Option<String>,
    pub cwd: Option<String>,
    pub source_path: PathBuf,
    pub turn_count: usize,
    pub score: f64,
    pub snippet: String,
}

/// Complete result of a BM25 full-text search across normalized sessions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchOutput {
    pub query: String,
    pub total_sessions_indexed: usize,
    pub total_hits: usize,
    pub elapsed_us: u64,
    pub hits: Vec<SessionSearchHit>,
}

/// Per-provider aggregate metrics for `agentlog stats`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderStats {
    pub provider: String,
    pub sessions: usize,
    pub turns: usize,
    pub tool_calls: usize,
    pub total_chars: usize,
}

/// Aggregate corpus statistics returned by [`compute_stats`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStats {
    pub total_sessions: usize,
    pub total_turns: usize,
    pub total_tool_calls: usize,
    pub total_chars: usize,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_read: usize,
    pub limit_reached: bool,
    pub malformed_lines: usize,
    pub symlinks_skipped: usize,
    pub oversized_files: usize,
    pub earliest_session: Option<String>,
    pub latest_session: Option<String>,
    pub elapsed_us: u64,
    pub by_provider: Vec<ProviderStats>,
}

/// Diagnostic health report returned by [`run_doctor`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub status: String,
    pub roots: Vec<RootStatus>,
    pub total_sessions: usize,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_read: usize,
    pub limit_reached: bool,
    pub malformed_lines: usize,
    pub symlinks_skipped: usize,
    pub oversized_files: usize,
    pub max_session_bytes: usize,
    pub elapsed_us: u64,
    pub warnings: Vec<String>,
}

/// Index all provided sessions into [`Bm25Index`] and return the top `limit` ranked hits.
pub fn search_sessions(sessions: &[NormalizedSession], query: &str, limit: usize) -> SearchOutput {
    let start = Instant::now();
    let mut index = Bm25Index::new();

    for session in sessions {
        index.add_document(session.id.clone(), build_search_document(session));
    }

    let raw_hits = index.search(query, limit);
    let hits: Vec<SessionSearchHit> = raw_hits
        .into_iter()
        .filter_map(|hit| {
            let session = sessions.get(hit.doc_index)?;
            Some(SessionSearchHit {
                session_id: session.id.clone(),
                provider: session.provider,
                title: session.title.clone(),
                timestamp: session
                    .updated_at
                    .clone()
                    .or_else(|| session.started_at.clone()),
                cwd: session.cwd.clone(),
                source_path: session.source_path.clone(),
                turn_count: session.turns.len(),
                score: hit.score,
                snippet: hit.snippet,
            })
        })
        .collect();

    let elapsed_us = start.elapsed().as_micros() as u64;
    SearchOutput {
        query: query.to_string(),
        total_sessions_indexed: sessions.len(),
        total_hits: hits.len(),
        elapsed_us,
        hits,
    }
}

/// Build the searchable text representation of a session (title + turns + tool calls).
pub fn build_search_document(session: &NormalizedSession) -> String {
    let mut parts = Vec::with_capacity(session.turns.len() + 2);
    if !session.title.is_empty() {
        parts.push(session.title.clone());
    }
    for turn in &session.turns {
        let mut line = String::with_capacity(turn.text.len() + 24);
        line.push('[');
        line.push_str(&turn.role);
        line.push_str("] ");
        if !turn.text.is_empty() {
            line.push_str(&turn.text);
        }
        if !turn.tool_calls.is_empty() {
            if !turn.text.is_empty() {
                line.push(' ');
            }
            line.push_str("(tools: ");
            line.push_str(&turn.tool_calls.join(", "));
            line.push(')');
        }
        parts.push(line);
    }
    parts.join("\n")
}

/// Compute aggregate corpus statistics from a [`DiscoveryReport`].
pub fn compute_stats(report: &DiscoveryReport, elapsed_us: u64) -> SessionStats {
    let mut by_provider_map: BTreeMap<String, ProviderStats> = BTreeMap::new();
    let mut total_turns = 0usize;
    let mut total_tool_calls = 0usize;
    let mut total_chars = 0usize;
    let mut earliest: Option<&str> = None;
    let mut latest: Option<&str> = None;

    for session in &report.sessions {
        let turns = session.turns.len();
        let tool_calls: usize = session.turns.iter().map(|t| t.tool_calls.len()).sum();
        let chars: usize = session.turns.iter().map(|t| t.text.chars().count()).sum();

        total_turns += turns;
        total_tool_calls += tool_calls;
        total_chars += chars;

        if let Some(ts) = session.started_at.as_deref()
            && earliest.is_none_or(|cur| ts < cur)
        {
            earliest = Some(ts);
        }
        if let Some(ts) = session
            .updated_at
            .as_deref()
            .or(session.started_at.as_deref())
            && latest.is_none_or(|cur| ts > cur)
        {
            latest = Some(ts);
        }

        let key = session.provider.as_str().to_string();
        let entry = by_provider_map
            .entry(key.clone())
            .or_insert_with(|| ProviderStats {
                provider: key,
                ..ProviderStats::default()
            });
        entry.sessions += 1;
        entry.turns += turns;
        entry.tool_calls += tool_calls;
        entry.total_chars += chars;
    }

    SessionStats {
        total_sessions: report.sessions.len(),
        total_turns,
        total_tool_calls,
        total_chars,
        files_scanned: report.files_scanned,
        files_skipped: report.files_skipped,
        bytes_read: report.bytes_read,
        limit_reached: report.limit_reached,
        malformed_lines: report.malformed_lines,
        symlinks_skipped: report.symlinks_skipped,
        oversized_files: report.oversized_files,
        earliest_session: earliest.map(str::to_string),
        latest_session: latest.map(str::to_string),
        elapsed_us,
        by_provider: by_provider_map.into_values().collect(),
    }
}

/// Inspect discovery roots and parse health for `agentlog doctor`.
pub fn run_doctor(root: Option<&Path>) -> DoctorReport {
    let start = Instant::now();

    let report = match root {
        Some(custom_root) => {
            let hint = parser::detect_provider_from_path(custom_root);
            discover_sessions_in_roots(&[(custom_root.to_path_buf(), hint)], None)
        }
        None => discover_sessions(None, None).unwrap_or_default(),
    };

    let elapsed_us = start.elapsed().as_micros() as u64;
    let has_root_error = report.roots_checked.iter().any(|r| r.error.is_some());
    let any_root_exists = report.roots_checked.iter().any(|r| r.exists && r.readable);
    let has_warnings = !report.warnings.is_empty()
        || report.limit_reached
        || report.malformed_lines > 0
        || report.symlinks_skipped > 0
        || report.oversized_files > 0;

    let healthy = any_root_exists && !has_root_error;
    let status = if !healthy {
        "WARN".to_string()
    } else if has_warnings {
        "OK (with warnings)".to_string()
    } else {
        "OK".to_string()
    };

    DoctorReport {
        healthy,
        status,
        roots: report.roots_checked,
        total_sessions: report.sessions.len(),
        files_scanned: report.files_scanned,
        files_skipped: report.files_skipped,
        bytes_read: report.bytes_read,
        limit_reached: report.limit_reached,
        malformed_lines: report.malformed_lines,
        symlinks_skipped: report.symlinks_skipped,
        oversized_files: report.oversized_files,
        max_session_bytes: MAX_SESSION_BYTES,
        elapsed_us,
        warnings: report.warnings,
    }
}

/// Format an elapsed duration in microseconds cleanly as `N µs` or `N.NN ms`.
pub fn format_elapsed(elapsed_us: u64) -> String {
    if elapsed_us < 1000 {
        format!("{elapsed_us} µs")
    } else {
        format!("{:.2} ms", elapsed_us as f64 / 1000.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_session(id: &str, provider: AgentKind, title: &str, text: &str) -> NormalizedSession {
        NormalizedSession {
            id: id.to_string(),
            provider,
            source_path: PathBuf::from(format!("/tmp/{id}.jsonl")),
            title: title.to_string(),
            cwd: Some("/workspace/demo".to_string()),
            started_at: Some("2026-04-01T10:00:00Z".to_string()),
            updated_at: Some("2026-04-01T10:10:00Z".to_string()),
            turns: vec![Turn {
                role: "user".to_string(),
                timestamp: Some("2026-04-01T10:00:00Z".to_string()),
                text: text.to_string(),
                tool_calls: vec![],
            }],
        }
    }

    #[test]
    fn bm25_search_ranks_most_relevant_session_first() {
        let sessions = vec![
            mk_session(
                "s1",
                AgentKind::ClaudeCode,
                "Frontend CSS layout",
                "Adjust flexbox grid alignment and button spacing.",
            ),
            mk_session(
                "s2",
                AgentKind::Codex,
                "Postgres migration deadlock",
                "Diagnose postgres migration deadlock on advisory lock table during concurrent deploy.",
            ),
            mk_session(
                "s3",
                AgentKind::GeminiCli,
                "Postgres backup script",
                "Schedule nightly postgres dump to archive directory.",
            ),
        ];

        let out = search_sessions(&sessions, "postgres migration deadlock", 10);
        assert_eq!(out.total_sessions_indexed, 3);
        assert_eq!(out.hits.len(), 2);
        assert_eq!(out.hits[0].session_id, "s2");
        assert_eq!(out.hits[1].session_id, "s3");
        assert!(out.hits[0].score > out.hits[1].score);
        assert!(out.hits[0].snippet.to_lowercase().contains("deadlock"));
        assert!(out.elapsed_us < 50_000, "search took {} us", out.elapsed_us);
    }

    #[test]
    fn compute_stats_aggregates_provider_totals() {
        let mut report = DiscoveryReport {
            files_scanned: 2,
            malformed_lines: 3,
            ..Default::default()
        };
        report.sessions.push(mk_session(
            "a1",
            AgentKind::ClaudeCode,
            "Title A",
            "hello world",
        ));
        report.sessions.push(NormalizedSession {
            id: "b1".to_string(),
            provider: AgentKind::Antigravity,
            source_path: PathBuf::from("/tmp/b1.jsonl"),
            title: "Title B".to_string(),
            cwd: None,
            started_at: Some("2026-03-01T00:00:00Z".to_string()),
            updated_at: Some("2026-05-01T00:00:00Z".to_string()),
            turns: vec![Turn {
                role: "assistant".to_string(),
                timestamp: None,
                text: "done".to_string(),
                tool_calls: vec!["Read".to_string(), "Edit".to_string()],
            }],
        });

        let stats = compute_stats(&report, 420);
        assert_eq!(stats.total_sessions, 2);
        assert_eq!(stats.total_turns, 2);
        assert_eq!(stats.total_tool_calls, 2);
        assert_eq!(stats.malformed_lines, 3);
        assert_eq!(
            stats.earliest_session.as_deref(),
            Some("2026-03-01T00:00:00Z")
        );
        assert_eq!(
            stats.latest_session.as_deref(),
            Some("2026-05-01T00:00:00Z")
        );
        assert_eq!(stats.by_provider.len(), 2);
    }

    #[test]
    fn compute_stats_counts_utf8_chars_not_bytes() {
        let mut report = DiscoveryReport::default();
        // 10 Unicode scalar values ("🦀 café 日本語"), 20 UTF-8 bytes.
        let multibyte = "🦀 café 日本語";
        assert_eq!(multibyte.chars().count(), 10);
        assert!(multibyte.len() > 10);

        report.sessions.push(mk_session(
            "utf8-1",
            AgentKind::ClaudeCode,
            "Unicode test",
            multibyte,
        ));

        let stats = compute_stats(&report, 10);
        assert_eq!(stats.total_chars, 10);
        assert_eq!(stats.by_provider[0].total_chars, 10);
    }

    #[test]
    fn format_elapsed_renders_micros_and_millis() {
        assert_eq!(format_elapsed(85), "85 µs");
        assert_eq!(format_elapsed(1450), "1.45 ms");
    }
}
