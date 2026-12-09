//! `agentlog` CLI — unified cross-agent session search and cross-provider session resume.

#![forbid(unsafe_code)]

use agentkit_core::agents::AgentKind;
use agentlog::{
    NormalizedSession, ResumeOptions, TargetFormat, compute_stats, convert_session,
    discover_sessions, format_elapsed, resolve_session, run_doctor, search_sessions,
    write_resume_output,
};
use clap::{Parser, Subcommand};
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

#[derive(Debug, Parser)]
#[command(
    name = "agentlog",
    version,
    about = "Unified cross-agent session search (BM25) and lossless cross-provider session resume"
)]
struct Cli {
    /// Override discovery root directory (instead of scanning default provider session directories)
    #[arg(long, global = true, value_name = "DIR")]
    root: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Full-text Okapi BM25 search across local coding-agent sessions
    Search {
        /// Search query terms
        #[arg(required = true)]
        query: Vec<String>,

        /// Filter sessions to a single provider (claude, codex, antigravity, gemini, cursor, copilot)
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,

        /// Maximum number of search hits to display
        #[arg(long, default_value_t = 20)]
        limit: usize,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// List discovered coding-agent sessions sorted by most recent activity
    List {
        /// Filter sessions to a single provider (claude, codex, antigravity, gemini, cursor, copilot)
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,

        /// Maximum number of sessions to display
        #[arg(long, default_value_t = 25)]
        limit: usize,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Inspect a single session's metadata and full normalized transcript
    Show {
        /// Session ID (exact match or unique prefix)
        id: String,

        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Convert any provider's session into a portable continuation transcript
    Resume {
        /// Session ID (exact match or unique prefix)
        session_id: String,

        /// Target format: markdown, claude, codex, antigravity, gemini, json
        #[arg(long = "to", value_name = "FORMAT")]
        to: String,

        /// Maximum number of most recent turns to include (0 = unlimited)
        #[arg(long, default_value_t = 40)]
        max_turns: usize,

        /// Atomically write converted transcript to a file instead of stdout
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },

    /// Display aggregate statistics across discovered sessions and providers
    Stats {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },

    /// Inspect session discovery roots, symlink safety, and parse diagnostics
    Doctor {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct SessionSummary {
    id: String,
    provider: AgentKind,
    title: String,
    cwd: Option<String>,
    started_at: Option<String>,
    updated_at: Option<String>,
    turn_count: usize,
    tool_call_count: usize,
    source_path: PathBuf,
}

#[derive(Debug, Serialize)]
struct ListOutput {
    total: usize,
    shown: usize,
    sessions: Vec<SessionSummary>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let root = cli.root.as_deref();

    match cli.command {
        Command::Search {
            query,
            provider,
            limit,
            json,
        } => {
            let provider_filter = parse_provider_arg(provider.as_deref())?;
            let report = discover_sessions(root, provider_filter)?;
            let query_str = query.join(" ");
            let results = search_sessions(&report.sessions, &query_str, limit);

            if json {
                print_json(&results)?;
            } else if results.hits.is_empty() {
                println!(
                    "No matching sessions found for \"{}\" (indexed {} session(s) in {}).",
                    results.query,
                    results.total_sessions_indexed,
                    format_elapsed(results.elapsed_us)
                );
            } else {
                println!(
                    "Found {} hit(s) across {} session(s) in {}:\n",
                    results.total_hits,
                    results.total_sessions_indexed,
                    format_elapsed(results.elapsed_us)
                );
                for (idx, hit) in results.hits.iter().enumerate() {
                    let ts = hit.timestamp.as_deref().unwrap_or("unknown");
                    println!(
                        "{}. [{}] {}  (score: {:.3}, {} turn(s), {})",
                        idx + 1,
                        hit.provider.as_str(),
                        hit.session_id,
                        hit.score,
                        hit.turn_count,
                        ts
                    );
                    println!("   Title: {}", hit.title);
                    if !hit.snippet.is_empty() {
                        println!("   Match: {}", hit.snippet);
                    }
                }
            }
            Ok(())
        }

        Command::List {
            provider,
            limit,
            json,
        } => {
            let provider_filter = parse_provider_arg(provider.as_deref())?;
            let report = discover_sessions(root, provider_filter)?;
            let total = report.sessions.len();
            let shown_sessions: Vec<&NormalizedSession> =
                report.sessions.iter().take(limit).collect();

            if json {
                let payload = ListOutput {
                    total,
                    shown: shown_sessions.len(),
                    sessions: shown_sessions
                        .iter()
                        .map(|s| SessionSummary {
                            id: s.id.clone(),
                            provider: s.provider,
                            title: s.title.clone(),
                            cwd: s.cwd.clone(),
                            started_at: s.started_at.clone(),
                            updated_at: s.updated_at.clone(),
                            turn_count: s.turns.len(),
                            tool_call_count: s.turns.iter().map(|t| t.tool_calls.len()).sum(),
                            source_path: s.source_path.clone(),
                        })
                        .collect(),
                };
                print_json(&payload)?;
            } else if shown_sessions.is_empty() {
                println!("No sessions found.");
            } else {
                println!(
                    "Showing {} of {} session(s):\n",
                    shown_sessions.len(),
                    total
                );
                for s in shown_sessions {
                    let ts = s
                        .updated_at
                        .as_deref()
                        .or(s.started_at.as_deref())
                        .unwrap_or("unknown");
                    println!(
                        "[{:<11}] {:<24} {:<20} ({:>3} turns)  {}",
                        s.provider.as_str(),
                        s.id,
                        ts,
                        s.turns.len(),
                        s.title
                    );
                }
            }
            Ok(())
        }

        Command::Show { id, json } => {
            let report = discover_sessions(root, None)?;
            let session = resolve_session(&report.sessions, &id)?;
            if json {
                print_json(session)?;
            } else {
                println!("Session:  {}", session.id);
                println!("Provider: {}", session.provider.as_str());
                println!("Title:    {}", session.title);
                if let Some(cwd) = &session.cwd {
                    println!("CWD:      {cwd}");
                }
                if let Some(started) = &session.started_at {
                    println!("Started:  {started}");
                }
                if let Some(updated) = &session.updated_at {
                    println!("Updated:  {updated}");
                }
                println!("Source:   {}", session.source_path.display());
                println!("Turns:    {}", session.turns.len());
                println!("{}", "-".repeat(72));

                for (idx, turn) in session.turns.iter().enumerate() {
                    let ts_part = turn
                        .timestamp
                        .as_deref()
                        .map(|t| format!(" ({t})"))
                        .unwrap_or_default();
                    println!("\n[{}] {}{}", idx + 1, turn.role.to_uppercase(), ts_part);
                    if !turn.tool_calls.is_empty() {
                        println!("Tools: {}", turn.tool_calls.join(", "));
                    }
                    if !turn.text.is_empty() {
                        println!("{}", turn.text);
                    }
                }
            }
            Ok(())
        }

        Command::Resume {
            session_id,
            to,
            max_turns,
            out,
        } => {
            let target = TargetFormat::parse(&to)?;
            let report = discover_sessions(root, None)?;
            let session = resolve_session(&report.sessions, &session_id)?;
            let res = convert_session(session, &ResumeOptions { target, max_turns })?;

            if let Some(out_path) = out {
                write_resume_output(&out_path, &res.content)?;
                println!(
                    "Wrote {} resume for session '{}' ({}/{} turns, {} bytes) -> {}",
                    res.target_format.as_str(),
                    res.session_id,
                    res.included_turns,
                    res.total_turns,
                    res.content.len(),
                    out_path.display()
                );
            } else {
                print!("{}", res.content);
            }
            Ok(())
        }

        Command::Stats { json } => {
            let start = Instant::now();
            let report = discover_sessions(root, None)?;
            let elapsed_us = start.elapsed().as_micros() as u64;
            let stats = compute_stats(&report, elapsed_us);

            if json {
                print_json(&stats)?;
            } else {
                println!(
                    "Session Statistics (scanned in {}):\n",
                    format_elapsed(stats.elapsed_us)
                );
                println!("  Total sessions:   {}", stats.total_sessions);
                println!("  Total turns:      {}", stats.total_turns);
                println!("  Total tool calls: {}", stats.total_tool_calls);
                println!("  Total characters: {}", stats.total_chars);
                println!(
                    "  Files scanned:    {} (skipped: {}, oversized: {}, symlinks: {})",
                    stats.files_scanned,
                    stats.files_skipped,
                    stats.oversized_files,
                    stats.symlinks_skipped
                );
                println!("  Malformed lines:  {}", stats.malformed_lines);
                if let Some(earliest) = &stats.earliest_session {
                    println!("  Earliest session: {earliest}");
                }
                if let Some(latest) = &stats.latest_session {
                    println!("  Latest session:   {latest}");
                }
                if !stats.by_provider.is_empty() {
                    println!("\n  By provider:");
                    for p in &stats.by_provider {
                        println!(
                            "    {:<12} {:>4} session(s)  {:>6} turn(s)  {:>5} tool call(s)",
                            p.provider, p.sessions, p.turns, p.tool_calls
                        );
                    }
                }
            }
            Ok(())
        }

        Command::Doctor { json } => {
            let diag = run_doctor(root);
            if json {
                print_json(&diag)?;
            } else {
                println!(
                    "agentlog doctor — {} (completed in {})\n",
                    diag.status,
                    format_elapsed(diag.elapsed_us)
                );
                println!("Discovery roots:");
                for r in &diag.roots {
                    let hint = r.provider_hint.map(|k| k.as_str()).unwrap_or("auto");
                    let state = if let Some(err) = &r.error {
                        format!("ERROR ({err})")
                    } else if !r.exists {
                        "missing".to_string()
                    } else if r.is_symlink {
                        "symlink (skipped)".to_string()
                    } else {
                        format!("ok ({} session(s))", r.sessions_found)
                    };
                    println!("  [{:<11}] {} -> {}", hint, r.path.display(), state);
                }
                println!("\nDiagnostics:");
                println!("  Sessions discovered: {}", diag.total_sessions);
                println!("  Files scanned:       {}", diag.files_scanned);
                println!("  Files skipped:       {}", diag.files_skipped);
                println!("  Malformed lines:     {}", diag.malformed_lines);
                println!("  Symlinks skipped:    {}", diag.symlinks_skipped);
                println!("  Oversized files:     {}", diag.oversized_files);
                println!(
                    "  Read cap per file:   {} MiB",
                    diag.max_session_bytes / (1024 * 1024)
                );
                if !diag.warnings.is_empty() {
                    println!("\nWarnings ({}):", diag.warnings.len());
                    for w in diag.warnings.iter().take(10) {
                        println!("  - {w}");
                    }
                    if diag.warnings.len() > 10 {
                        println!("  ... and {} more", diag.warnings.len() - 10);
                    }
                }
            }
            Ok(())
        }
    }
}

fn parse_provider_arg(raw: Option<&str>) -> Result<Option<AgentKind>, String> {
    match raw {
        None => Ok(None),
        Some(s) => AgentKind::from_name(s).map(Some).ok_or_else(|| {
            format!(
                "unknown provider '{s}'; expected one of: claude, codex, antigravity, gemini, cursor, copilot"
            )
        }),
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let rendered = serde_json::to_string_pretty(value)
        .map_err(|e| format!("JSON serialization error: {e}"))?;
    println!("{rendered}");
    Ok(())
}
