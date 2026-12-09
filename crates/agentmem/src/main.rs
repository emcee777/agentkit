#![forbid(unsafe_code)]

use agentmem::mcp_server::AgentMemMcpServer;
use agentmem::memory::{
    DEFAULT_CONFIDENCE, DEFAULT_HALF_LIFE_DAYS, DEFAULT_STORE_PATH, ExportFormat, MemoryKind,
    MemoryStore, RecallOptions, RememberInput, RememberOutcome,
};
use agentmem::run_doctor;
use agentmem::skills::{
    DEFAULT_DESCRIPTION_BUDGET_CHARS, LintSeverity, ScanOptions, rank_skills, resolve_skill_dirs,
    scan_skills,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "agentmem",
    version,
    about = "Local-first procedural memory MCP server and cross-agent SKILL.md auditor & ranker"
)]
struct Cli {
    /// Path to the JSONL procedural memory store (defaults to $AGENTMEM_STORE or .agentmem/memories.jsonl).
    #[arg(long, global = true)]
    store: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliMemoryKind {
    Learning,
    Decision,
    Pitfall,
    Pattern,
}

impl From<CliMemoryKind> for MemoryKind {
    fn from(value: CliMemoryKind) -> Self {
        match value {
            CliMemoryKind::Learning => MemoryKind::Learning,
            CliMemoryKind::Decision => MemoryKind::Decision,
            CliMemoryKind::Pitfall => MemoryKind::Pitfall,
            CliMemoryKind::Pattern => MemoryKind::Pattern,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliExportFormat {
    Markdown,
    Json,
}

impl From<CliExportFormat> for ExportFormat {
    fn from(value: CliExportFormat) -> Self {
        match value {
            CliExportFormat::Markdown => ExportFormat::Markdown,
            CliExportFormat::Json => ExportFormat::Json,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Store a procedural memory with SHA-256 + Jaccard deduplication.
    /// Exits 0 when stored, 2 when refused as a duplicate (unless --force is passed).
    Remember {
        /// Full memory content to record.
        content: String,

        /// Category of memory.
        #[arg(long, value_enum, default_value_t = CliMemoryKind::Learning)]
        kind: CliMemoryKind,

        /// Optional one-line summary override (auto-generated if omitted).
        #[arg(long)]
        summary: Option<String>,

        /// Comma-separated or repeatable tags.
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,

        /// Confidence score in 0.0..=1.0.
        #[arg(long, default_value_t = DEFAULT_CONFIDENCE)]
        confidence: f64,

        /// Supporting evidence or verification observation.
        #[arg(long)]
        evidence: Option<String>,

        /// Source reference (task, commit, or tool).
        #[arg(long)]
        source: Option<String>,

        /// Store even if an exact or high-Jaccard duplicate already exists.
        #[arg(long)]
        force: bool,

        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Recall procedural memories ranked by BM25 × confidence × recency decay.
    Recall {
        /// Search query keywords.
        query: String,

        /// Filter by memory kind.
        #[arg(long, value_enum)]
        kind: Option<CliMemoryKind>,

        /// Filter by tag (case-insensitive).
        #[arg(long)]
        tag: Option<String>,

        /// Include soft-archived memories.
        #[arg(long)]
        include_archived: bool,

        /// Recency half-life decay in days.
        #[arg(long, default_value_t = DEFAULT_HALF_LIFE_DAYS)]
        half_life_days: f64,

        /// Maximum number of ranked results.
        #[arg(long, default_value_t = 10)]
        limit: usize,

        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Soft-archive a memory by ID (never hard-deletes).
    Archive {
        /// Memory ID (e.g. mem-xxxxxxxxxxxx).
        id: String,

        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Display procedural memory store statistics.
    Stats {
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Export procedural memories as Markdown or JSON.
    Export {
        /// Export format.
        #[arg(long, value_enum, default_value_t = CliExportFormat::Markdown)]
        format: CliExportFormat,

        /// Filter exported records by kind.
        #[arg(long, value_enum)]
        kind: Option<CliMemoryKind>,

        /// Include soft-archived memories in export.
        #[arg(long)]
        include_archived: bool,
    },

    /// Cross-agent SKILL.md auditor, linter, and context-aware ranker.
    Skills(SkillsArgs),

    /// Run a JSON-RPC 2.0 stdio MCP server exposing remember, recall, archive_memory, and rank_skills.
    Mcp {
        /// Skill directory roots for `rank_skills` (repeatable).
        #[arg(long = "skills-dir")]
        skills_dirs: Vec<PathBuf>,
    },

    /// Diagnose memory store health and workspace skill integrity.
    Doctor {
        /// Explicit skill directories to check (repeatable).
        #[arg(long = "dir")]
        dirs: Vec<PathBuf>,

        /// Include standard home-directory agent skill roots when no --dir is given.
        #[arg(long)]
        include_home: bool,

        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
struct SkillsArgs {
    #[command(subcommand)]
    command: SkillsSubcommand,
}

#[derive(Debug, Subcommand)]
enum SkillsSubcommand {
    /// Discover and lint SKILL.md / skill.md files across directories.
    Scan {
        /// Directories to scan recursively (repeatable; defaults to .agents/skills, .claude/skills, .codex/skills).
        #[arg(long = "dir")]
        dirs: Vec<PathBuf>,

        /// Include home-directory agent skill roots when no --dir is passed.
        #[arg(long)]
        include_home: bool,

        /// Maximum description length (in chars) before emitting an opener-budget warning.
        #[arg(long, default_value_t = DEFAULT_DESCRIPTION_BUDGET_CHARS)]
        description_budget: usize,

        /// Exit with status 2 if any lint errors are found.
        #[arg(long)]
        strict: bool,

        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Rank SKILL.md files for a task context using weighted BM25 (3x name, 2x triggers, 1x desc, 1x body).
    Rank {
        /// Task context or prompt to rank skills against.
        context: String,

        /// Directories to scan recursively (repeatable; defaults to .agents/skills, .claude/skills, .codex/skills).
        #[arg(long = "dir")]
        dirs: Vec<PathBuf>,

        /// Include home-directory agent skill roots when no --dir is passed.
        #[arg(long)]
        include_home: bool,

        /// Maximum number of ranked skills to display.
        #[arg(long, default_value_t = 5)]
        limit: usize,

        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let store_path = cli
        .store
        .or_else(|| {
            std::env::var_os("AGENTMEM_STORE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));

    match cli.command {
        Commands::Remember {
            content,
            kind,
            summary,
            tags,
            confidence,
            evidence,
            source,
            force,
            json,
        } => {
            let mut store = MemoryStore::load(&store_path)?;
            let outcome = store.remember(RememberInput {
                kind: kind.into(),
                content,
                summary,
                tags,
                confidence,
                evidence,
                source,
                force,
            })?;

            if json {
                let text = serde_json::to_string_pretty(&outcome)
                    .map_err(|e| format!("failed to format JSON: {e}"))?;
                println!("{text}");
            } else {
                match &outcome {
                    RememberOutcome::Stored { memory, forced } => {
                        let forced_note = if *forced { " (forced)" } else { "" };
                        println!(
                            "Stored {}{} [{}] (confidence {:.2}): {}",
                            memory.id, forced_note, memory.kind, memory.confidence, memory.summary
                        );
                    }
                    RememberOutcome::Duplicate {
                        reason,
                        existing_id,
                        existing_summary,
                        similarity,
                    } => {
                        println!(
                            "Duplicate refused ({reason}, similarity={similarity:.2}): matches {existing_id} ({existing_summary}). Pass --force to store anyway."
                        );
                    }
                }
            }

            if matches!(outcome, RememberOutcome::Duplicate { .. }) {
                Ok(ExitCode::from(2))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        Commands::Recall {
            query,
            kind,
            tag,
            include_archived,
            half_life_days,
            limit,
            json,
        } => {
            let store = MemoryStore::load(&store_path)?;
            let hits = store.recall(
                &query,
                &RecallOptions {
                    kind: kind.map(Into::into),
                    tag,
                    include_archived,
                    limit,
                    half_life_days,
                },
            )?;

            if json {
                let text = serde_json::to_string_pretty(&hits)
                    .map_err(|e| format!("failed to format JSON: {e}"))?;
                println!("{text}");
            } else if hits.is_empty() {
                println!("No memories matched query '{}'.", query.trim());
            } else {
                for (i, hit) in hits.iter().enumerate() {
                    let archived_tag = if hit.memory.archived {
                        " [archived]"
                    } else {
                        ""
                    };
                    let tags_str = if hit.memory.tags.is_empty() {
                        String::new()
                    } else {
                        format!(" tags=[{}]", hit.memory.tags.join(", "))
                    };
                    println!(
                        "{}. {} [{}]{archived_tag} score={:.3} (bm25={:.2}, conf={:.2}, recency={:.2}){tags_str}",
                        i + 1,
                        hit.memory.id,
                        hit.memory.kind,
                        hit.score,
                        hit.bm25_score,
                        hit.confidence_factor,
                        hit.recency_factor
                    );
                    println!("   {}", hit.memory.summary);
                    if hit.snippet != hit.memory.summary && !hit.snippet.is_empty() {
                        println!("   snippet: {}", hit.snippet);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Archive { id, json } => {
            let mut store = MemoryStore::load(&store_path)?;
            let outcome = store.archive(&id)?;
            if json {
                let text = serde_json::to_string_pretty(&outcome)
                    .map_err(|e| format!("failed to format JSON: {e}"))?;
                println!("{text}");
            } else if outcome.already_archived {
                println!(
                    "Memory {} is already archived: {}",
                    outcome.memory.id, outcome.memory.summary
                );
            } else {
                println!(
                    "Archived {} [{}]: {}",
                    outcome.memory.id, outcome.memory.kind, outcome.memory.summary
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Stats { json } => {
            let store = MemoryStore::load(&store_path)?;
            let stats = store.stats();
            if json {
                let text = serde_json::to_string_pretty(&stats)
                    .map_err(|e| format!("failed to format JSON: {e}"))?;
                println!("{text}");
            } else {
                println!("Store: {}", stats.store_path);
                println!(
                    "Memories: {} total ({} active, {} archived)",
                    stats.total, stats.active, stats.archived
                );
                println!("Average active confidence: {:.2}", stats.avg_confidence);
                println!("Active by kind:");
                for (kind, count) in &stats.active_by_kind {
                    println!("  - {kind}: {count}");
                }
                if !stats.top_tags.is_empty() {
                    let tags = stats
                        .top_tags
                        .iter()
                        .map(|t| format!("{} ({})", t.tag, t.count))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!("Top tags: {tags}");
                }
                if let (Some(oldest), Some(newest)) = (&stats.oldest_iso, &stats.newest_iso) {
                    println!("Time range: {oldest} .. {newest}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Export {
            format,
            kind,
            include_archived,
        } => {
            let store = MemoryStore::load(&store_path)?;
            let rendered = store.export(format.into(), kind.map(Into::into), include_archived)?;
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Skills(skills_args) => match skills_args.command {
            SkillsSubcommand::Scan {
                dirs,
                include_home,
                description_budget,
                strict,
                json,
            } => {
                let roots = resolve_skill_dirs(&dirs, include_home, &cwd);
                let report = scan_skills(
                    &roots,
                    &ScanOptions {
                        description_budget,
                        ..Default::default()
                    },
                );
                if json {
                    let text = serde_json::to_string_pretty(&report)
                        .map_err(|e| format!("failed to format JSON: {e}"))?;
                    println!("{text}");
                } else {
                    println!(
                        "Scanned {} root(s): {} skill(s) found, {} valid, {} error(s), {} warning(s)",
                        report.scanned_roots.len(),
                        report.total_skills,
                        report.valid_skills,
                        report.error_count,
                        report.warning_count
                    );
                    for skill in &report.skills {
                        let status = if skill.error_count() > 0 {
                            "ERROR"
                        } else if skill.warning_count() > 0 {
                            "WARN"
                        } else {
                            "OK"
                        };
                        let agent_badge = skill
                            .agent
                            .map(|a| format!(" [{}]", a.as_str()))
                            .unwrap_or_default();
                        println!(
                            "  [{status}] {}{agent_badge} ({})",
                            skill.display_name(),
                            skill.path
                        );
                        for issue in &skill.issues {
                            let sev = match issue.severity {
                                LintSeverity::Error => "error",
                                LintSeverity::Warning => "warn",
                            };
                            let loc = issue
                                .line
                                .map(|l| format!(" (line {l})"))
                                .unwrap_or_default();
                            println!("      {sev} [{}]{loc}: {}", issue.code, issue.message);
                        }
                    }
                }
                if strict && report.error_count > 0 {
                    Ok(ExitCode::from(2))
                } else {
                    Ok(ExitCode::SUCCESS)
                }
            }

            SkillsSubcommand::Rank {
                context,
                dirs,
                include_home,
                limit,
                json,
            } => {
                let roots = resolve_skill_dirs(&dirs, include_home, &cwd);
                let report = rank_skills(&context, &roots, limit, &ScanOptions::default());
                if json {
                    let text = serde_json::to_string_pretty(&report)
                        .map_err(|e| format!("failed to format JSON: {e}"))?;
                    println!("{text}");
                } else if report.results.is_empty() {
                    println!(
                        "No skills matched context '{}' (scanned {} skill(s)).",
                        report.context, report.total_skills
                    );
                } else {
                    println!(
                        "Top {} skill(s) for '{}' (from {} discovered):",
                        report.results.len(),
                        report.context,
                        report.total_skills
                    );
                    for (idx, item) in report.results.iter().enumerate() {
                        let agent_badge = item
                            .agent
                            .map(|a| format!(" [{}]", a.as_str()))
                            .unwrap_or_default();
                        println!(
                            "{}. {}{agent_badge} score={:.3} (name={:.2}, triggers={:.2}, desc={:.2}, body={:.2})",
                            idx + 1,
                            item.name,
                            item.score,
                            item.name_score,
                            item.triggers_score,
                            item.description_score,
                            item.body_score
                        );
                        println!("   path: {}", item.path);
                        if !item.snippet.is_empty() {
                            println!("   {}", item.snippet);
                        }
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
        },

        Commands::Mcp { skills_dirs } => {
            let mut server = AgentMemMcpServer::new(store_path, skills_dirs);
            server
                .run_stdio()
                .map_err(|e| format!("MCP stdio server I/O error: {e}"))?;
            Ok(ExitCode::SUCCESS)
        }

        Commands::Doctor {
            dirs,
            include_home,
            json,
        } => {
            let report = run_doctor(&store_path, &dirs, include_home, &cwd);
            if json {
                let text = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("failed to format JSON: {e}"))?;
                println!("{text}");
            } else {
                println!(
                    "agentmem {} doctor: {}",
                    report.version,
                    if report.ok { "HEALTHY" } else { "ISSUES FOUND" }
                );
                if let Some(env_var) = &report.detected_agent_env {
                    println!("Detected agent env: {env_var}");
                }
                println!("Supported agents: {}", report.supported_agents.join(", "));
                println!(
                    "Store ({}): {} (exists={}, active={}, archived={})",
                    report.store.path,
                    if report.store.healthy { "ok" } else { "ERROR" },
                    report.store.exists,
                    report.store.active_memories,
                    report.store.archived_memories
                );
                if let Some(err) = &report.store.error {
                    println!("  store error: {err}");
                }
                println!(
                    "Skills: {} total, {} valid, {} error(s), {} warning(s) across {} existing root(s)",
                    report.skills.total_skills,
                    report.skills.valid_skills,
                    report.skills.error_count,
                    report.skills.warning_count,
                    report.skills.existing_roots.len()
                );
            }
            if report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
    }
}
