//! Standalone CLI and stdio MCP server entry point for `agentmux`.

#![forbid(unsafe_code)]

use agentmux::{
    DEFAULT_CAPTURE_LINES, DEFAULT_STATUS_LINES, Layout, MuxController, SendOptions, SendTarget,
    SpawnOptions, SystemTmuxRunner, format_argv_preview, run_mcp_stdio, sanitize_terminal_text,
};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "agentmux",
    version,
    about = "Pure-Rust multi-agent tmux swarm launcher, supervisor, and least-privilege MCP server"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct SendTargetArgs {
    /// Target a single pane (e.g. 0.0, 1, or session:0.1)
    #[arg(long)]
    pane: Option<String>,
    /// Broadcast to all panes in the session
    #[arg(long)]
    all: bool,
    /// Target all panes matching an agent preset role (claude, codex, agy, gemini, cursor, aider, shell)
    #[arg(long)]
    role: Option<String>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Spawn a multi-agent tmux swarm session from a preset spec
    Spawn {
        /// Session name (^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$)
        session: String,
        /// Agent spec (e.g. claude:2,codex:2,agy:1; max 32 panes)
        #[arg(long)]
        agents: String,
        /// Optional working directory for spawned panes
        #[arg(long)]
        cwd: Option<String>,
        /// Tmux window layout preset
        #[arg(long, value_enum, default_value_t = Layout::Tiled)]
        layout: Layout,
        /// Print planned tmux commands without executing them
        #[arg(long)]
        dry_run: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// List active tmux sessions
    List {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Classify pane health states (active, idle, waiting_approval, error, exited)
    Status {
        /// Session name
        session: String,
        /// Number of recent scrollback lines to inspect per pane
        #[arg(long, default_value_t = DEFAULT_STATUS_LINES)]
        lines: usize,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Send text or raw keys to pane(s) in a session (literal -l mode by default)
    Send {
        /// Session name
        session: String,
        #[command(flatten)]
        target: SendTargetArgs,
        /// Text (or tmux key name with --raw) to send
        #[arg(long, allow_hyphen_values = true)]
        text: String,
        /// Send an Enter key after the payload
        #[arg(long)]
        enter: bool,
        /// Send raw tmux key token instead of literal -l text
        #[arg(long)]
        raw: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Capture recent scrollback lines from a single pane
    Capture {
        /// Session name
        session: String,
        /// Pane target within the session (e.g. 0.0, 1, or session:0.1)
        #[arg(long)]
        pane: String,
        /// Number of scrollback lines to capture
        #[arg(long, default_value_t = DEFAULT_CAPTURE_LINES)]
        lines: usize,
        /// Strip ANSI escape sequences from captured output
        #[arg(long)]
        strip_ansi: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Terminate a session or single pane (use --graceful to send C-c instead)
    Kill {
        /// Session name
        session: String,
        /// Optional single pane target within the session
        #[arg(long)]
        pane: Option<String>,
        /// Send graceful C-c interrupt instead of hard kill-session / kill-pane
        #[arg(long)]
        graceful: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Run stdio JSON-RPC 2.0 MCP server (read-only unless mutating tools are explicitly enabled)
    Mcp {
        /// Opt in to enabling the mutating `mux_send` MCP tool
        #[arg(long)]
        allow_send: bool,
        /// Opt in to enabling the mutating `mux_spawn` MCP tool
        #[arg(long)]
        allow_spawn: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mux = MuxController::new(SystemTmuxRunner::new());

    match run(mux, cli.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(mux: MuxController<SystemTmuxRunner>, command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Spawn {
            session,
            agents,
            cwd,
            layout,
            dry_run,
            json: as_json,
        } => {
            let result = mux.spawn(&SpawnOptions {
                session,
                agents_spec: agents,
                cwd,
                layout,
                dry_run,
            })?;
            if as_json {
                print_json(&result)?;
            } else if result.dry_run {
                println!(
                    "dry-run: session '{}' ({} pane(s), layout={})",
                    result.session, result.pane_count, result.layout
                );
                for cmd in &result.commands {
                    println!("  tmux {}", format_argv_preview(cmd));
                }
            } else {
                println!(
                    "spawned session '{}' ({} pane(s), layout={})",
                    result.session, result.pane_count, result.layout
                );
                for pane in &result.panes {
                    let cmd_disp = if pane.command.is_empty() {
                        "<default-shell>".to_string()
                    } else {
                        pane.command.join(" ")
                    };
                    println!(
                        "  pane {:<2}  {:<16}  role={:<12}  cmd={}",
                        pane.index, pane.title, pane.role, cmd_disp
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::List { json: as_json } => {
            let sessions = mux.list_sessions()?;
            if as_json {
                print_json(&sessions)?;
            } else if sessions.is_empty() {
                println!("no active tmux sessions");
            } else {
                println!(
                    "{:<24} {:<8} {:<10} CREATED",
                    "SESSION", "WINDOWS", "ATTACHED"
                );
                for s in &sessions {
                    let safe_name = sanitize_terminal_text(&s.name);
                    println!(
                        "{:<24} {:<8} {:<10} {}",
                        safe_name,
                        s.windows,
                        if s.attached { "yes" } else { "no" },
                        s.created_at
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Status {
            session,
            lines,
            json: as_json,
        } => {
            let report = mux.status(&session, lines)?;
            if as_json {
                print_json(&report)?;
            } else if report.panes.is_empty() {
                println!("session '{}' has no panes", report.session);
            } else {
                println!(
                    "session '{}' ({} pane(s): active={} idle={} waiting_approval={} error={} exited={})",
                    report.session,
                    report.total_panes,
                    report.counts.active,
                    report.counts.idle,
                    report.counts.waiting_approval,
                    report.counts.error,
                    report.counts.exited
                );
                println!(
                    "{:<18} {:<16} {:<12} {:<18} REASON",
                    "TARGET", "TITLE", "CMD", "STATE"
                );
                for p in &report.panes {
                    let safe_target = sanitize_terminal_text(&p.target);
                    let safe_title = sanitize_terminal_text(&p.title);
                    let safe_cmd = sanitize_terminal_text(&p.current_command);
                    let safe_reason = sanitize_terminal_text(&p.reason);
                    println!(
                        "{:<18} {:<16} {:<12} {:<18} {}",
                        safe_target,
                        dash_if_empty(safe_title.trim()),
                        dash_if_empty(safe_cmd.trim()),
                        p.state,
                        safe_reason
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Send {
            session,
            target,
            text,
            enter,
            raw,
            json: as_json,
        } => {
            let send_target = if let Some(p) = target.pane {
                SendTarget::Pane(p)
            } else if target.all {
                SendTarget::All
            } else if let Some(r) = target.role {
                SendTarget::Role(r)
            } else {
                return Err("send requires one of --pane, --all, or --role".to_string());
            };

            let result = mux.send(&SendOptions {
                session,
                target: send_target,
                text,
                enter,
                raw,
            })?;
            if as_json {
                print_json(&result)?;
            } else {
                let mode = if result.literal { "literal" } else { "raw" };
                println!(
                    "sent {} byte(s) ({mode}{}) to {} pane(s): {}",
                    result.bytes_sent,
                    if result.enter { " + Enter" } else { "" },
                    result.targets.len(),
                    result.targets.join(", ")
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Capture {
            session,
            pane,
            lines,
            strip_ansi,
            json: as_json,
        } => {
            let result = mux.capture(&session, &pane, lines, strip_ansi)?;
            if as_json {
                print_json(&result)?;
            } else {
                print!("{}", result.content);
                if !result.content.ends_with('\n') && !result.content.is_empty() {
                    println!();
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Kill {
            session,
            pane,
            graceful,
            json: as_json,
        } => {
            let result = mux.kill(&session, pane.as_deref(), graceful)?;
            if as_json {
                print_json(&result)?;
            } else if result.graceful {
                println!(
                    "sent graceful C-c to {} target(s) in session '{}': {}",
                    result.affected_targets.len(),
                    result.session,
                    result.affected_targets.join(", ")
                );
            } else if let Some(t) = &result.target {
                println!("killed pane '{t}' in session '{}'", result.session);
            } else {
                println!("killed session '{}'", result.session);
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Mcp {
            allow_send,
            allow_spawn,
        } => {
            run_mcp_stdio(allow_send, allow_spawn)
                .map_err(|e| format!("MCP stdio server error: {e}"))?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))?;
    println!("{text}");
    Ok(())
}

fn dash_if_empty(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}
