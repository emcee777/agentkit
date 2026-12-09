//! Standalone CLI and stdio MCP server entry point for `agentpost`.

#![forbid(unsafe_code)]

use agentkit_core::time_hash::now_epoch_secs;
use agentpost::{
    DEFAULT_LEASE_TTL_SECS, DEFAULT_STORE_DIR, Importance, LeaseError, Store, StoreError,
    run_mcp_stdio,
};
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "agentpost",
    version,
    about = "Local-first multi-agent messaging, threads, and TTL advisory file leases (CLI + stdio MCP)"
)]
struct Cli {
    /// Directory for local agentpost store files (agents.json, messages.jsonl, leases.json)
    #[arg(long, global = true, default_value = DEFAULT_STORE_DIR)]
    store: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Register or update an agent identity
    Register {
        /// Unique agent name
        #[arg(long)]
        name: String,
        /// Optional agent role (e.g. coder, reviewer)
        #[arg(long)]
        role: Option<String>,
        /// Optional model identifier
        #[arg(long)]
        model: Option<String>,
        /// Optional working directory path (defaults to current directory)
        #[arg(long)]
        cwd: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// List all registered agents
    Who {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Send a threaded message to another agent (or '*' for broadcast)
    Send {
        /// Sender agent name
        #[arg(long)]
        from: String,
        /// Recipient agent name (or '*' for broadcast)
        #[arg(long)]
        to: String,
        /// Message subject
        #[arg(long)]
        subject: String,
        /// Message body
        #[arg(long)]
        body: String,
        /// Optional thread ID (auto-generated if omitted)
        #[arg(long)]
        thread: Option<String>,
        /// Message importance
        #[arg(long, value_enum, default_value_t = Importance::Normal)]
        importance: Importance,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Check an agent's inbox
    Inbox {
        /// Agent name
        #[arg(long)]
        agent: String,
        /// Show only messages not yet acknowledged by this agent
        #[arg(long)]
        unread: bool,
        /// Filter to a specific thread ID
        #[arg(long)]
        thread: Option<String>,
        /// Maximum number of most recent messages to return
        #[arg(long)]
        limit: Option<usize>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// View all messages in a thread
    Thread {
        /// Thread identifier
        thread_id: String,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Acknowledge receipt of a message
    Ack {
        /// Agent acknowledging the message
        #[arg(long)]
        agent: String,
        /// Message ID
        #[arg(long)]
        id: String,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Reserve TTL advisory file or directory leases
    Reserve {
        /// Owner agent name
        #[arg(long)]
        agent: String,
        /// One or more paths to reserve
        #[arg(long, required = true, num_args = 1..)]
        paths: Vec<String>,
        /// Lease time-to-live in seconds
        #[arg(long, default_value_t = DEFAULT_LEASE_TTL_SECS)]
        ttl: u64,
        /// Acquire shared (read) leases instead of exclusive (write) leases
        #[arg(long)]
        shared: bool,
        /// Optional reason for holding the lease
        #[arg(long, default_value = "")]
        reason: String,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Release advisory file or directory leases
    Release {
        /// Owner agent name
        #[arg(long)]
        agent: String,
        /// Specific paths to release
        #[arg(long, num_args = 1..)]
        paths: Vec<String>,
        /// Release all active leases owned by this agent
        #[arg(long)]
        all: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// List active (non-expired) advisory leases
    Leases {
        /// Optional filter by owner agent name
        #[arg(long)]
        agent: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Prune expired leases from leases.json
    Gc {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },

    /// Run stdio JSON-RPC 2.0 MCP server
    Mcp,

    /// Check store health and file integrity
    Doctor {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let store = Store::new(cli.store);

    match run(store, cli.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(store: Store, command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Register {
            name,
            role,
            model,
            cwd,
            json: as_json,
        } => {
            let rec = store
                .register_agent(&name, role.as_deref(), model.as_deref(), cwd.as_deref())
                .map_err(|e| e.to_string())?;
            if as_json {
                print_json(&rec)?;
            } else {
                let role_disp = dash_if_empty(&rec.role);
                let model_disp = dash_if_empty(&rec.model);
                println!(
                    "registered agent '{}' (role={}, model={}, cwd={})",
                    rec.name, role_disp, model_disp, rec.cwd
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Who { json: as_json } => {
            let agents = store.list_agents().map_err(|e| e.to_string())?;
            if as_json {
                print_json(&agents)?;
            } else if agents.is_empty() {
                println!("no registered agents");
            } else {
                println!(
                    "{:<18} {:<14} {:<18} {:<20} CWD",
                    "NAME", "ROLE", "MODEL", "LAST_SEEN"
                );
                for a in &agents {
                    println!(
                        "{:<18} {:<14} {:<18} {:<20} {}",
                        a.name,
                        dash_if_empty(&a.role),
                        dash_if_empty(&a.model),
                        a.last_seen,
                        a.cwd
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Send {
            from,
            to,
            subject,
            body,
            thread,
            importance,
            json: as_json,
        } => {
            let msg = store
                .send_message(&from, &to, &subject, &body, thread.as_deref(), importance)
                .map_err(|e| e.to_string())?;
            if as_json {
                print_json(&msg)?;
            } else {
                println!(
                    "sent {} (thread={}, from={} -> to={}, importance={})",
                    msg.id, msg.thread_id, msg.from, msg.to, msg.importance
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Inbox {
            agent,
            unread,
            thread,
            limit,
            json: as_json,
        } => {
            let messages = store
                .check_inbox(&agent, unread, thread.as_deref(), limit)
                .map_err(|e| e.to_string())?;
            if as_json {
                print_json(&messages)?;
            } else if messages.is_empty() {
                if unread {
                    println!("no unread messages for '{}'", agent.trim());
                } else {
                    println!("no messages for '{}'", agent.trim());
                }
            } else {
                for m in &messages {
                    let acked = m.acked_by.iter().any(|a| a == agent.trim());
                    let state = if acked { "acked" } else { "unread" };
                    println!(
                        "[{}] {} | {} | {} -> {} | thread={} | {}",
                        state, m.id, m.importance, m.from, m.to, m.thread_id, m.subject
                    );
                    println!("  at: {}", m.created_at);
                    if !m.body.is_empty() {
                        println!("  {}", m.body);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Thread {
            thread_id,
            json: as_json,
        } => {
            let messages = store.get_thread(&thread_id).map_err(|e| e.to_string())?;
            if as_json {
                print_json(&messages)?;
            } else if messages.is_empty() {
                println!("no messages in thread '{}'", thread_id.trim());
            } else {
                println!(
                    "thread '{}' ({} message(s)):",
                    thread_id.trim(),
                    messages.len()
                );
                for m in &messages {
                    let acks = if m.acked_by.is_empty() {
                        "-".to_string()
                    } else {
                        m.acked_by.join(",")
                    };
                    println!(
                        "  {} [{}] {} -> {} ({}) acked_by=[{}]",
                        m.id, m.importance, m.from, m.to, m.created_at, acks
                    );
                    println!("    subject: {}", m.subject);
                    if !m.body.is_empty() {
                        println!("    body:    {}", m.body);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Ack {
            agent,
            id,
            json: as_json,
        } => {
            let result = store.ack_message(&agent, &id).map_err(|e| e.to_string())?;
            if as_json {
                print_json(&result)?;
            } else if result.already_acked {
                println!(
                    "message '{}' was already acknowledged by '{}'",
                    result.message.id,
                    agent.trim()
                );
            } else {
                println!("acknowledged '{}' as '{}'", result.message.id, agent.trim());
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Reserve {
            agent,
            paths,
            ttl,
            shared,
            reason,
            json: as_json,
        } => {
            let exclusive = !shared;
            match store.reserve_paths(&agent, &paths, ttl, exclusive, &reason) {
                Ok(granted) => {
                    if as_json {
                        print_json(&json!({
                            "ok": true,
                            "granted": granted,
                            "conflicts": [],
                        }))?;
                    } else {
                        let mode = if exclusive { "exclusive" } else { "shared" };
                        for lease in &granted {
                            println!(
                                "reserved {} ({}) for '{}' on '{}' (expires {})",
                                lease.id,
                                mode,
                                lease.owner,
                                lease.path,
                                lease.expires_at_rfc3339()
                            );
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(StoreError::Lease(LeaseError::Conflict(conflicts))) => {
                    if as_json {
                        print_json(&json!({
                            "ok": false,
                            "granted": [],
                            "conflicts": conflicts,
                        }))?;
                    } else {
                        eprintln!("lease conflict ({} conflict(s)):", conflicts.len());
                        for c in &conflicts {
                            let mode = if c.conflicting_lease.exclusive {
                                "exclusive"
                            } else {
                                "shared"
                            };
                            eprintln!(
                                "  requested '{}' conflicts with {} lease '{}' on '{}' held by '{}' (expires {})",
                                c.requested_path,
                                mode,
                                c.conflicting_lease.id,
                                c.conflicting_lease.path,
                                c.conflicting_lease.owner,
                                c.conflicting_lease.expires_at_rfc3339()
                            );
                        }
                    }
                    Ok(ExitCode::from(2))
                }
                Err(other) => Err(other.to_string()),
            }
        }

        Command::Release {
            agent,
            paths,
            all,
            json: as_json,
        } => {
            let released = store
                .release_paths(&agent, &paths, all)
                .map_err(|e| e.to_string())?;
            if as_json {
                print_json(&json!({
                    "released_count": released.len(),
                    "released": released,
                }))?;
            } else if released.is_empty() {
                println!("no matching active leases released for '{}'", agent.trim());
            } else {
                for lease in &released {
                    println!(
                        "released {} ('{}' owned by '{}')",
                        lease.id, lease.path, lease.owner
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Leases {
            agent,
            json: as_json,
        } => {
            let list = store
                .list_leases(agent.as_deref())
                .map_err(|e| e.to_string())?;
            if as_json {
                print_json(&list.leases)?;
            } else if list.leases.is_empty() {
                println!("no active leases");
            } else {
                let now = now_epoch_secs();
                println!(
                    "{:<18} {:<14} {:<10} {:<10} {:<24} REASON",
                    "ID", "OWNER", "MODE", "TTL_LEFT", "PATH"
                );
                for lease in &list.leases {
                    let mode = if lease.exclusive {
                        "exclusive"
                    } else {
                        "shared"
                    };
                    println!(
                        "{:<18} {:<14} {:<10} {:<10} {:<24} {}",
                        lease.id,
                        lease.owner,
                        mode,
                        format!("{}s", lease.remaining_secs(now)),
                        lease.path,
                        dash_if_empty(&lease.reason)
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Gc { json: as_json } => {
            let report = store.gc_leases().map_err(|e| e.to_string())?;
            if as_json {
                print_json(&report)?;
            } else {
                println!(
                    "pruned {} expired lease(s); {} active lease(s) remaining",
                    report.pruned_count, report.active_count
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Mcp => {
            run_mcp_stdio(store).map_err(|e| format!("MCP stdio server error: {e}"))?;
            Ok(ExitCode::SUCCESS)
        }

        Command::Doctor { json: as_json } => {
            let report = store.doctor();
            if as_json {
                print_json(&report)?;
            } else {
                let status = if report.ok { "OK" } else { "FAILED" };
                println!("agentpost doctor: {status} (v{})", report.version);
                println!("  store:          {}", report.store_dir);
                println!("  initialized:    {}", report.initialized);
                println!("  agents:         {}", report.agent_count);
                println!(
                    "  messages:       {} ({} thread(s))",
                    report.message_count, report.thread_count
                );
                println!(
                    "  leases:         {} active, {} expired",
                    report.active_leases, report.expired_leases
                );
                for w in &report.warnings {
                    println!("  warning:        {w}");
                }
                for issue in &report.issues {
                    println!("  issue:          {issue}");
                }
            }
            if report.ok {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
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
