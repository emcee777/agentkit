#![forbid(unsafe_code)]

use agentkit::completions::{ShellKind, generate_completions};
use agentkit::demo::run_demo;
use agentkit::doctor::{render_doctor_table, run_doctor};
use agentkit::install::{run_install_with, run_uninstall_with};
use agentkit::mcp_config::{McpAgent, generate_mcp_config, parse_tools_csv};
use agentkit::status::{collect_status, render_status_box};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "agentkit",
    version,
    about = "Unified control-room CLI, interactive demo, status dashboard, and MCP config generator for AgentKit"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Check all 8 AgentKit binaries, detected coding agent hooks, and live AgentShield probes
    Doctor {
        /// Output structured JSON report
        #[arg(long)]
        json: bool,
    },

    /// Run a zero-side-effect interactive showcase (AgentShield + AgentGraph + AgentPost)
    Demo {
        /// Disable ANSI color codes
        #[arg(long)]
        no_color: bool,
    },

    /// Display Control Room status summary for a project directory
    Status {
        /// Target project directory (defaults to current directory)
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Output structured JSON report
        #[arg(long)]
        json: bool,
    },

    /// Install AgentShield PreToolUse / BeforeTool hooks into coding agents
    Install {
        /// Target agent(s): claude, codex, antigravity, gemini, cursor, or all
        #[arg(long, default_value = "all")]
        agent: String,
        /// Preview changes without modifying any config files
        #[arg(long)]
        dry_run: bool,
        /// Optional explicit path to the agentshield binary
        #[arg(long)]
        binary: Option<String>,
    },

    /// Remove AgentShield hooks cleanly from coding agents
    Uninstall {
        /// Target agent(s): claude, codex, antigravity, gemini, cursor, or all
        #[arg(long, default_value = "all")]
        agent: String,
        /// Preview removal without modifying any config files
        #[arg(long)]
        dry_run: bool,
    },

    /// Generate copy-paste-ready MCP server config (JSON or Codex TOML)
    McpConfig {
        /// Target agent: claude, codex, antigravity, gemini, or cursor
        #[arg(long)]
        agent: String,
        /// Comma-separated tools to wire (subset of: post, mem, mux)
        #[arg(long, default_value = "post,mem,mux")]
        tools: String,
    },

    /// Emit zero-dependency shell completions for agentkit and agentshield
    Completions {
        /// Target shell: bash, zsh, or fish
        shell: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor { json } => cmd_doctor(json),
        Commands::Demo { no_color } => cmd_demo(no_color),
        Commands::Status { dir, json } => cmd_status(&dir, json),
        Commands::Install {
            agent,
            dry_run,
            binary,
        } => cmd_install(&agent, dry_run, binary.as_deref()),
        Commands::Uninstall { agent, dry_run } => cmd_uninstall(&agent, dry_run),
        Commands::McpConfig { agent, tools } => cmd_mcp_config(&agent, &tools),
        Commands::Completions { shell } => cmd_completions(&shell),
    }
}

fn cmd_doctor(json: bool) -> ExitCode {
    let report = run_doctor();
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("agentkit doctor: failed to serialize JSON: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        print!("{}", render_doctor_table(&report));
    }

    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn cmd_demo(no_color: bool) -> ExitCode {
    let env_no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let use_color = !no_color && !env_no_color;

    match run_demo(use_color) {
        Ok(run) => {
            print!("{}", run.rendered);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("agentkit demo: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_status(dir: &Path, json: bool) -> ExitCode {
    if !dir.is_dir() {
        eprintln!(
            "agentkit status: target directory '{}' does not exist or is not a directory",
            dir.display()
        );
        return ExitCode::from(2);
    }

    let report = collect_status(dir);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("agentkit status: failed to serialize JSON: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        print!("{}", render_status_box(&report));
    }

    ExitCode::SUCCESS
}

fn cmd_install(agent: &str, dry_run: bool, binary: Option<&str>) -> ExitCode {
    let home = agentkit_core::fs::home_dir();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));

    match run_install_with(agent, dry_run, binary, &home, exe_dir.as_deref()) {
        Ok(batch) => {
            print!("{}", batch.rendered);
            if batch.has_errors() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("agentkit install: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_uninstall(agent: &str, dry_run: bool) -> ExitCode {
    let home = agentkit_core::fs::home_dir();
    match run_uninstall_with(agent, dry_run, &home) {
        Ok(batch) => {
            print!("{}", batch.rendered);
            if batch.has_errors() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("agentkit uninstall: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_mcp_config(agent: &str, tools: &str) -> ExitCode {
    let target = match McpAgent::parse(agent) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("agentkit mcp-config: {e}");
            return ExitCode::from(2);
        }
    };
    let parsed_tools = match parse_tools_csv(tools) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("agentkit mcp-config: {e}");
            return ExitCode::from(2);
        }
    };
    match generate_mcp_config(target, &parsed_tools) {
        Ok(rendered) => {
            print!("{rendered}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("agentkit mcp-config: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_completions(shell: &str) -> ExitCode {
    match ShellKind::parse(shell) {
        Ok(kind) => {
            print!("{}", generate_completions(kind));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("agentkit completions: {e}");
            ExitCode::from(2)
        }
    }
}
