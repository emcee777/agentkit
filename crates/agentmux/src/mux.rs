//! High-level tmux swarm orchestration built on [`TmuxRunner`].
//!
//! Every tmux subcommand uses explicit argument arrays (zero shell invocation),
//! strict pre-flight validation, and `--` option terminators before untrusted
//! or dynamic positional values.

use crate::runner::TmuxRunner;
use crate::spec::{
    AgentPreset, Layout, PaneLaunchSpec, expand_agent_spec, parse_agent_spec, resolve_pane_target,
    validate_cwd, validate_lines, validate_pane_target, validate_send_text, validate_session_name,
};
use crate::status::{
    PaneMetadata, PaneStatus, StateCounts, classify_pane_state, last_sanitized_line, strip_ansi,
};
use agentkit_core::time_hash::format_utc_rfc3339;
use serde::{Deserialize, Serialize};

/// Format string passed to `tmux list-sessions -F`.
pub const LIST_SESSIONS_FORMAT: &str =
    "#{session_name}\t#{session_windows}\t#{session_attached}\t#{session_created}";

/// Format string passed to `tmux list-panes -s -F`.
///
/// `pane_title` is intentionally placed last so `splitn(10, '\t')` stays intact
/// even if a terminal application sets a title containing a tab character.
pub const LIST_PANES_FORMAT: &str = "#{session_name}\t#{window_index}\t#{pane_index}\t#{pane_id}\t#{pane_dead}\t#{pane_dead_status}\t#{pane_active}\t#{pane_current_command}\t#{pane_current_path}\t#{pane_title}";

/// Options for spawning a multi-agent tmux swarm session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnOptions {
    pub session: String,
    pub agents_spec: String,
    pub cwd: Option<String>,
    pub layout: Layout,
    pub dry_run: bool,
}

/// Planned or executed swarm launch result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnResult {
    pub session: String,
    pub layout: Layout,
    pub cwd: Option<String>,
    pub dry_run: bool,
    pub pane_count: usize,
    pub panes: Vec<PaneLaunchSpec>,
    pub commands: Vec<Vec<String>>,
}

/// Summary of a single active tmux session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub name: String,
    pub windows: u32,
    pub attached: bool,
    pub created_epoch: u64,
    pub created_at: String,
}

/// Classified health report for all panes in a tmux session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStatus {
    pub session: String,
    pub total_panes: usize,
    pub counts: StateCounts,
    pub panes: Vec<PaneStatus>,
}

/// Target selector for `agentmux send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendTarget {
    /// Target a single pane (`0.1`, `1`, or `session:0.1`).
    Pane(String),
    /// Broadcast to every pane in the session.
    All,
    /// Target every pane whose role matches the given preset name (e.g. `claude`, `agy`).
    Role(String),
}

/// Options for sending text/keys into one or more panes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendOptions {
    pub session: String,
    pub target: SendTarget,
    pub text: String,
    pub enter: bool,
    pub raw: bool,
}

/// Result of a `send` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendResult {
    pub session: String,
    pub targets: Vec<String>,
    pub literal: bool,
    pub enter: bool,
    pub bytes_sent: usize,
}

/// Result of capturing scrollback from a single pane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureResult {
    pub session: String,
    pub target: String,
    pub lines_requested: usize,
    pub ansi_stripped: bool,
    pub content: String,
}

/// Result of killing (or gracefully interrupting) a session or pane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillResult {
    pub session: String,
    pub target: Option<String>,
    pub graceful: bool,
    pub affected_targets: Vec<String>,
}

/// Orchestrator binding validated swarm operations to any [`TmuxRunner`].
#[derive(Debug, Clone)]
pub struct MuxController<R: TmuxRunner> {
    runner: R,
}

impl<R: TmuxRunner> MuxController<R> {
    pub fn new(runner: R) -> Self {
        Self { runner }
    }

    pub fn runner(&self) -> &R {
        &self.runner
    }

    /// Build the exact tmux command sequence for [`SpawnOptions`] without running it.
    pub fn plan_spawn(&self, opts: &SpawnOptions) -> Result<SpawnResult, String> {
        validate_session_name(&opts.session)?;
        if let Some(cwd) = &opts.cwd {
            validate_cwd(cwd)?;
        }

        let entries = parse_agent_spec(&opts.agents_spec)?;
        let panes = expand_agent_spec(&entries);
        let mut commands: Vec<Vec<String>> = Vec::new();

        let exact_window = exact_window_target(&opts.session);
        for (idx, pane) in panes.iter().enumerate() {
            if idx == 0 {
                let mut cmd = vec![
                    "new-session".to_string(),
                    "-d".to_string(),
                    "-s".to_string(),
                    opts.session.clone(),
                ];
                if let Some(cwd) = &opts.cwd {
                    cmd.push("-c".to_string());
                    cmd.push(cwd.clone());
                }
                if !pane.command.is_empty() {
                    cmd.push("--".to_string());
                    cmd.extend(pane.command.iter().cloned());
                }
                commands.push(cmd);
            } else {
                let mut cmd = vec![
                    "split-window".to_string(),
                    "-t".to_string(),
                    exact_window.clone(),
                ];
                if let Some(cwd) = &opts.cwd {
                    cmd.push("-c".to_string());
                    cmd.push(cwd.clone());
                }
                if !pane.command.is_empty() {
                    cmd.push("--".to_string());
                    cmd.extend(pane.command.iter().cloned());
                }
                commands.push(cmd);
            }

            // Label each newly created pane with its deterministic role title (e.g. `claude-1`).
            commands.push(vec![
                "select-pane".to_string(),
                "-t".to_string(),
                exact_window.clone(),
                "-T".to_string(),
                pane.title.clone(),
            ]);

            // Rebalance intermediate splits on larger swarms so tmux never runs out of pane height.
            if idx > 0 && panes.len() > 2 && idx + 1 < panes.len() {
                commands.push(vec![
                    "select-layout".to_string(),
                    "-t".to_string(),
                    exact_window.clone(),
                    "--".to_string(),
                    Layout::Tiled.as_str().to_string(),
                ]);
            }
        }

        commands.push(vec![
            "select-layout".to_string(),
            "-t".to_string(),
            exact_window,
            "--".to_string(),
            opts.layout.as_str().to_string(),
        ]);

        Ok(SpawnResult {
            session: opts.session.clone(),
            layout: opts.layout,
            cwd: opts.cwd.clone(),
            dry_run: opts.dry_run,
            pane_count: panes.len(),
            panes,
            commands,
        })
    }

    /// Spawn a multi-agent tmux swarm session (or return the plan when `opts.dry_run` is true).
    pub fn spawn(&self, opts: &SpawnOptions) -> Result<SpawnResult, String> {
        let plan = self.plan_spawn(opts)?;
        if opts.dry_run {
            return Ok(plan);
        }

        for (step_idx, args) in plan.commands.iter().enumerate() {
            self.runner
                .run(args)
                .map_err(|err| format!("spawn step {} failed: {err}", step_idx + 1))?;
        }
        Ok(plan)
    }

    /// List all active tmux sessions. Returns an empty list if no tmux server is running.
    pub fn list_sessions(&self) -> Result<Vec<SessionSummary>, String> {
        let args = vec![
            "list-sessions".to_string(),
            "-F".to_string(),
            LIST_SESSIONS_FORMAT.to_string(),
        ];

        let raw = match self.runner.run(&args) {
            Ok(out) => out,
            Err(err) if is_no_server_error(&err) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let mut sessions = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim_end_matches('\r');
            if trimmed.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(4, '\t').collect();
            if parts.len() < 4 {
                return Err(format!(
                    "malformed tmux list-sessions row (expected 4 tab-separated fields): '{trimmed}'"
                ));
            }
            let name = parts[0].to_string();
            let windows = parts[1].trim().parse::<u32>().unwrap_or(0);
            let attached = parts[2].trim().parse::<u32>().unwrap_or(0) > 0;
            let created_epoch = parts[3].trim().parse::<u64>().unwrap_or(0);
            sessions.push(SessionSummary {
                name,
                windows,
                attached,
                created_epoch,
                created_at: format_utc_rfc3339(created_epoch),
            });
        }
        Ok(sessions)
    }

    /// Query raw pane metadata for all panes in `session`.
    pub fn list_panes(&self, session: &str) -> Result<Vec<PaneMetadata>, String> {
        validate_session_name(session)?;
        let args = vec![
            "list-panes".to_string(),
            "-s".to_string(),
            "-t".to_string(),
            exact_session_target(session),
            "-F".to_string(),
            LIST_PANES_FORMAT.to_string(),
        ];
        let raw = self.runner.run(&args)?;

        let mut panes = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim_end_matches('\r');
            if trimmed.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(10, '\t').collect();
            if parts.len() < 10 {
                return Err(format!(
                    "malformed tmux list-panes row (expected 10 tab-separated fields): '{trimmed}'"
                ));
            }
            let session_name = parts[0].to_string();
            if session_name != session {
                return Err(format!(
                    "tmux returned pane for unexpected session '{session_name}' while querying '{session}'"
                ));
            }
            let window_index = parts[1].trim().parse::<u32>().map_err(|_| {
                format!("malformed window_index '{}' in list-panes output", parts[1])
            })?;
            let pane_index = parts[2]
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("malformed pane_index '{}' in list-panes output", parts[2]))?;
            let pane_id = parts[3].trim().to_string();
            let pane_dead = parts[4].trim() == "1";
            let dead_status = if pane_dead {
                parts[5].trim().parse::<i32>().ok()
            } else {
                None
            };
            let active = parts[6].trim() == "1";
            let current_command = parts[7].trim().to_string();
            let current_path = parts[8].to_string();
            let title = parts[9].to_string();
            let target = format!("{session_name}:{window_index}.{pane_index}");
            validate_pane_target(&target)?;

            panes.push(PaneMetadata {
                session_name,
                window_index,
                pane_index,
                pane_id,
                target,
                title,
                current_command,
                current_path,
                pane_dead,
                dead_status,
                active,
            });
        }
        Ok(panes)
    }

    /// Inspect and classify every pane in `session`.
    pub fn status(&self, session: &str, lines: usize) -> Result<SessionStatus, String> {
        validate_session_name(session)?;
        let lines = validate_lines(lines)?;

        let metas = self.list_panes(session)?;
        let mut counts = StateCounts::default();
        let mut panes = Vec::with_capacity(metas.len());

        for meta in metas {
            let capture_args = vec![
                "capture-pane".to_string(),
                "-p".to_string(),
                "-t".to_string(),
                exact_pane_target(&meta.target),
                "-S".to_string(),
                format!("-{lines}"),
            ];
            let tail = self.runner.run(&capture_args)?;
            let (state, reason) = classify_pane_state(meta.pane_dead, &meta.current_command, &tail);
            counts.increment(state);

            let role = AgentPreset::infer(&meta.title, &meta.current_command);
            let last_line = last_sanitized_line(&tail, 120);

            panes.push(PaneStatus {
                target: meta.target,
                pane_id: meta.pane_id,
                title: meta.title,
                role,
                current_command: meta.current_command,
                current_path: meta.current_path,
                pane_dead: meta.pane_dead,
                dead_status: meta.dead_status,
                state,
                reason,
                last_line,
            });
        }

        Ok(SessionStatus {
            session: session.to_string(),
            total_panes: panes.len(),
            counts,
            panes,
        })
    }

    /// Send text or raw key names to one or more panes in `session`.
    ///
    /// Literal mode (`raw == false`, the default) ALWAYS passes `-l -- <text>`
    /// so control keys and tmux option flags cannot be injected.
    pub fn send(&self, opts: &SendOptions) -> Result<SendResult, String> {
        validate_session_name(&opts.session)?;
        validate_send_text(&opts.text)?;
        if opts.raw && (opts.text.contains('\n') || opts.text.contains('\r')) {
            return Err(
                "raw send text cannot contain newline or carriage return characters".to_string(),
            );
        }

        let targets = match &opts.target {
            SendTarget::Pane(pane) => vec![resolve_pane_target(&opts.session, pane)?],
            SendTarget::All => {
                let panes = self.list_panes(&opts.session)?;
                if panes.is_empty() {
                    return Err(format!("no panes found in session '{}'", opts.session));
                }
                panes.into_iter().map(|p| p.target).collect()
            }
            SendTarget::Role(role_name) => {
                let wanted = AgentPreset::from_name(role_name)?;
                let panes = self.list_panes(&opts.session)?;
                let matched: Vec<String> = panes
                    .into_iter()
                    .filter(|p| AgentPreset::infer(&p.title, &p.current_command) == Some(wanted))
                    .map(|p| p.target)
                    .collect();
                if matched.is_empty() {
                    return Err(format!(
                        "no panes matching role '{}' in session '{}'",
                        wanted.as_str(),
                        opts.session
                    ));
                }
                matched
            }
        };

        for target in &targets {
            let tmux_target = exact_pane_target(target);
            let mut cmd = vec![
                "send-keys".to_string(),
                "-t".to_string(),
                tmux_target.clone(),
            ];
            if !opts.raw {
                cmd.push("-l".to_string());
            }
            cmd.push("--".to_string());
            cmd.push(opts.text.clone());
            self.runner.run(&cmd)?;

            if opts.enter {
                self.runner.run(&[
                    "send-keys".to_string(),
                    "-t".to_string(),
                    tmux_target,
                    "--".to_string(),
                    "Enter".to_string(),
                ])?;
            }
        }

        Ok(SendResult {
            session: opts.session.clone(),
            targets,
            literal: !opts.raw,
            enter: opts.enter,
            bytes_sent: opts.text.len(),
        })
    }

    /// Capture recent lines from a single pane in `session`.
    pub fn capture(
        &self,
        session: &str,
        pane: &str,
        lines: usize,
        strip_ansi_output: bool,
    ) -> Result<CaptureResult, String> {
        validate_session_name(session)?;
        let target = resolve_pane_target(session, pane)?;
        let lines = validate_lines(lines)?;

        let raw = self.runner.run(&[
            "capture-pane".to_string(),
            "-p".to_string(),
            "-t".to_string(),
            exact_pane_target(&target),
            "-S".to_string(),
            format!("-{lines}"),
        ])?;

        let content = if strip_ansi_output {
            strip_ansi(&raw)
        } else {
            raw
        };

        Ok(CaptureResult {
            session: session.to_string(),
            target,
            lines_requested: lines,
            ansi_stripped: strip_ansi_output,
            content,
        })
    }

    /// Kill a session or single pane, or send graceful `C-c` when `graceful == true`.
    pub fn kill(
        &self,
        session: &str,
        pane: Option<&str>,
        graceful: bool,
    ) -> Result<KillResult, String> {
        validate_session_name(session)?;

        match pane {
            Some(p) => {
                let target = resolve_pane_target(session, p)?;
                let tmux_target = exact_pane_target(&target);
                if graceful {
                    self.runner.run(&[
                        "send-keys".to_string(),
                        "-t".to_string(),
                        tmux_target,
                        "--".to_string(),
                        "C-c".to_string(),
                    ])?;
                } else {
                    self.runner
                        .run(&["kill-pane".to_string(), "-t".to_string(), tmux_target])?;
                }
                Ok(KillResult {
                    session: session.to_string(),
                    target: Some(target.clone()),
                    graceful,
                    affected_targets: vec![target],
                })
            }
            None => {
                if graceful {
                    let panes = self.list_panes(session)?;
                    if panes.is_empty() {
                        return Err(format!("no panes found in session '{session}'"));
                    }
                    let mut affected = Vec::with_capacity(panes.len());
                    for p in panes {
                        self.runner.run(&[
                            "send-keys".to_string(),
                            "-t".to_string(),
                            exact_pane_target(&p.target),
                            "--".to_string(),
                            "C-c".to_string(),
                        ])?;
                        affected.push(p.target);
                    }
                    Ok(KillResult {
                        session: session.to_string(),
                        target: None,
                        graceful: true,
                        affected_targets: affected,
                    })
                } else {
                    self.runner.run(&[
                        "kill-session".to_string(),
                        "-t".to_string(),
                        exact_session_target(session),
                    ])?;
                    Ok(KillResult {
                        session: session.to_string(),
                        target: None,
                        graceful: false,
                        affected_targets: vec![session.to_string()],
                    })
                }
            }
        }
    }
}

/// Prefix a validated session name with `=` for tmux `target-session` commands
/// (`list-panes -s -t`, `kill-session -t`) so tmux performs exact matching only
/// (preventing `-t dev` from accidentally matching another session like `dev-prod`).
fn exact_session_target(session: &str) -> String {
    format!("={session}")
}

/// Prefix a validated session name with `=` and trailing `:` for tmux `target-window`
/// / `target-pane` commands (`split-window -t`, `select-pane -t`, `select-layout -t`).
///
/// The trailing `:` selects the session's active window/pane regardless of `base-index`
/// while still enforcing exact session matching.
fn exact_window_target(session: &str) -> String {
    format!("={session}:")
}

/// Prefix a validated `session:window.pane` target with `=` for exact session matching.
fn exact_pane_target(target: &str) -> String {
    format!("={target}")
}

/// Format an argv slice strictly for human-readable `--dry-run` display.
///
/// Uses a conservative ASCII allowlist (`[A-Za-z0-9._/:=@+-]`) and single-quotes
/// any empty argument, argument starting with `=` (zsh `EQUALS` expansion), or
/// argument containing non-allowlisted bytes so copy-pasted previews stay safe
/// in POSIX `sh`, `bash`, and `zsh`.
pub fn format_argv_preview(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            let safe = !a.is_empty()
                && !a.starts_with('=')
                && a.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'_' | b'/' | b':' | b'=' | b'@' | b'+' | b'-')
                });
            if safe {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_no_server_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("no server running")
        || lower.contains("no sessions")
        || lower.contains("failed to connect to server")
        || (lower.contains("error connecting to") && lower.contains("no such file or directory"))
}
