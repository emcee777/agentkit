//! Least-privilege stdio JSON-RPC 2.0 MCP server for `agentmux`.
//!
//! Read-only tools (`mux_list`, `mux_status`, `mux_capture`) are always enabled.
//! Mutating tools (`mux_send`, `mux_spawn`) are **disabled by default** and
//! enforced both in `tools/list` AND at `tools/call` dispatch time unless the
//! operator explicitly opts in with `--allow-send` / `--allow-spawn`.

use crate::mux::{MuxController, SendOptions, SendTarget, SpawnOptions};
use crate::runner::{SystemTmuxRunner, TmuxRunner};
use crate::spec::{
    DEFAULT_CAPTURE_LINES, DEFAULT_STATUS_LINES, Layout, MAX_CAPTURE_LINES, validate_layout,
};
use agentkit_core::mcp::{McpServer, McpToolDef, run_stdio_server};
use serde_json::{Value, json};
use std::io;

/// Security capability policy governing mutating MCP tools.
///
/// Defaults to strictly read-only (`allow_send = false`, `allow_spawn = false`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct McpPolicy {
    pub allow_send: bool,
    pub allow_spawn: bool,
}

/// Stdio JSON-RPC 2.0 MCP server backed by a [`MuxController`].
#[derive(Debug, Clone)]
pub struct AgentMuxMcp<R: TmuxRunner> {
    mux: MuxController<R>,
    policy: McpPolicy,
}

impl<R: TmuxRunner> AgentMuxMcp<R> {
    pub fn new(runner: R, policy: McpPolicy) -> Self {
        Self {
            mux: MuxController::new(runner),
            policy,
        }
    }

    pub fn policy(&self) -> McpPolicy {
        self.policy
    }

    pub fn controller(&self) -> &MuxController<R> {
        &self.mux
    }
}

/// Run the blocking stdio JSON-RPC 2.0 MCP server loop using [`SystemTmuxRunner`].
pub fn run_mcp_stdio(allow_send: bool, allow_spawn: bool) -> io::Result<()> {
    let mut server = AgentMuxMcp::new(
        SystemTmuxRunner::new(),
        McpPolicy {
            allow_send,
            allow_spawn,
        },
    );
    run_stdio_server(&mut server)
}

impl<R: TmuxRunner> McpServer for AgentMuxMcp<R> {
    fn server_name(&self) -> &str {
        "agentmux"
    }

    fn server_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn list_tools(&self) -> Vec<McpToolDef> {
        let mut tools = vec![
            McpToolDef {
                name: "mux_list".to_string(),
                description: "List active tmux sessions (read-only).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            McpToolDef {
                name: "mux_status".to_string(),
                description: "Classify health state (active, idle, waiting_approval, error, exited) for every pane in a tmux session (read-only).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "session": {
                            "type": "string",
                            "description": "Validated tmux session name."
                        },
                        "lines": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": MAX_CAPTURE_LINES,
                            "default": DEFAULT_STATUS_LINES,
                            "description": "Number of tail lines per pane to inspect (default 40)."
                        }
                    },
                    "required": ["session"],
                    "additionalProperties": false
                }),
            },
            McpToolDef {
                name: "mux_capture".to_string(),
                description: "Capture scrollback output from a specific pane in a tmux session (read-only).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "session": {
                            "type": "string",
                            "description": "Validated tmux session name."
                        },
                        "pane": {
                            "type": "string",
                            "description": "Pane target within the session (e.g. '0.0', '1', or 'session:0.1')."
                        },
                        "lines": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": MAX_CAPTURE_LINES,
                            "default": DEFAULT_CAPTURE_LINES,
                            "description": "Number of scrollback lines to capture (default 100)."
                        },
                        "strip_ansi": {
                            "type": "boolean",
                            "default": true,
                            "description": "Strip ANSI escape sequences before returning captured text (default true)."
                        }
                    },
                    "required": ["session", "pane"],
                    "additionalProperties": false
                }),
            },
        ];

        if self.policy.allow_send {
            tools.push(McpToolDef {
                name: "mux_send".to_string(),
                description: "Send literal text or raw keys to pane(s) in a tmux session (requires --allow-send).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "session": {
                            "type": "string",
                            "description": "Validated tmux session name."
                        },
                        "pane": {
                            "type": "string",
                            "description": "Single pane target within the session (mutually exclusive with 'all' and 'role')."
                        },
                        "all": {
                            "type": "boolean",
                            "description": "Send to every pane in the session (mutually exclusive with 'pane' and 'role')."
                        },
                        "role": {
                            "type": "string",
                            "description": "Send to all panes matching an agent preset role (mutually exclusive with 'pane' and 'all')."
                        },
                        "text": {
                            "type": "string",
                            "description": "Non-empty text (or tmux key name when raw=true) to send."
                        },
                        "enter": {
                            "type": "boolean",
                            "default": false,
                            "description": "Send an Enter key after the payload."
                        },
                        "raw": {
                            "type": "boolean",
                            "default": false,
                            "description": "Send raw tmux key token instead of literal -l text (default false)."
                        }
                    },
                    "required": ["session", "text"],
                    "additionalProperties": false
                }),
            });
        }

        if self.policy.allow_spawn {
            tools.push(McpToolDef {
                name: "mux_spawn".to_string(),
                description: "Spawn a multi-agent tmux swarm session from a preset spec (requires --allow-spawn).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "session": {
                            "type": "string",
                            "description": "Validated tmux session name."
                        },
                        "agents": {
                            "type": "string",
                            "description": "Agent launch spec (e.g. 'claude:2,codex:1,agy:1', max 32 panes)."
                        },
                        "cwd": {
                            "type": "string",
                            "description": "Optional working directory for spawned panes."
                        },
                        "layout": {
                            "type": "string",
                            "enum": ["tiled", "even-horizontal", "even-vertical", "main-horizontal", "main-vertical"],
                            "default": "tiled",
                            "description": "Tmux window layout preset."
                        },
                        "dry_run": {
                            "type": "boolean",
                            "default": false,
                            "description": "Preview planned tmux commands without executing them."
                        }
                    },
                    "required": ["session", "agents"],
                    "additionalProperties": false
                }),
            });
        }

        tools
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        // Enforce opt-in capability gates unconditionally BEFORE parsing arguments.
        if name == "mux_send" && !self.policy.allow_send {
            return Err(
                "tool 'mux_send' is disabled by default; start 'agentmux mcp --allow-send' to enable sending keys"
                    .to_string(),
            );
        }
        if name == "mux_spawn" && !self.policy.allow_spawn {
            return Err(
                "tool 'mux_spawn' is disabled by default; start 'agentmux mcp --allow-spawn' to enable spawning sessions"
                    .to_string(),
            );
        }

        let args = arguments
            .as_object()
            .ok_or_else(|| "tool arguments must be a JSON object".to_string())?;

        match name {
            "mux_list" => self.tool_list(args),
            "mux_status" => self.tool_status(args),
            "mux_capture" => self.tool_capture(args),
            "mux_send" => self.tool_send(args),
            "mux_spawn" => self.tool_spawn(args),
            other => Err(format!("unknown tool '{other}'")),
        }
    }
}

type JsonMap = serde_json::Map<String, Value>;

impl<R: TmuxRunner> AgentMuxMcp<R> {
    fn tool_list(&self, args: &JsonMap) -> Result<Value, String> {
        reject_unknown_keys(args, &[])?;
        let sessions = self.mux.list_sessions()?;
        Ok(json!({
            "count": sessions.len(),
            "sessions": sessions,
        }))
    }

    fn tool_status(&self, args: &JsonMap) -> Result<Value, String> {
        reject_unknown_keys(args, &["session", "lines"])?;
        let session = req_str(args, "session")?;
        let lines = opt_usize(args, "lines")?.unwrap_or(DEFAULT_STATUS_LINES);
        let status = self.mux.status(session, lines)?;
        Ok(json!(status))
    }

    fn tool_capture(&self, args: &JsonMap) -> Result<Value, String> {
        reject_unknown_keys(args, &["session", "pane", "lines", "strip_ansi"])?;
        let session = req_str(args, "session")?;
        let pane = req_str(args, "pane")?;
        let lines = opt_usize(args, "lines")?.unwrap_or(DEFAULT_CAPTURE_LINES);
        let strip_ansi = opt_bool(args, "strip_ansi")?.unwrap_or(true);
        let captured = self.mux.capture(session, pane, lines, strip_ansi)?;
        Ok(json!(captured))
    }

    fn tool_send(&self, args: &JsonMap) -> Result<Value, String> {
        reject_unknown_keys(
            args,
            &["session", "pane", "all", "role", "text", "enter", "raw"],
        )?;
        let session = req_str(args, "session")?.to_string();
        let text = req_str(args, "text")?.to_string();
        let enter = opt_bool(args, "enter")?.unwrap_or(false);
        let raw = opt_bool(args, "raw")?.unwrap_or(false);

        let pane = opt_str(args, "pane")?;
        let all = opt_bool(args, "all")?.unwrap_or(false);
        let role = opt_str(args, "role")?;

        let selector_count =
            usize::from(pane.is_some()) + usize::from(all) + usize::from(role.is_some());
        if selector_count != 1 {
            return Err(
                "mux_send requires exactly one target selector: 'pane', 'all: true', or 'role'"
                    .to_string(),
            );
        }

        let target = if let Some(p) = pane {
            SendTarget::Pane(p.to_string())
        } else if all {
            SendTarget::All
        } else {
            SendTarget::Role(role.expect("checked selector_count == 1").to_string())
        };

        let result = self.mux.send(&SendOptions {
            session,
            target,
            text,
            enter,
            raw,
        })?;
        Ok(json!(result))
    }

    fn tool_spawn(&self, args: &JsonMap) -> Result<Value, String> {
        reject_unknown_keys(args, &["session", "agents", "cwd", "layout", "dry_run"])?;
        let session = req_str(args, "session")?.to_string();
        let agents_spec = req_str(args, "agents")?.to_string();
        let cwd = opt_str(args, "cwd")?.map(ToString::to_string);
        let layout = match opt_str(args, "layout")? {
            Some(s) => validate_layout(s)?,
            None => Layout::Tiled,
        };
        let dry_run = opt_bool(args, "dry_run")?.unwrap_or(false);

        let result = self.mux.spawn(&SpawnOptions {
            session,
            agents_spec,
            cwd,
            layout,
            dry_run,
        })?;
        Ok(json!(result))
    }
}

fn reject_unknown_keys(args: &JsonMap, allowed: &[&str]) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unexpected parameter '{key}'"));
        }
    }
    Ok(())
}

fn req_str<'a>(args: &'a JsonMap, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string required parameter '{key}'"))
}

fn opt_str<'a>(args: &'a JsonMap, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| format!("parameter '{key}' must be a string")),
    }
}

fn opt_bool(args: &JsonMap, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("parameter '{key}' must be a boolean")),
    }
}

fn opt_usize(args: &JsonMap, key: &str) -> Result<Option<usize>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("parameter '{key}' must be a non-negative integer"))?;
            usize::try_from(n)
                .map(Some)
                .map_err(|_| format!("parameter '{key}' exceeds platform integer range"))
        }
    }
}
