//! `agentmux` — pure-Rust, zero-unsafe multi-agent tmux swarm launcher,
//! pane health supervisor, and least-privilege stdio JSON-RPC 2.0 MCP server.
//!
//! Security guarantees:
//! - `#![forbid(unsafe_code)]` across library and binary
//! - Zero shell invocation (`sh -c` is never used; all commands use explicit `argv` arrays)
//! - Strict pre-flight validation of session names, pane targets, cwd paths, layouts, and send payloads
//! - Bounded stdout (4 MiB) and stderr (256 KiB) capture on every `tmux` invocation
//! - UTF-8-safe `char`-stream ANSI stripping (impossible to panic on multi-byte boundaries)
//! - Read-only MCP default (`mux_send` and `mux_spawn` disabled unless explicitly opted in)

#![forbid(unsafe_code)]

pub mod mcp_server;
pub mod mux;
pub mod runner;
pub mod spec;
pub mod status;

pub use mcp_server::{AgentMuxMcp, McpPolicy, run_mcp_stdio};
pub use mux::{
    CaptureResult, KillResult, LIST_PANES_FORMAT, LIST_SESSIONS_FORMAT, MuxController, SendOptions,
    SendResult, SendTarget, SessionStatus, SessionSummary, SpawnOptions, SpawnResult,
    format_argv_preview,
};
pub use runner::{
    DEFAULT_MAX_STDERR_BYTES, DEFAULT_MAX_STDOUT_BYTES, MockTmuxRunner, SystemTmuxRunner,
    TMUX_NOT_FOUND_MSG, TmuxRunner, read_bounded,
};
pub use spec::{
    AgentPreset, AgentSpecEntry, DEFAULT_CAPTURE_LINES, DEFAULT_STATUS_LINES, Layout,
    MAX_CAPTURE_LINES, MAX_PANE_TARGET_LEN, MAX_PANES, MAX_SEND_BYTES, MAX_SESSION_NAME_LEN,
    PaneLaunchSpec, expand_agent_spec, parse_agent_spec, resolve_pane_target, validate_cwd,
    validate_layout, validate_lines, validate_pane_target, validate_send_text,
    validate_session_name,
};
pub use status::{
    PaneMetadata, PaneState, PaneStatus, StateCounts, classify_pane_state, is_shell_command,
    last_sanitized_line, sanitize_terminal_text, strip_ansi,
};
