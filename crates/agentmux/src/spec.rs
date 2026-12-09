//! Strict input validation, tmux layouts, and built-in AI agent launch presets.
//!
//! Every user-supplied identifier (session name, pane target, working directory,
//! layout, role, line count, and send payload) is validated before constructing
//! any `tmux` argument array.

use clap::ValueEnum;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

/// Maximum length of a tmux session name.
pub const MAX_SESSION_NAME_LEN: usize = 64;

/// Maximum length of a tmux pane target string.
pub const MAX_PANE_TARGET_LEN: usize = 128;

/// Hard upper bound on panes spawned in a single swarm to prevent fork bombs.
pub const MAX_PANES: usize = 32;

/// Maximum lines requested in a single `capture-pane` / `status` tail read.
pub const MAX_CAPTURE_LINES: usize = 10_000;

/// Default line tail depth for `agentmux status`.
pub const DEFAULT_STATUS_LINES: usize = 40;

/// Default line tail depth for `agentmux capture`.
pub const DEFAULT_CAPTURE_LINES: usize = 100;

/// Maximum byte length of a single `send-keys` payload (64 KiB).
pub const MAX_SEND_BYTES: usize = 64 * 1024;

fn session_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$").expect("valid static regex"))
}

fn pane_target_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$").expect("valid static regex")
    })
}

/// Validate a tmux session name against `^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`.
///
/// Rejects empty strings, leading hyphens (preventing tmux option injection),
/// `.` and `:` (tmux's pane/window target delimiters; tmux silently rewrites `.`
/// in session names to `_` and splits `-t =a.b` on `.`), shell metacharacters,
/// whitespace, and overly long names.
pub fn validate_session_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("session name cannot be empty".to_string());
    }
    if name.starts_with('-') {
        return Err(format!(
            "invalid session name '{name}': cannot start with '-' (flag injection rejected)"
        ));
    }
    if name.len() > MAX_SESSION_NAME_LEN {
        return Err(format!(
            "invalid session name '{name}': exceeds maximum length of {MAX_SESSION_NAME_LEN} characters"
        ));
    }
    if !session_name_re().is_match(name) {
        return Err(format!(
            "invalid session name '{name}': must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$ ('.' and ':' are reserved by tmux)"
        ));
    }
    Ok(())
}

/// Validate a tmux pane target against `^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`.
///
/// Rejects empty strings, leading hyphens (preventing flag injection),
/// malformed repeated separators (`::`, `..`), trailing separators, and any
/// shell or format-string metacharacters.
pub fn validate_pane_target(target: &str) -> Result<(), String> {
    if target.is_empty() {
        return Err("pane target cannot be empty".to_string());
    }
    if target.starts_with('-') {
        return Err(format!(
            "invalid pane target '{target}': cannot start with '-' (flag injection rejected)"
        ));
    }
    if target.len() > MAX_PANE_TARGET_LEN {
        return Err(format!(
            "invalid pane target '{target}': exceeds maximum length of {MAX_PANE_TARGET_LEN} characters"
        ));
    }
    if !pane_target_re().is_match(target) {
        return Err(format!(
            "invalid pane target '{target}': must match ^[a-zA-Z0-9][a-zA-Z0-9._:-]{{0,127}}$"
        ));
    }
    if target.contains("..") || target.contains("::") {
        return Err(format!(
            "invalid pane target '{target}': contains consecutive separators"
        ));
    }
    if target.ends_with(':') || target.ends_with('.') {
        return Err(format!(
            "invalid pane target '{target}': cannot end with ':' or '.'"
        ));
    }
    if target.matches(':').count() > 1 {
        return Err(format!(
            "invalid pane target '{target}': at most one ':' session separator is permitted"
        ));
    }
    Ok(())
}

/// Resolve and validate a pane target scoped strictly to `session`.
///
/// - If `pane` includes a `session:` prefix (e.g. `dev:0.1`), verifies the prefix
///   matches `session` so callers cannot escape into another session.
/// - If `pane` has `window.pane` form (e.g. `0.1`), expands to `{session}:{pane}`.
/// - If `pane` is a bare pane index (e.g. `1`), expands to `{session}:.{pane}`.
pub fn resolve_pane_target(session: &str, pane: &str) -> Result<String, String> {
    validate_session_name(session)?;
    validate_pane_target(pane)?;

    let resolved = if let Some((pane_session, rest)) = pane.split_once(':') {
        if pane_session != session {
            return Err(format!(
                "pane target '{pane}' references session '{pane_session}', which does not match '{session}'"
            ));
        }
        if rest.is_empty() {
            return Err(format!("pane target '{pane}' is missing pane coordinates"));
        }
        pane.to_string()
    } else if pane.contains('.') {
        format!("{session}:{pane}")
    } else {
        format!("{session}:.{pane}")
    };

    validate_pane_target(&resolved)?;
    Ok(resolved)
}

/// Validate a working directory path passed to `tmux -c`.
///
/// Rejects:
/// - empty or whitespace-only paths
/// - NUL bytes and ASCII control characters
/// - leading `-` (prevents flag ambiguity; use `./-dir` instead)
/// - `#` characters (blocks tmux `format_expand` injection such as `#(...)` shell execution and `#{...}`)
pub fn validate_cwd(cwd: &str) -> Result<(), String> {
    if cwd.is_empty() || cwd.trim().is_empty() {
        return Err("cwd path cannot be empty".to_string());
    }
    if cwd.starts_with('-') {
        return Err(format!(
            "invalid cwd path '{cwd}': cannot start with '-' (use './{cwd}' instead)"
        ));
    }
    if cwd.contains('\0') {
        return Err("cwd path cannot contain NUL bytes".to_string());
    }
    if cwd.chars().any(|c| c.is_control()) {
        return Err("cwd path cannot contain control characters".to_string());
    }
    if cwd.contains('#') {
        return Err(
            "cwd path cannot contain '#' (rejected to prevent tmux format-string expansion)"
                .to_string(),
        );
    }
    Ok(())
}

/// Validate a `send-keys` payload.
///
/// Rejects empty payloads, NUL bytes, and payloads larger than [`MAX_SEND_BYTES`].
pub fn validate_send_text(text: &str) -> Result<(), String> {
    if text.is_empty() {
        return Err("send text cannot be empty".to_string());
    }
    if text.contains('\0') {
        return Err("send text cannot contain NUL bytes".to_string());
    }
    if text.len() > MAX_SEND_BYTES {
        return Err(format!(
            "send text ({} bytes) exceeds maximum limit of {MAX_SEND_BYTES} bytes",
            text.len()
        ));
    }
    Ok(())
}

/// Validate a line-capture count in `1..=MAX_CAPTURE_LINES`.
pub fn validate_lines(lines: usize) -> Result<usize, String> {
    if lines == 0 {
        return Err("lines must be at least 1".to_string());
    }
    if lines > MAX_CAPTURE_LINES {
        return Err(format!(
            "lines ({lines}) exceeds maximum limit of {MAX_CAPTURE_LINES}"
        ));
    }
    Ok(lines)
}

/// Validated tmux window layout presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Layout {
    #[default]
    Tiled,
    EvenHorizontal,
    EvenVertical,
    MainHorizontal,
    MainVertical,
}

impl Layout {
    /// Canonical tmux layout name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Layout::Tiled => "tiled",
            Layout::EvenHorizontal => "even-horizontal",
            Layout::EvenVertical => "even-vertical",
            Layout::MainHorizontal => "main-horizontal",
            Layout::MainVertical => "main-vertical",
        }
    }

    /// All supported layout names.
    pub fn all() -> &'static [Layout] {
        &[
            Layout::Tiled,
            Layout::EvenHorizontal,
            Layout::EvenVertical,
            Layout::MainHorizontal,
            Layout::MainVertical,
        ]
    }
}

impl fmt::Display for Layout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Layout {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "tiled" => Ok(Layout::Tiled),
            "even-horizontal" => Ok(Layout::EvenHorizontal),
            "even-vertical" => Ok(Layout::EvenVertical),
            "main-horizontal" => Ok(Layout::MainHorizontal),
            "main-vertical" => Ok(Layout::MainVertical),
            other => Err(format!(
                "invalid layout '{other}': expected one of tiled, even-horizontal, even-vertical, main-horizontal, main-vertical"
            )),
        }
    }
}

/// Parse and validate a layout name string.
pub fn validate_layout(s: &str) -> Result<Layout, String> {
    <Layout as FromStr>::from_str(s)
}

/// Built-in agent launch command presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentPreset {
    Claude,
    Codex,
    Antigravity,
    Gemini,
    Cursor,
    Aider,
    Shell,
}

impl AgentPreset {
    /// Canonical role name.
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentPreset::Claude => "claude",
            AgentPreset::Codex => "codex",
            AgentPreset::Antigravity => "antigravity",
            AgentPreset::Gemini => "gemini",
            AgentPreset::Cursor => "cursor",
            AgentPreset::Aider => "aider",
            AgentPreset::Shell => "shell",
        }
    }

    /// All built-in presets.
    pub fn all() -> &'static [AgentPreset] {
        &[
            AgentPreset::Claude,
            AgentPreset::Codex,
            AgentPreset::Antigravity,
            AgentPreset::Gemini,
            AgentPreset::Cursor,
            AgentPreset::Aider,
            AgentPreset::Shell,
        ]
    }

    /// Static command argv executed directly by `tmux` (no shell interpolation).
    ///
    /// Returns `None` for [`AgentPreset::Shell`] so tmux launches the user's
    /// default login shell directly.
    pub fn command_args(&self) -> Option<&'static [&'static str]> {
        match self {
            AgentPreset::Claude => Some(&["claude"]),
            AgentPreset::Codex => Some(&["codex"]),
            AgentPreset::Antigravity => Some(&["agy"]),
            AgentPreset::Gemini => Some(&["gemini"]),
            AgentPreset::Cursor => Some(&["cursor-agent"]),
            AgentPreset::Aider => Some(&["aider"]),
            AgentPreset::Shell => None,
        }
    }

    /// Parse a preset name (case-insensitive) including canonical aliases.
    pub fn from_name(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(AgentPreset::Claude),
            "codex" | "codex-cli" => Ok(AgentPreset::Codex),
            "antigravity" | "agy" => Ok(AgentPreset::Antigravity),
            "gemini" | "gemini-cli" => Ok(AgentPreset::Gemini),
            "cursor" | "cursor-agent" => Ok(AgentPreset::Cursor),
            "aider" => Ok(AgentPreset::Aider),
            "shell" | "sh" | "bash" | "zsh" => Ok(AgentPreset::Shell),
            other => Err(format!(
                "unknown agent preset '{other}': expected one of claude, codex, antigravity (agy), gemini, cursor, aider, shell"
            )),
        }
    }

    /// Infer an agent preset from a pane title (set by `agentmux spawn`) or
    /// its running `pane_current_command`.
    pub fn infer(pane_title: &str, current_command: &str) -> Option<Self> {
        let title_lower = pane_title.trim().to_ascii_lowercase();
        if let Some(prefix) = title_lower.split(['-', ':', '_']).next() {
            if let Ok(preset) = Self::from_name(prefix) {
                return Some(preset);
            }
        }
        let cmd_lower = current_command.trim().to_ascii_lowercase();
        let cmd_base = cmd_lower.rsplit('/').next().unwrap_or(&cmd_lower);
        match cmd_base {
            "claude" | "claude-code" => Some(AgentPreset::Claude),
            "codex" | "codex-cli" => Some(AgentPreset::Codex),
            "agy" | "antigravity" => Some(AgentPreset::Antigravity),
            "gemini" | "gemini-cli" => Some(AgentPreset::Gemini),
            "cursor" | "cursor-agent" => Some(AgentPreset::Cursor),
            "aider" => Some(AgentPreset::Aider),
            "sh" | "bash" | "zsh" | "fish" | "dash" | "ash" | "tcsh" | "csh" | "nu" | "pwsh" => {
                Some(AgentPreset::Shell)
            }
            _ => None,
        }
    }
}

impl fmt::Display for AgentPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One parsed `<agent>[:<count>]` entry from an `--agents` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSpecEntry {
    pub preset: AgentPreset,
    pub count: usize,
}

/// One concrete pane in an expanded spawn plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneLaunchSpec {
    pub index: usize,
    pub preset: AgentPreset,
    pub role: String,
    pub title: String,
    pub command: Vec<String>,
}

/// Parse an `--agents` specification such as `"claude:2,codex:2,agy:1"` or `"claude,shell:2"`.
///
/// Enforces:
/// - non-empty spec with no blank segments
/// - every preset is a known built-in [`AgentPreset`]
/// - every count is `>= 1`
/// - total panes across all entries is capped at [`MAX_PANES`] (32)
pub fn parse_agent_spec(spec: &str) -> Result<Vec<AgentSpecEntry>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("agents spec cannot be empty (example: claude:2,codex:1)".to_string());
    }

    let mut entries = Vec::new();
    let mut total_panes: usize = 0;

    for raw_part in trimmed.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            return Err(format!(
                "invalid agents spec '{spec}': empty segment between commas"
            ));
        }

        let mut pieces = part.split(':');
        let name = pieces.next().unwrap_or("").trim();
        let count_str = pieces.next();
        if pieces.next().is_some() {
            return Err(format!(
                "invalid agent segment '{part}': expected '<agent>' or '<agent>:<count>'"
            ));
        }

        let preset = AgentPreset::from_name(name)?;
        let count: usize = match count_str {
            None => 1,
            Some(raw_count) => {
                let c = raw_count.trim().parse::<usize>().map_err(|_| {
                    format!("invalid pane count '{raw_count}' for agent '{name}': expected positive integer")
                })?;
                if c == 0 {
                    return Err(format!(
                        "invalid pane count 0 for agent '{name}': must be at least 1"
                    ));
                }
                c
            }
        };

        total_panes = total_panes.checked_add(count).ok_or_else(|| {
            format!("agent spec pane count overflow; maximum allowed is {MAX_PANES}")
        })?;
        if total_panes > MAX_PANES {
            return Err(format!(
                "agent spec requests {total_panes} panes, exceeding maximum limit of {MAX_PANES}"
            ));
        }

        entries.push(AgentSpecEntry { preset, count });
    }

    Ok(entries)
}

/// Expand parsed [`AgentSpecEntry`] items into ordered per-pane launch plans.
pub fn expand_agent_spec(entries: &[AgentSpecEntry]) -> Vec<PaneLaunchSpec> {
    let mut panes = Vec::new();
    let mut role_counters: HashMap<AgentPreset, usize> = HashMap::new();

    for entry in entries {
        for _ in 0..entry.count {
            let role_num = role_counters.entry(entry.preset).or_insert(0);
            *role_num += 1;
            let role = entry.preset.as_str().to_string();
            let title = format!("{role}-{}", *role_num);
            let command = entry
                .preset
                .command_args()
                .map(|args| args.iter().map(|s| (*s).to_string()).collect())
                .unwrap_or_default();
            panes.push(PaneLaunchSpec {
                index: panes.len(),
                preset: entry.preset,
                role,
                title,
                command,
            });
        }
    }

    panes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_name_validation_accepts_valid_and_rejects_injections() {
        for ok in ["dev", "swarm-1", "a_b-c_9", "A", &"a".repeat(64)] {
            assert!(
                validate_session_name(ok).is_ok(),
                "expected '{ok}' to be valid"
            );
        }
        for bad in [
            "",
            "-flag",
            "--help",
            ".hidden",
            "a.b",
            "beta.v2",
            "_leading",
            "bad space",
            "dev;rm -rf /",
            "dev$(id)",
            "dev:0.0",
            "dev|cat",
            "dev\nnext",
            "dev\0null",
            &"a".repeat(65),
        ] {
            assert!(
                validate_session_name(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn pane_target_validation_blocks_flag_injection_and_cross_session_escape() {
        assert_eq!(resolve_pane_target("dev", "0.1").unwrap(), "dev:0.1");
        assert_eq!(resolve_pane_target("dev", "1").unwrap(), "dev:.1");
        assert_eq!(resolve_pane_target("dev", "dev:0.2").unwrap(), "dev:0.2");

        for bad in [
            "",
            "-t",
            "--all",
            ".1",
            ":0.1",
            "0..1",
            "dev::0.1",
            "dev:0.",
            "dev:",
            "dev:0:1",
            "dev:0.0;id",
            "dev:0.0 $(ls)",
        ] {
            assert!(
                validate_pane_target(bad).is_err(),
                "expected pane target '{bad}' to be rejected"
            );
        }

        // Cross-session mismatch must fail closed.
        let mismatch = resolve_pane_target("dev", "other:0.0").unwrap_err();
        assert!(mismatch.contains("does not match"));
    }

    #[test]
    fn cwd_and_send_text_validation_reject_empty_and_nul() {
        assert!(validate_cwd("/tmp/work").is_ok());
        assert!(validate_cwd("./my project").is_ok());
        assert!(validate_cwd("").is_err());
        assert!(validate_cwd("   ").is_err());
        assert!(validate_cwd("-leading-dash").is_err());
        assert!(validate_cwd("/tmp/\0bad").is_err());
        assert!(validate_cwd("/tmp/bad\nline").is_err());
        assert!(validate_cwd("/tmp/#(touch /tmp/pwned)").is_err());
        assert!(validate_cwd("/tmp/#{pane_current_path}").is_err());

        assert!(validate_send_text("hello world").is_ok());
        assert!(validate_send_text("-l --flag").is_ok());
        assert!(validate_send_text("").is_err());
        assert!(validate_send_text("hi\0there").is_err());
        assert!(validate_send_text(&"x".repeat(MAX_SEND_BYTES + 1)).is_err());
    }

    #[test]
    fn layout_validation_accepts_only_five_presets() {
        for name in [
            "tiled",
            "even-horizontal",
            "even-vertical",
            "main-horizontal",
            "main-vertical",
        ] {
            let parsed = validate_layout(name).unwrap();
            assert_eq!(parsed.as_str(), name);
        }
        for bad in ["", "custom", "tiled;id", "-o", "grid"] {
            assert!(validate_layout(bad).is_err());
        }
    }

    #[test]
    fn agent_spec_parser_handles_aliases_and_enforces_max_panes() {
        let parsed = parse_agent_spec("claude:2,codex:2,agy:1,shell").unwrap();
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[2].preset, AgentPreset::Antigravity);
        assert_eq!(parsed[2].count, 1);
        assert_eq!(parsed[3].preset, AgentPreset::Shell);
        assert_eq!(parsed[3].count, 1);

        let expanded = expand_agent_spec(&parsed);
        assert_eq!(expanded.len(), 6);
        assert_eq!(expanded[0].title, "claude-1");
        assert_eq!(expanded[1].title, "claude-2");
        assert_eq!(expanded[4].title, "antigravity-1");
        assert_eq!(expanded[4].command, vec!["agy"]);
        assert!(expanded[5].command.is_empty());

        // Exact cap passes
        assert!(parse_agent_spec("claude:16,codex:16").is_ok());
        // Over cap fails (fork-bomb protection)
        let err = parse_agent_spec("claude:17,codex:16").unwrap_err();
        assert!(err.contains("exceeding maximum limit of 32"));

        // Invalid specs rejected
        for bad in [
            "",
            "claude:0",
            "claude:-1",
            "claude:1:2",
            "claude:1,",
            ",codex:1",
            "unknown:1",
            "claude:99999999999999999999999",
        ] {
            assert!(parse_agent_spec(bad).is_err(), "expected '{bad}' to fail");
        }
    }
}
