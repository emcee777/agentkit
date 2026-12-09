//! UTF-8-safe ANSI escape stripper and deterministic pane state classifier.
//!
//! `strip_ansi` operates purely on `char` streams with zero byte-index slicing,
//! making UTF-8 char-boundary panics impossible on any input.

use crate::spec::AgentPreset;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::OnceLock;

/// Strip ANSI / VT100 escape sequences (CSI, OSC, DCS/APC/PM/SOS, and 2-byte ESC
/// sequences) from `input` without ever slicing UTF-8 strings by raw byte offset.
///
/// Unterminated or malformed escape sequences recover cleanly at newlines or
/// non-ASCII UTF-8 boundaries so valid text is never panicked on or silently lost.
pub fn strip_ansi(input: &str) -> String {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        Esc,
        EscIntermediate,
        Csi,
        Osc,
        OscEsc,
        StringSeq,
        StringSeqEsc,
    }

    let mut out = String::with_capacity(input.len());
    let mut state = State::Normal;

    for ch in input.chars() {
        match state {
            State::Normal => match ch {
                '\x1b' => state = State::Esc,
                // 8-bit C1 CSI / OSC / DCS / APC / PM / SOS controls
                '\u{009b}' => state = State::Csi,
                '\u{009d}' => state = State::Osc,
                '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => state = State::StringSeq,
                _ => out.push(ch),
            },
            State::Esc => match ch {
                '[' => state = State::Csi,
                ']' => state = State::Osc,
                'P' | '_' | '^' | 'X' => state = State::StringSeq,
                '\x20'..='\x2f' => state = State::EscIntermediate,
                '\x30'..='\x7e' => state = State::Normal,
                '\x1b' => state = State::Esc,
                '\n' | '\r' => {
                    out.push(ch);
                    state = State::Normal;
                }
                _ if !ch.is_ascii() => {
                    out.push(ch);
                    state = State::Normal;
                }
                _ => state = State::Normal,
            },
            State::EscIntermediate => match ch {
                '\x20'..='\x2f' => {}
                '\x30'..='\x7e' => state = State::Normal,
                '\x1b' => state = State::Esc,
                '\n' | '\r' => {
                    out.push(ch);
                    state = State::Normal;
                }
                _ if !ch.is_ascii() => {
                    out.push(ch);
                    state = State::Normal;
                }
                _ => state = State::Normal,
            },
            State::Csi => match ch {
                // Parameter (0x30..=0x3f) and intermediate (0x20..=0x2f) bytes
                '\x20'..='\x3f' => {}
                // Final CSI byte (0x40..=0x7e)
                '\x40'..='\x7e' => state = State::Normal,
                '\x1b' => state = State::Esc,
                '\n' | '\r' => {
                    out.push(ch);
                    state = State::Normal;
                }
                _ if !ch.is_ascii() => {
                    out.push(ch);
                    state = State::Normal;
                }
                _ => state = State::Normal,
            },
            State::Osc => match ch {
                '\x07' | '\u{009c}' => state = State::Normal,
                '\x1b' => state = State::OscEsc,
                '\n' => {
                    out.push('\n');
                    state = State::Normal;
                }
                _ => {}
            },
            State::OscEsc => match ch {
                '\\' => state = State::Normal,
                '\x1b' => state = State::OscEsc,
                '[' => state = State::Csi,
                ']' => state = State::Osc,
                '\n' | '\r' => {
                    out.push(ch);
                    state = State::Normal;
                }
                '\x30'..='\x7e' => state = State::Normal,
                _ if !ch.is_ascii() => {
                    out.push(ch);
                    state = State::Normal;
                }
                _ => state = State::Normal,
            },
            State::StringSeq => match ch {
                '\x07' | '\u{009c}' => state = State::Normal,
                '\x1b' => state = State::StringSeqEsc,
                '\n' => {
                    out.push('\n');
                    state = State::Normal;
                }
                _ => {}
            },
            State::StringSeqEsc => match ch {
                '\\' => state = State::Normal,
                '\x1b' => state = State::StringSeqEsc,
                '[' => state = State::Csi,
                ']' => state = State::Osc,
                '\n' | '\r' => {
                    out.push(ch);
                    state = State::Normal;
                }
                '\x30'..='\x7e' => state = State::Normal,
                _ if !ch.is_ascii() => {
                    out.push(ch);
                    state = State::Normal;
                }
                _ => state = State::Normal,
            },
        }
    }

    out
}

/// Sanitize untrusted terminal metadata (pane titles, process names, session
/// names, or status previews) for safe single-line terminal display.
///
/// Strips all ANSI/VT escape sequences and replaces any remaining Unicode/ASCII
/// control characters (including `\x07`, `\x08`, `\r`, `\n`, `\t`, and C1 controls)
/// with spaces so malicious pane titles or argv[0] values cannot inject terminal escapes.
pub fn sanitize_terminal_text(input: &str) -> String {
    strip_ansi(input)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Deterministic health state of a tmux pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaneState {
    Active,
    Idle,
    WaitingApproval,
    Error,
    Exited,
}

impl PaneState {
    pub fn as_str(&self) -> &'static str {
        match self {
            PaneState::Active => "active",
            PaneState::Idle => "idle",
            PaneState::WaitingApproval => "waiting_approval",
            PaneState::Error => "error",
            PaneState::Exited => "exited",
        }
    }
}

impl fmt::Display for PaneState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata parsed from `tmux list-panes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneMetadata {
    pub session_name: String,
    pub window_index: u32,
    pub pane_index: u32,
    pub pane_id: String,
    pub target: String,
    pub title: String,
    pub current_command: String,
    pub current_path: String,
    pub pane_dead: bool,
    pub dead_status: Option<i32>,
    pub active: bool,
}

/// Classified health status for a single pane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaneStatus {
    pub target: String,
    pub pane_id: String,
    pub title: String,
    pub role: Option<AgentPreset>,
    pub current_command: String,
    pub current_path: String,
    pub pane_dead: bool,
    pub dead_status: Option<i32>,
    pub state: PaneState,
    pub reason: String,
    pub last_line: String,
}

/// Summary count of panes by [`PaneState`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateCounts {
    pub active: usize,
    pub idle: usize,
    pub waiting_approval: usize,
    pub error: usize,
    pub exited: usize,
}

impl StateCounts {
    pub fn increment(&mut self, state: PaneState) {
        match state {
            PaneState::Active => self.active += 1,
            PaneState::Idle => self.idle += 1,
            PaneState::WaitingApproval => self.waiting_approval += 1,
            PaneState::Error => self.error += 1,
            PaneState::Exited => self.exited += 1,
        }
    }
}

fn approval_regexes() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"(?i)(\[\s*(y/n|yes/no)\s*\]|\(\s*(y/n|yes/no)\s*\))",
            r"(?i)\ballow\s+(tool|command|action|edit|write|bash|execution|once|always|this)\b",
            r"(?i)\b(waiting\s+for|requires|needs)\s+approval\b",
            r"(?i)\b(approve|confirm)\s*(\?|\(|\[|:|this\b|action\b|tool\b|command\b|edit\b|execution\b|once\b|always\b)",
            r"(?i)^\s*([>▸•\-*]|\[\d+\]|\d+[.)])\s*approve\b",
            r"(?i)\b(do\s+you\s+want\s+to\s+(proceed|continue|run|allow)|proceed\?\s*$|permission\s+required|grant\s+permission)",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid static approval regex"))
        .collect()
    })
}

fn error_regexes() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        [
            r"thread '[^']*' panicked at",
            r"\bpanicked at\b",
            r"(?i)^\s*fatal:",
            r"\bFATAL\b",
            r"(?i)\b(segmentation fault|SIGSEGV|SIGKILL|SIGABRT|OOMKilled|out of memory)\b",
            r"Traceback \(most recent call last\):",
            r"\b(UnhandledPromiseRejection|Uncaught\s+(Error|TypeError|ReferenceError|SyntaxError))\b",
            r"^\s*(SyntaxError|RuntimeError|ModuleNotFoundError|APIError|RateLimitError|AuthenticationError):",
            r"^\s*error\[E\d+\]:",
            r"^\s*Error:\s+\S+",
            r"(?i)\b(401 Unauthorized|403 Forbidden|command not found|Permission denied)\b",
            r"(?i)\b(exited with (code|status) [1-9]\d*|exit status [1-9]\d*)\b",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid static error regex"))
        .collect()
    })
}

fn passing_test_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*test\s+\S+\s+\.\.\.\s+ok\s*$").expect("valid static regex"))
}

fn shell_prompt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\([^)]+\)\s*)?([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+[: ][^\r\n]{0,80}|~?/[a-zA-Z0-9._/~-]{0,80}|[a-zA-Z0-9._-]{0,32})?\s*[$%#❯➜]\s*$")
            .expect("valid static shell prompt regex")
    })
}

fn agent_idle_prompt_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^((claude|codex|agy|antigravity|gemini|aider|cursor)\s*[>❯›]|[>❯›]{1,3}|waiting for (user )?input|type a message|how can i help)\s*$")
            .expect("valid static agent idle prompt regex")
    })
}

/// Return true if `cmd` is a common interactive shell process name.
pub fn is_shell_command(cmd: &str) -> bool {
    let base = cmd
        .trim()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim_start_matches('-')
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "sh" | "bash" | "zsh" | "fish" | "dash" | "ash" | "tcsh" | "csh" | "ksh" | "nu" | "pwsh"
    )
}

/// Deterministically classify a pane into [`PaneState`] with a concise reason string.
///
/// Precedence order:
/// 1. `Exited` (`pane_dead == true` or explicit `"Pane is dead"` banner)
/// 2. `WaitingApproval` (approval prompt patterns in the last 6 non-empty lines)
/// 3. `Error` (fatal error / panic / traceback patterns in the last 6 non-empty lines)
/// 4. `Idle` (interactive shell at prompt or empty shell, or agent waiting at idle prompt)
/// 5. `Active` (running process with active output)
pub fn classify_pane_state(
    pane_dead: bool,
    current_command: &str,
    raw_tail: &str,
) -> (PaneState, String) {
    if pane_dead {
        return (
            PaneState::Exited,
            "pane process exited (pane_dead=1)".to_string(),
        );
    }

    let cleaned = strip_ansi(raw_tail);
    let non_empty: Vec<&str> = cleaned
        .lines()
        .map(|l| l.trim_end_matches('\r').trim_end())
        .filter(|l| !l.trim().is_empty())
        .collect();

    if let Some(last) = non_empty.last() {
        if last.trim_start().starts_with("Pane is dead") {
            return (
                PaneState::Exited,
                "pane tail reports dead process".to_string(),
            );
        }
    }

    let recent_start = non_empty.len().saturating_sub(6);
    let recent = &non_empty[recent_start..];

    // 2. WaitingApproval takes priority over earlier log lines so blocked agents surface immediately.
    for line in recent.iter().rev() {
        for re in approval_regexes() {
            if re.is_match(line) {
                return (
                    PaneState::WaitingApproval,
                    format!("approval prompt detected: {}", truncate_preview(line, 72)),
                );
            }
        }
    }

    // 3. Fatal error patterns in the recent tail.
    for line in recent.iter().rev() {
        if passing_test_line_re().is_match(line) {
            continue;
        }
        for re in error_regexes() {
            if re.is_match(line) {
                return (
                    PaneState::Error,
                    format!("fatal error detected: {}", truncate_preview(line, 72)),
                );
            }
        }
    }

    // 4. Idle detection (shell prompt, empty shell, or interactive agent prompt).
    let safe_cmd = sanitize_terminal_text(current_command);
    let safe_cmd = safe_cmd.trim();
    let is_shell = is_shell_command(safe_cmd);
    match non_empty.last() {
        None => {
            if is_shell {
                return (
                    PaneState::Idle,
                    format!("idle shell '{safe_cmd}' with empty output"),
                );
            }
            return (
                PaneState::Active,
                format!("running '{safe_cmd}' (no output yet)"),
            );
        }
        Some(last_line) => {
            let trimmed = last_line.trim();
            if is_shell && shell_prompt_re().is_match(trimmed) {
                return (
                    PaneState::Idle,
                    format!("shell '{safe_cmd}' waiting at prompt"),
                );
            }
            if agent_idle_prompt_re().is_match(trimmed) {
                return (
                    PaneState::Idle,
                    format!("'{safe_cmd}' waiting at idle prompt"),
                );
            }
        }
    }

    // 5. Default alive pane with ongoing work.
    if safe_cmd.is_empty() {
        (PaneState::Active, "pane active".to_string())
    } else {
        (PaneState::Active, format!("running '{safe_cmd}'"))
    }
}

/// Extract the last non-empty sanitized line from `raw_tail` (capped to `max_chars` Unicode chars).
pub fn last_sanitized_line(raw_tail: &str, max_chars: usize) -> String {
    let cleaned = strip_ansi(raw_tail);
    let last = cleaned
        .lines()
        .map(|l| l.trim_end_matches('\r').trim())
        .rfind(|l| !l.is_empty())
        .unwrap_or("");
    truncate_preview(last, max_chars)
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    let clean = sanitize_terminal_text(s);
    let trimmed = clean.trim();
    let mut chars = trimmed.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_ansi_handles_csi_osc_single_char_and_multibyte_utf8() {
        // Basic CSI colors with emoji & CJK
        let s = "\x1b[31;1mError 🚨\x1b[0m 日本語 \x1b[2Kdone";
        assert_eq!(strip_ansi(s), "Error 🚨 日本語 done");

        // OSC window title (BEL terminated) + OSC 8 hyperlink (ST terminated)
        let osc = "\x1b]0;🔥 Swarm Title\x07before \x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\ after";
        assert_eq!(strip_ansi(osc), "before link after");

        // Single-char ESC & charset designation sequences
        let esc = "\x1b(B\x1b7hello\x1b8\x1b= world\x1b>";
        assert_eq!(strip_ansi(esc), "hello world");

        // Malformed / truncated escape sequences adjacent to multi-byte UTF-8 must never panic
        assert_eq!(strip_ansi("\x1b[31"), "");
        assert_eq!(strip_ansi("\x1b[🚀ok"), "🚀ok");
        assert_eq!(strip_ansi("\x1b🌍"), "🌍");
        assert_eq!(
            strip_ansi("\x1b]0;unterminated title\nnext line"),
            "\nnext line"
        );
        assert_eq!(strip_ansi("\u{009b}32mgreen\u{009b}0m"), "green");
    }

    #[test]
    fn classify_all_five_pane_states_deterministically() {
        // 1. Exited
        let (st, _) = classify_pane_state(true, "zsh", "completed");
        assert_eq!(st, PaneState::Exited);

        // 2. WaitingApproval
        let (st, _) = classify_pane_state(
            false,
            "claude",
            "\x1b[33mAllow tool?\x1b[0m bash: cargo test\nProceed [y/N]",
        );
        assert_eq!(st, PaneState::WaitingApproval);

        let (st, _) = classify_pane_state(false, "codex", "Approve this edit to src/lib.rs?");
        assert_eq!(st, PaneState::WaitingApproval);

        // 3. Error
        let (st, _) = classify_pane_state(
            false,
            "cargo",
            "thread 'main' panicked at src/main.rs:42:9:\nindex out of bounds",
        );
        assert_eq!(st, PaneState::Error);

        let (st, _) = classify_pane_state(false, "claude", "Error: 401 Unauthorized");
        assert_eq!(st, PaneState::Error);

        // 4. Idle (shell prompt and agent prompt)
        let (st, _) = classify_pane_state(false, "zsh", "All tests passed\ndev@box:~/repo$ ");
        assert_eq!(st, PaneState::Idle);

        let (st, _) = classify_pane_state(false, "claude", "Finished refactoring.\n❯ ");
        assert_eq!(st, PaneState::Idle);

        // 5. Active
        let (st, _) = classify_pane_state(
            false,
            "codex",
            "Compiling agentmux v1.0.0\nRunning integration suite...",
        );
        assert_eq!(st, PaneState::Active);

        // Passing test name containing "approve" or "error" must not trigger false positive
        let (st, _) = classify_pane_state(
            false,
            "cargo",
            "test auth::test_approve_error_handling ... ok\nrunning 12 more tests...",
        );
        assert_eq!(st, PaneState::Active);
    }
}
