//! Supported AI coding agent definitions, config locations, session paths, and skill dirs.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    ClaudeCode,
    Codex,
    Antigravity,
    GeminiCli,
    Cursor,
    Copilot,
}

impl AgentKind {
    pub fn all() -> &'static [AgentKind] {
        &[
            AgentKind::ClaudeCode,
            AgentKind::Codex,
            AgentKind::Antigravity,
            AgentKind::GeminiCli,
            AgentKind::Cursor,
            AgentKind::Copilot,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            AgentKind::ClaudeCode => "claude",
            AgentKind::Codex => "codex",
            AgentKind::Antigravity => "antigravity",
            AgentKind::GeminiCli => "gemini",
            AgentKind::Cursor => "cursor",
            AgentKind::Copilot => "copilot",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(AgentKind::ClaudeCode),
            "codex" | "codex-cli" => Some(AgentKind::Codex),
            "antigravity" | "agy" => Some(AgentKind::Antigravity),
            "gemini" | "gemini-cli" => Some(AgentKind::GeminiCli),
            "cursor" => Some(AgentKind::Cursor),
            "copilot" | "github-copilot" => Some(AgentKind::Copilot),
            _ => None,
        }
    }

    /// Standard local transcript/session directories for each agent provider.
    pub fn default_session_dirs(&self, home: &Path) -> Vec<PathBuf> {
        match self {
            AgentKind::ClaudeCode => vec![home.join(".claude").join("projects")],
            AgentKind::Codex => vec![home.join(".codex").join("sessions")],
            AgentKind::Antigravity => {
                vec![home.join(".gemini").join("antigravity-cli").join("brain")]
            }
            AgentKind::GeminiCli => vec![home.join(".gemini").join("tmp")],
            AgentKind::Cursor => vec![
                home.join(".cursor").join("chats"),
                home.join(".cursor").join("projects"),
            ],
            AgentKind::Copilot => vec![home.join(".copilot").join("sessions")],
        }
    }

    /// Standard SKILL.md discovery roots across home & workspace.
    pub fn default_skill_dirs(home: &Path, cwd: &Path) -> Vec<PathBuf> {
        vec![
            cwd.join(".agents").join("skills"),
            cwd.join(".claude").join("skills"),
            cwd.join(".codex").join("skills"),
            home.join(".claude").join("skills"),
            home.join(".codex").join("skills"),
            home.join(".gemini").join("config").join("skills"),
        ]
    }
}

const AGENT_ENV_MARKERS: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_THREAD_ID",
    "CODEX_SANDBOX",
    "GEMINI_CLI",
    "ANTIGRAVITY_CLI",
    "CURSOR_AGENT",
    "COPILOT_AGENT",
    "CI",
];

pub fn detect_agent_env() -> Option<&'static str> {
    for &var in AGENT_ENV_MARKERS {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() && val != "0" && !val.eq_ignore_ascii_case("false") {
                return Some(var);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_default_session_dirs_include_chats_and_projects() {
        let home = Path::new("/Users/example");
        let dirs = AgentKind::Cursor.default_session_dirs(home);
        assert!(dirs.contains(&home.join(".cursor").join("chats")));
        assert!(dirs.contains(&home.join(".cursor").join("projects")));
    }
}
