//! `agentkit mcp-config` — Copy-paste-ready MCP server configuration generator
//! emitting valid JSON (Claude, Antigravity, Gemini, Cursor) or TOML (Codex)
//! wiring `agentpost mcp`, `agentmem mcp`, and read-only `agentmux mcp`.

use serde_json::{Map, Value, json};
use std::fmt::Write as _;

/// Supported coding agent MCP config targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpAgent {
    Claude,
    Codex,
    Antigravity,
    Gemini,
    Cursor,
}

impl McpAgent {
    pub fn all() -> &'static [Self] {
        &[
            Self::Claude,
            Self::Codex,
            Self::Antigravity,
            Self::Gemini,
            Self::Cursor,
        ]
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Gemini => "gemini",
            Self::Cursor => "cursor",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" | "codex-cli" => Ok(Self::Codex),
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "gemini" | "gemini-cli" => Ok(Self::Gemini),
            "cursor" => Ok(Self::Cursor),
            other => Err(format!(
                "unsupported agent '{other}'; expected one of: claude, codex, antigravity, gemini, cursor"
            )),
        }
    }
}

/// Supported AgentKit MCP server tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum McpTool {
    Post,
    Mem,
    Mux,
}

impl McpTool {
    #[must_use]
    pub fn server_name(&self) -> &'static str {
        match self {
            Self::Post => "agentpost",
            Self::Mem => "agentmem",
            Self::Mux => "agentmux",
        }
    }

    #[must_use]
    pub fn command(&self) -> &'static str {
        self.server_name()
    }

    /// CLI arguments for launching the MCP server.
    ///
    /// Note: `agentmux mcp` is intentionally read-only by default (no `--allow-send` / `--allow-spawn`).
    #[must_use]
    pub fn args(&self) -> &'static [&'static str] {
        &["mcp"]
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "post" | "agentpost" => Ok(Self::Post),
            "mem" | "agentmem" => Ok(Self::Mem),
            "mux" | "agentmux" => Ok(Self::Mux),
            other => Err(format!(
                "unknown MCP tool '{other}'; expected comma-separated subset of: post, mem, mux"
            )),
        }
    }
}

/// Parse a comma-separated `--tools` list (e.g. `"post,mem,mux"`), deduplicating while preserving order.
pub fn parse_tools_csv(raw: &str) -> Result<Vec<McpTool>, String> {
    let mut tools = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tool = McpTool::parse(trimmed)?;
        if !tools.contains(&tool) {
            tools.push(tool);
        }
    }
    if tools.is_empty() {
        return Err("at least one MCP tool must be selected (post, mem, mux)".to_string());
    }
    Ok(tools)
}

/// Render copy-paste-ready MCP server configuration for `agent` and `tools`.
///
/// Emits pretty-printed JSON for Claude, Antigravity, Gemini, and Cursor,
/// and TOML (`~/.codex/config.toml` format) for Codex.
pub fn generate_mcp_config(agent: McpAgent, tools: &[McpTool]) -> Result<String, String> {
    if tools.is_empty() {
        return Err("at least one MCP tool must be selected".to_string());
    }

    match agent {
        McpAgent::Codex => Ok(render_codex_toml(tools)),
        McpAgent::Claude => render_json_config(tools, true),
        McpAgent::Antigravity | McpAgent::Gemini | McpAgent::Cursor => {
            render_json_config(tools, false)
        }
    }
}

fn render_json_config(tools: &[McpTool], include_stdio_type: bool) -> Result<String, String> {
    let mut servers = Map::new();
    for &tool in tools {
        let mut entry = Map::new();
        if include_stdio_type {
            entry.insert("type".to_string(), json!("stdio"));
        }
        entry.insert("command".to_string(), json!(tool.command()));
        entry.insert("args".to_string(), json!(tool.args()));
        servers.insert(tool.server_name().to_string(), Value::Object(entry));
    }

    let mut root = Map::new();
    root.insert("mcpServers".to_string(), Value::Object(servers));

    serde_json::to_string_pretty(&Value::Object(root))
        .map(|s| format!("{s}\n"))
        .map_err(|e| format!("failed to serialize MCP JSON config: {e}"))
}

fn render_codex_toml(tools: &[McpTool]) -> String {
    let mut out = String::new();
    out.push_str("# AgentKit MCP servers for Codex CLI (~/.codex/config.toml)\n");
    out.push_str("# Note: agentmux runs in read-only MCP mode by default.\n");

    for &tool in tools {
        let key = format_toml_key(tool.server_name());
        let cmd = escape_toml_basic_string(tool.command());
        let args: Vec<String> = tool
            .args()
            .iter()
            .map(|a| format!("\"{}\"", escape_toml_basic_string(a)))
            .collect();

        let _ = writeln!(out, "\n[mcp_servers.{key}]");
        let _ = writeln!(out, "command = \"{cmd}\"");
        let _ = writeln!(out, "args = [{}]", args.join(", "));
    }

    out
}

/// Escape a string according to TOML v1.0.0 basic string rules (`"..."`).
#[must_use]
pub fn escape_toml_basic_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) <= 0x1F || (c as u32) == 0x7F => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Format a TOML key as a bare key if valid (`[A-Za-z0-9_-]+`), otherwise a quoted basic string.
#[must_use]
pub fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key.to_string()
    } else {
        format!("\"{}\"", escape_toml_basic_string(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_json_for_claude_antigravity_gemini_and_cursor() {
        let tools = parse_tools_csv("post,mem,mux").unwrap();
        for agent in [
            McpAgent::Claude,
            McpAgent::Antigravity,
            McpAgent::Gemini,
            McpAgent::Cursor,
        ] {
            let rendered = generate_mcp_config(agent, &tools).expect("render json");
            let parsed: Value = serde_json::from_str(&rendered)
                .unwrap_or_else(|e| panic!("invalid JSON for {}: {e}\n{rendered}", agent.as_str()));

            let servers = parsed["mcpServers"].as_object().expect("mcpServers object");
            assert_eq!(servers.len(), 3);
            assert_eq!(servers["agentpost"]["command"], "agentpost");
            assert_eq!(servers["agentpost"]["args"], json!(["mcp"]));
            assert_eq!(servers["agentmem"]["command"], "agentmem");
            assert_eq!(servers["agentmem"]["args"], json!(["mcp"]));
            assert_eq!(servers["agentmux"]["command"], "agentmux");
            // agentmux must remain read-only (no --allow-send / --allow-spawn)
            assert_eq!(servers["agentmux"]["args"], json!(["mcp"]));

            if agent == McpAgent::Claude {
                assert_eq!(servers["agentpost"]["type"], "stdio");
            }
        }
    }

    #[test]
    fn generates_valid_toml_for_codex_and_escapes_special_chars() {
        let tools = parse_tools_csv("post,mem,mux").unwrap();
        let toml_text = generate_mcp_config(McpAgent::Codex, &tools).expect("render toml");
        assert!(toml_text.contains("[mcp_servers.agentpost]"));
        assert!(toml_text.contains("[mcp_servers.agentmem]"));
        assert!(toml_text.contains("[mcp_servers.agentmux]"));
        assert!(toml_text.contains("command = \"agentpost\""));
        assert!(toml_text.contains("args = [\"mcp\"]"));
        assert!(!toml_text.contains("--allow-send"));
        assert!(!toml_text.contains("--allow-spawn"));

        // Verify TOML escaping covers quotes, backslashes, controls, and non-bare keys.
        assert_eq!(
            escape_toml_basic_string("a\"b\\c\n\t\r\x00\x1f"),
            "a\\\"b\\\\c\\n\\t\\r\\u0000\\u001F"
        );
        assert_eq!(format_toml_key("agentpost"), "agentpost");
        assert_eq!(
            format_toml_key("my.server \"x\""),
            "\"my.server \\\"x\\\"\""
        );
    }

    #[test]
    fn tools_csv_deduplicates_subsets_and_rejects_invalid_names() {
        let subset = parse_tools_csv("mem,post,mem").unwrap();
        assert_eq!(subset, vec![McpTool::Mem, McpTool::Post]);
        assert!(parse_tools_csv("").is_err());
        assert!(parse_tools_csv("post,unknown").is_err());
    }
}
