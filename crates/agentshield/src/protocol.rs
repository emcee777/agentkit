//! Universal multi-agent PreToolUse / BeforeTool hook protocol adapter.
//!
//! Auto-detects and speaks the EXACT native JSON contract for:
//! - Claude Code (`PreToolUse` -> `hookSpecificOutput`)
//! - Codex CLI (`turn_id` -> strict 3-field `hookSpecificOutput`, exit 0, zero unknown fields)
//! - Antigravity CLI / IDE (`toolCall` + camelCase protojson -> `{"decision": ..., "reason": ...}`)
//! - Gemini CLI (`BeforeTool` -> `{"decision": ..., "reason": ..., "systemMessage": ...}`)
//! - Cursor (`beforeShellExecution` -> snake_case `{"permission": ..., "user_message": ..., "agent_message": ...}`)
//! - GitHub Copilot CLI / VS Code (`toolName` + `toolArgs` -> `{"permissionDecision": ..., "permissionDecisionReason": ...}`)
//! - Generic fallback (exit 2 + stderr)

use crate::types::{Decision, EvalReport};
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentProtocol {
    ClaudeCode,
    Codex,
    Antigravity,
    GeminiCli,
    Cursor,
    Copilot,
    Generic,
}

impl AgentProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentProtocol::ClaudeCode => "claude-code",
            AgentProtocol::Codex => "codex",
            AgentProtocol::Antigravity => "antigravity",
            AgentProtocol::GeminiCli => "gemini-cli",
            AgentProtocol::Cursor => "cursor",
            AgentProtocol::Copilot => "copilot",
            AgentProtocol::Generic => "generic",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ToolAction {
    Shell {
        tool_name: String,
        command: String,
    },
    FileWrite {
        tool_name: String,
        path: String,
        content: Option<String>,
    },
    Ignored {
        tool_name: String,
    },
}

#[derive(Debug, Clone)]
pub struct HookRequest {
    pub protocol: AgentProtocol,
    pub action: ToolAction,
    pub cwd: Option<PathBuf>,
    pub session_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HookResponse {
    pub stdout_json: Option<String>,
    pub stderr_text: Option<String>,
    pub exit_code: i32,
}

/// Parse an incoming hook stdin JSON envelope and auto-detect the agent protocol.
pub fn parse_hook_stdin(raw: &str) -> Result<HookRequest, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("invalid hook JSON: {e}"))?;
    let Some(obj) = v.as_object() else {
        return Err("hook JSON root must be an object".to_string());
    };

    let cwd = obj
        .get("cwd")
        .or_else(|| obj.get("workingDirectory"))
        .and_then(|x| x.as_str())
        .map(PathBuf::from);

    let session_id = obj
        .get("session_id")
        .or_else(|| obj.get("conversationId"))
        .or_else(|| obj.get("sessionId"))
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());

    // 1. Antigravity CLI / IDE (`toolCall` camelCase protojson envelope)
    if let Some(tc) = obj.get("toolCall").and_then(|x| x.as_object()) {
        let name = tc
            .get("name")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let args = tc.get("args").and_then(|x| x.as_object());
        let action = classify_tool_from_map(&name, args);
        return Ok(HookRequest {
            protocol: AgentProtocol::Antigravity,
            action,
            cwd,
            session_id,
        });
    }

    // 2. GitHub Copilot CLI / VS Code (`toolName` + `toolArgs`)
    if obj.contains_key("toolName") {
        let name = obj
            .get("toolName")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let args_val = obj.get("toolArgs");
        let action = match args_val {
            Some(Value::String(s)) => {
                if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                    classify_tool_from_map(&name, parsed.as_object())
                } else if is_shell_tool_name(&name) {
                    ToolAction::Shell {
                        tool_name: name,
                        command: s.clone(),
                    }
                } else {
                    ToolAction::Ignored { tool_name: name }
                }
            }
            Some(Value::Object(map)) => classify_tool_from_map(&name, Some(map)),
            _ => ToolAction::Ignored { tool_name: name },
        };
        return Ok(HookRequest {
            protocol: AgentProtocol::Copilot,
            action,
            cwd,
            session_id,
        });
    }

    // 3. Cursor (`beforeShellExecution` -> top-level `command` without `tool_name`)
    if obj.contains_key("command") && !obj.contains_key("tool_name") {
        let command = obj
            .get("command")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        return Ok(HookRequest {
            protocol: AgentProtocol::Cursor,
            action: ToolAction::Shell {
                tool_name: "beforeShellExecution".to_string(),
                command,
            },
            cwd,
            session_id,
        });
    }

    // 4. Gemini CLI (`hook_event_name == "BeforeTool"` or `run_shell_command`)
    let event_name = obj
        .get("hook_event_name")
        .or_else(|| obj.get("hookEventName"))
        .and_then(|x| x.as_str())
        .unwrap_or("");
    let tool_name = obj
        .get("tool_name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let tool_input = obj.get("tool_input").and_then(|x| x.as_object());

    if event_name == "BeforeTool" || tool_name == "run_shell_command" {
        return Ok(HookRequest {
            protocol: AgentProtocol::GeminiCli,
            action: classify_tool_from_map(&tool_name, tool_input),
            cwd,
            session_id,
        });
    }

    // 5. Codex CLI (Claude-shaped payload with non-empty `turn_id` on any tool)
    let has_turn_id = obj
        .get("turn_id")
        .and_then(|x| x.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let action = classify_tool_from_map(&tool_name, tool_input);

    if has_turn_id {
        return Ok(HookRequest {
            protocol: AgentProtocol::Codex,
            action,
            cwd,
            session_id,
        });
    }

    // 6. Claude Code (or compatible PreToolUse harness)
    if obj.contains_key("tool_name") {
        return Ok(HookRequest {
            protocol: AgentProtocol::ClaudeCode,
            action,
            cwd,
            session_id,
        });
    }

    Ok(HookRequest {
        protocol: AgentProtocol::Generic,
        action: ToolAction::Ignored {
            tool_name: String::new(),
        },
        cwd,
        session_id,
    })
}

fn is_shell_tool_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "bash"
            | "shell"
            | "run_command"
            | "run_shell_command"
            | "execute"
            | "exec"
            | "terminal"
            | "launch-process"
            | "command"
            | "local_shell"
    )
}

fn is_file_write_tool_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "write"
            | "edit"
            | "multiedit"
            | "write_file"
            | "edit_file"
            | "write_to_file"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "create_file"
            | "str_replace_editor"
    )
}

fn classify_tool_from_map(name: &str, args: Option<&serde_json::Map<String, Value>>) -> ToolAction {
    let Some(map) = args else {
        return ToolAction::Ignored {
            tool_name: name.to_string(),
        };
    };

    if is_shell_tool_name(name) {
        let cmd_val = map
            .get("command")
            .or_else(|| map.get("CommandLine"))
            .or_else(|| map.get("cmd"))
            .or_else(|| map.get("script"));
        match cmd_val {
            Some(Value::String(cmd)) => {
                return ToolAction::Shell {
                    tool_name: name.to_string(),
                    command: cmd.clone(),
                };
            }
            Some(Value::Array(items)) => {
                // Handle array-form commands like `["rm", "-rf", "/"]` cleanly!
                let joined = items
                    .iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| {
                        if s.contains([' ', '\t', '"', '\'']) {
                            format!("'{}'", s.replace('\'', "'\\''"))
                        } else {
                            s.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                if !joined.is_empty() {
                    return ToolAction::Shell {
                        tool_name: name.to_string(),
                        command: joined,
                    };
                }
            }
            _ => {}
        }
    }

    if is_file_write_tool_name(name) {
        if let Some(path) = map
            .get("file_path")
            .or_else(|| map.get("Path"))
            .or_else(|| map.get("path"))
            .or_else(|| map.get("TargetFile"))
            .and_then(|x| x.as_str())
        {
            let mut parts: Vec<String> = Vec::new();
            for key in [
                "content",
                "Content",
                "CodeContent",
                "new_string",
                "Replacement",
                "ReplacementContent",
            ] {
                if let Some(s) = map.get(key).and_then(|x| x.as_str()) {
                    parts.push(s.to_string());
                }
            }
            // Extract MultiEdit (`edits[].new_string`) and Antigravity (`Edits[].Replacement`, `ReplacementChunks[].ReplacementContent`)
            for arr_key in ["edits", "Edits", "ReplacementChunks"] {
                if let Some(arr) = map.get(arr_key).and_then(|x| x.as_array()) {
                    for item in arr {
                        if let Some(obj) = item.as_object() {
                            for field in
                                ["new_string", "Replacement", "ReplacementContent", "content"]
                            {
                                if let Some(s) = obj.get(field).and_then(|x| x.as_str()) {
                                    parts.push(s.to_string());
                                }
                            }
                        }
                    }
                }
            }
            let content = if parts.is_empty() {
                None
            } else {
                Some(parts.join("\n"))
            };
            return ToolAction::FileWrite {
                tool_name: name.to_string(),
                path: path.to_string(),
                content,
            };
        }
    }

    ToolAction::Ignored {
        tool_name: name.to_string(),
    }
}

/// Format a concise, actionable agent-facing explanation + human terminal notice.
pub fn format_agent_reason(report: &EvalReport) -> String {
    let Some(pf) = &report.primary_finding else {
        return "Blocked by AgentShield safety policy.".to_string();
    };
    let mut msg = format!(
        "[AgentShield {} | {}] {}: {} Safer alternative: {}",
        pf.severity.as_str().to_uppercase(),
        pf.rule_id,
        pf.title,
        pf.reason,
        pf.suggestion
    );
    if let Some(code) = &report.approval_code {
        msg.push_str(&format!(
            " If intentional, ask the user (only a human in an interactive terminal may approve) to run: agentshield approve {code}"
        ));
    }
    msg
}

pub fn format_human_stderr(report: &EvalReport) -> String {
    let Some(pf) = &report.primary_finding else {
        return String::new();
    };
    let mut out = String::new();
    out.push_str("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");
    out.push_str(&format!(
        "  AGENTSHIELD {}  [{} | {}]\n",
        report.decision.as_str().to_uppercase(),
        pf.rule_id,
        pf.severity.as_str().to_uppercase()
    ));
    out.push_str("────────────────────────────────────────────────────────────\n");
    out.push_str(&format!("  Rule:       {}\n", pf.title));
    out.push_str(&format!("  Reason:     {}\n", pf.reason));
    out.push_str(&format!("  Matched:    {}\n", pf.matched_command));
    out.push_str(&format!("  Suggestion: {}\n", pf.suggestion));
    if let Some(code) = &report.approval_code {
        out.push_str(&format!(
            "  Approve:    agentshield approve {code}  (human interactive terminal only)\n"
        ));
    }
    out.push_str("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");
    out
}

/// Emit the exact protocol-compliant JSON response & exit code for each supported agent.
pub fn emit_response(protocol: AgentProtocol, report: &EvalReport) -> HookResponse {
    match report.decision {
        Decision::Allow => match protocol {
            AgentProtocol::Antigravity | AgentProtocol::GeminiCli => HookResponse {
                stdout_json: Some(json!({"decision": "allow"}).to_string()),
                stderr_text: None,
                exit_code: 0,
            },
            AgentProtocol::Cursor => HookResponse {
                stdout_json: Some(json!({"permission": "allow"}).to_string()),
                stderr_text: None,
                exit_code: 0,
            },
            AgentProtocol::Copilot => HookResponse {
                stdout_json: Some(json!({"permissionDecision": "allow"}).to_string()),
                stderr_text: None,
                exit_code: 0,
            },
            AgentProtocol::Codex | AgentProtocol::ClaudeCode | AgentProtocol::Generic => {
                // Silent exit 0 with empty stdout preserves minimal latency & zero noise
                HookResponse {
                    stdout_json: None,
                    stderr_text: None,
                    exit_code: 0,
                }
            }
        },
        Decision::Warn => {
            let msg = format_agent_reason(report);
            match protocol {
                AgentProtocol::ClaudeCode => HookResponse {
                    stdout_json: Some(
                        json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "additionalContext": msg
                            }
                        })
                        .to_string(),
                    ),
                    stderr_text: Some(format_human_stderr(report)),
                    exit_code: 0,
                },
                AgentProtocol::Antigravity | AgentProtocol::GeminiCli => HookResponse {
                    stdout_json: Some(json!({"decision": "allow", "reason": msg}).to_string()),
                    stderr_text: Some(format_human_stderr(report)),
                    exit_code: 0,
                },
                AgentProtocol::Cursor => HookResponse {
                    stdout_json: Some(
                        json!({
                            "permission": "allow",
                            "user_message": msg,
                            "agent_message": msg
                        })
                        .to_string(),
                    ),
                    stderr_text: Some(format_human_stderr(report)),
                    exit_code: 0,
                },
                AgentProtocol::Copilot => HookResponse {
                    stdout_json: Some(json!({"permissionDecision": "allow"}).to_string()),
                    stderr_text: Some(format_human_stderr(report)),
                    exit_code: 0,
                },
                AgentProtocol::Codex | AgentProtocol::Generic => HookResponse {
                    stdout_json: None,
                    stderr_text: Some(format_human_stderr(report)),
                    exit_code: 0,
                },
            }
        }
        Decision::Ask | Decision::Deny => {
            let decision_word = if report.decision == Decision::Ask {
                "ask"
            } else {
                "deny"
            };
            let reason = format_agent_reason(report);
            let stderr = Some(format_human_stderr(report));

            match protocol {
                // Codex CLI rejects unknown fields — emit ONLY the 3 documented fields, exit 0!
                AgentProtocol::Codex => HookResponse {
                    stdout_json: Some(
                        json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": decision_word,
                                "permissionDecisionReason": reason
                            }
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                AgentProtocol::ClaudeCode => HookResponse {
                    stdout_json: Some(
                        json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": decision_word,
                                "permissionDecisionReason": reason
                            }
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                // Antigravity CLI uses strict protojson camelCase: ONLY `decision` + `reason`!
                AgentProtocol::Antigravity => HookResponse {
                    stdout_json: Some(
                        json!({
                            "decision": decision_word,
                            "reason": reason
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                // Gemini CLI BeforeTool schema
                AgentProtocol::GeminiCli => HookResponse {
                    stdout_json: Some(
                        json!({
                            "decision": decision_word,
                            "reason": reason,
                            "systemMessage": format!("AgentShield blocked destructive command ({})", report.primary_finding.as_ref().map(|f| f.rule_id.as_str()).unwrap_or("policy"))
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                // Cursor beforeShellExecution snake_case schema
                AgentProtocol::Cursor => HookResponse {
                    stdout_json: Some(
                        json!({
                            "permission": decision_word,
                            "user_message": reason,
                            "agent_message": reason
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                // GitHub Copilot CLI / VS Code preToolUse schema
                AgentProtocol::Copilot => HookResponse {
                    stdout_json: Some(
                        json!({
                            "permissionDecision": decision_word,
                            "permissionDecisionReason": reason
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                AgentProtocol::Generic => HookResponse {
                    stdout_json: None,
                    stderr_text: stderr,
                    exit_code: 2,
                },
            }
        }
    }
}
