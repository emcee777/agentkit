//! Real-time spend circuit-breaker PreToolUse / BeforeTool hook.
//!
//! Auto-detects incoming hook stdin JSON from Claude Code, Codex CLI, Antigravity CLI,
//! Gemini CLI, Cursor, and GitHub Copilot, evaluates daily and session USD spend caps,
//! and emits strictly protocol-compliant allow/warn/deny JSON responses.

use crate::telemetry::SpendSnapshot;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;

/// Supported AI coding agent hook wire protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookProtocol {
    ClaudeCode,
    Codex,
    Antigravity,
    GeminiCli,
    Cursor,
    Copilot,
    Generic,
}

impl HookProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            HookProtocol::ClaudeCode => "claude-code",
            HookProtocol::Codex => "codex",
            HookProtocol::Antigravity => "antigravity",
            HookProtocol::GeminiCli => "gemini-cli",
            HookProtocol::Cursor => "cursor",
            HookProtocol::Copilot => "copilot",
            HookProtocol::Generic => "generic",
        }
    }
}

/// Parsed incoming hook request envelope.
#[derive(Debug, Clone)]
pub struct HookInput {
    pub protocol: HookProtocol,
    pub tool_name: Option<String>,
    pub session_id: Option<String>,
    pub cwd: Option<PathBuf>,
}

/// Spend circuit-breaker thresholds.
#[derive(Debug, Clone, Copy)]
pub struct GuardConfig {
    pub daily_cap_usd: Option<f64>,
    pub session_cap_usd: Option<f64>,
    pub warn_pct: f64,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            daily_cap_usd: None,
            session_cap_usd: None,
            warn_pct: 80.0,
        }
    }
}

impl GuardConfig {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(cap) = self.daily_cap_usd {
            if !cap.is_finite() || cap < 0.0 {
                return Err(format!(
                    "invalid --daily-cap ({cap}): must be finite and >= 0.0"
                ));
            }
        }
        if let Some(cap) = self.session_cap_usd {
            if !cap.is_finite() || cap < 0.0 {
                return Err(format!(
                    "invalid --session-cap ({cap}): must be finite and >= 0.0"
                ));
            }
        }
        if !self.warn_pct.is_finite() || !(0.0..=100.0).contains(&self.warn_pct) {
            return Err(format!(
                "invalid --warn-pct ({}): must be between 0 and 100",
                self.warn_pct
            ));
        }
        Ok(())
    }
}

/// Decision emitted by the spend circuit-breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardDecision {
    Allow,
    Warn,
    Deny,
}

impl GuardDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            GuardDecision::Allow => "allow",
            GuardDecision::Warn => "warn",
            GuardDecision::Deny => "deny",
        }
    }
}

/// Detail for a daily or session cap warning/breach.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapStatus {
    pub scope: String,
    pub spend_usd: f64,
    pub cap_usd: f64,
    pub pct_used: f64,
    pub exceeded: bool,
    pub warned: bool,
}

/// Full spend circuit-breaker evaluation result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardEvaluation {
    pub decision: GuardDecision,
    pub reason: String,
    pub today_utc: String,
    pub daily_spend_usd: f64,
    pub session_spend_usd: f64,
    pub session_id: Option<String>,
    pub checks: Vec<CapStatus>,
}

/// Protocol-compliant stdout/stderr/exit-code wire response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookResponse {
    pub stdout_json: Option<String>,
    pub stderr_text: Option<String>,
    pub exit_code: i32,
}

/// Parse hook stdin JSON and auto-detect the calling agent protocol.
pub fn parse_hook_stdin(raw: &str) -> Result<HookInput, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(HookInput {
            protocol: HookProtocol::Generic,
            tool_name: None,
            session_id: None,
            cwd: None,
        });
    }

    let v: Value = serde_json::from_str(trimmed).map_err(|e| format!("invalid hook JSON: {e}"))?;
    let Some(obj) = v.as_object() else {
        return Err("hook JSON root must be an object".to_string());
    };

    let cwd = obj
        .get("cwd")
        .or_else(|| obj.get("workingDirectory"))
        .or_else(|| obj.get("working_directory"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let session_id = [
        "session_id",
        "sessionId",
        "conversationId",
        "conversation_id",
        "thread_id",
        "threadId",
    ]
    .iter()
    .find_map(|k| obj.get(*k).and_then(Value::as_str))
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(str::to_string);

    // 1. Antigravity CLI / IDE (`toolCall` camelCase protojson envelope)
    if let Some(tc) = obj.get("toolCall").and_then(Value::as_object) {
        let tool_name = tc.get("name").and_then(Value::as_str).map(str::to_string);
        return Ok(HookInput {
            protocol: HookProtocol::Antigravity,
            tool_name,
            session_id,
            cwd,
        });
    }

    // 2. GitHub Copilot CLI / VS Code (`toolName` + `toolArgs`)
    if obj.contains_key("toolName") {
        let tool_name = obj
            .get("toolName")
            .and_then(Value::as_str)
            .map(str::to_string);
        return Ok(HookInput {
            protocol: HookProtocol::Copilot,
            tool_name,
            session_id,
            cwd,
        });
    }

    let event_name = obj
        .get("hook_event_name")
        .or_else(|| obj.get("hookEventName"))
        .and_then(Value::as_str)
        .unwrap_or("");

    // 3. Cursor (`beforeShellExecution` or top-level `command` without `tool_name`)
    if event_name == "beforeShellExecution"
        || (obj.contains_key("command") && !obj.contains_key("tool_name"))
    {
        return Ok(HookInput {
            protocol: HookProtocol::Cursor,
            tool_name: Some("beforeShellExecution".to_string()),
            session_id,
            cwd,
        });
    }

    let tool_name = obj
        .get("tool_name")
        .and_then(Value::as_str)
        .map(str::to_string);

    // 4. Gemini CLI (`BeforeTool` or `run_shell_command`)
    if event_name == "BeforeTool" || tool_name.as_deref() == Some("run_shell_command") {
        return Ok(HookInput {
            protocol: HookProtocol::GeminiCli,
            tool_name,
            session_id,
            cwd,
        });
    }

    // 5. Codex CLI (Claude-shaped hook payload with non-empty `turn_id`)
    let has_turn_id = obj
        .get("turn_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());

    if has_turn_id {
        return Ok(HookInput {
            protocol: HookProtocol::Codex,
            tool_name,
            session_id,
            cwd,
        });
    }

    // 6. Claude Code (`tool_name` or `PreToolUse`)
    if obj.contains_key("tool_name") || event_name == "PreToolUse" {
        return Ok(HookInput {
            protocol: HookProtocol::ClaudeCode,
            tool_name,
            session_id,
            cwd,
        });
    }

    Ok(HookInput {
        protocol: HookProtocol::Generic,
        tool_name,
        session_id,
        cwd,
    })
}

/// Evaluate current daily and session spend against operator caps.
pub fn evaluate_spend(snapshot: &SpendSnapshot, config: &GuardConfig) -> GuardEvaluation {
    let mut checks = Vec::new();
    let mut deny_parts = Vec::new();
    let mut warn_parts = Vec::new();

    if let Some(cap) = config.daily_cap_usd {
        let status = eval_single_cap("daily", snapshot.daily_spend_usd, cap, config.warn_pct);
        if status.exceeded {
            deny_parts.push(format!(
                "daily spend ${:.4} reached cap ${:.2} ({:.1}% on {} UTC)",
                status.spend_usd, status.cap_usd, status.pct_used, snapshot.today_utc
            ));
        } else if status.warned {
            warn_parts.push(format!(
                "daily spend ${:.4} / ${:.2} ({:.1}%, warn threshold {:.0}%)",
                status.spend_usd, status.cap_usd, status.pct_used, config.warn_pct
            ));
        }
        checks.push(status);
    }

    if let Some(cap) = config.session_cap_usd {
        let status = eval_single_cap("session", snapshot.session_spend_usd, cap, config.warn_pct);
        let sid_label = snapshot.session_id.as_deref().unwrap_or("current");
        if status.exceeded {
            deny_parts.push(format!(
                "session '{sid_label}' spend ${:.4} reached cap ${:.2} ({:.1}%)",
                status.spend_usd, status.cap_usd, status.pct_used
            ));
        } else if status.warned {
            warn_parts.push(format!(
                "session '{sid_label}' spend ${:.4} / ${:.2} ({:.1}%, warn threshold {:.0}%)",
                status.spend_usd, status.cap_usd, status.pct_used, config.warn_pct
            ));
        }
        checks.push(status);
    }

    let (decision, reason) = if !deny_parts.is_empty() {
        (
            GuardDecision::Deny,
            format!(
                "[AgentMeter SPEND CIRCUIT-BREAKER] Tool execution blocked: {}. Raise --daily-cap / --session-cap or start a new budget window to resume.",
                deny_parts.join("; ")
            ),
        )
    } else if !warn_parts.is_empty() {
        (
            GuardDecision::Warn,
            format!(
                "[AgentMeter BUDGET WARNING] Approaching spend limit: {}.",
                warn_parts.join("; ")
            ),
        )
    } else {
        (GuardDecision::Allow, "Within spend budget.".to_string())
    };

    GuardEvaluation {
        decision,
        reason,
        today_utc: snapshot.today_utc.clone(),
        daily_spend_usd: snapshot.daily_spend_usd,
        session_spend_usd: snapshot.session_spend_usd,
        session_id: snapshot.session_id.clone(),
        checks,
    }
}

fn eval_single_cap(scope: &str, spend_usd: f64, cap_usd: f64, warn_pct: f64) -> CapStatus {
    let exceeded = spend_usd >= cap_usd;
    let pct_used = if cap_usd <= 0.0 {
        if spend_usd > 0.0 || exceeded {
            100.0
        } else {
            0.0
        }
    } else {
        (spend_usd / cap_usd) * 100.0
    };
    let warned = !exceeded && warn_pct > 0.0 && pct_used >= warn_pct;
    CapStatus {
        scope: scope.to_string(),
        spend_usd,
        cap_usd,
        pct_used,
        exceeded,
        warned,
    }
}

fn format_human_stderr(eval: &GuardEvaluation) -> String {
    let mut out = String::new();
    out.push_str("------------------------------------------------------------\n");
    out.push_str(&format!(
        "  AGENTMETER {}  (UTC {})\n",
        eval.decision.as_str().to_uppercase(),
        eval.today_utc
    ));
    out.push_str(&format!("  Daily spend:   ${:.4}\n", eval.daily_spend_usd));
    if let Some(sid) = &eval.session_id {
        out.push_str(&format!(
            "  Session spend: ${:.4}  ({sid})\n",
            eval.session_spend_usd
        ));
    }
    out.push_str(&format!("  Detail:        {}\n", eval.reason));
    out.push_str("------------------------------------------------------------\n");
    out
}

/// Emit the exact protocol-compliant JSON response & exit code for each supported agent.
pub fn emit_guard_response(protocol: HookProtocol, eval: &GuardEvaluation) -> HookResponse {
    match eval.decision {
        GuardDecision::Allow => match protocol {
            HookProtocol::Antigravity | HookProtocol::GeminiCli => HookResponse {
                stdout_json: Some(json!({"decision": "allow"}).to_string()),
                stderr_text: None,
                exit_code: 0,
            },
            HookProtocol::Cursor => HookResponse {
                stdout_json: Some(json!({"permission": "allow"}).to_string()),
                stderr_text: None,
                exit_code: 0,
            },
            HookProtocol::Copilot => HookResponse {
                stdout_json: Some(json!({"permissionDecision": "allow"}).to_string()),
                stderr_text: None,
                exit_code: 0,
            },
            HookProtocol::Codex | HookProtocol::ClaudeCode | HookProtocol::Generic => {
                HookResponse {
                    stdout_json: None,
                    stderr_text: None,
                    exit_code: 0,
                }
            }
        },
        GuardDecision::Warn => {
            let stderr = Some(format_human_stderr(eval));
            match protocol {
                HookProtocol::ClaudeCode => HookResponse {
                    stdout_json: Some(
                        json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "additionalContext": eval.reason
                            }
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                HookProtocol::Antigravity | HookProtocol::GeminiCli => HookResponse {
                    stdout_json: Some(
                        json!({
                            "decision": "allow",
                            "reason": eval.reason
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                HookProtocol::Cursor => HookResponse {
                    stdout_json: Some(
                        json!({
                            "permission": "allow",
                            "user_message": eval.reason,
                            "agent_message": eval.reason
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                HookProtocol::Copilot => HookResponse {
                    stdout_json: Some(json!({"permissionDecision": "allow"}).to_string()),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                // Codex rejects non-schema fields like `additionalContext` on PreToolUse;
                // warn cleanly on stderr and leave stdout silent with exit 0.
                HookProtocol::Codex | HookProtocol::Generic => HookResponse {
                    stdout_json: None,
                    stderr_text: stderr,
                    exit_code: 0,
                },
            }
        }
        GuardDecision::Deny => {
            let stderr = Some(format_human_stderr(eval));
            match protocol {
                // Codex CLI rejects unknown fields — emit ONLY the 3 documented fields, exit 0!
                HookProtocol::Codex => HookResponse {
                    stdout_json: Some(
                        json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": "deny",
                                "permissionDecisionReason": eval.reason
                            }
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                HookProtocol::ClaudeCode => HookResponse {
                    stdout_json: Some(
                        json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": "deny",
                                "permissionDecisionReason": eval.reason
                            }
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                // Antigravity CLI uses strict protojson camelCase: ONLY `decision` + `reason`!
                HookProtocol::Antigravity => HookResponse {
                    stdout_json: Some(
                        json!({
                            "decision": "deny",
                            "reason": eval.reason
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                HookProtocol::GeminiCli => HookResponse {
                    stdout_json: Some(
                        json!({
                            "decision": "deny",
                            "reason": eval.reason,
                            "systemMessage": "AgentMeter spend circuit-breaker blocked tool execution"
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                HookProtocol::Cursor => HookResponse {
                    stdout_json: Some(
                        json!({
                            "permission": "deny",
                            "user_message": eval.reason,
                            "agent_message": eval.reason
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                HookProtocol::Copilot => HookResponse {
                    stdout_json: Some(
                        json!({
                            "permissionDecision": "deny",
                            "permissionDecisionReason": eval.reason
                        })
                        .to_string(),
                    ),
                    stderr_text: stderr,
                    exit_code: 0,
                },
                HookProtocol::Generic => HookResponse {
                    stdout_json: None,
                    stderr_text: stderr,
                    exit_code: 2,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pricing::TokenCounts;

    fn sample_snapshot(daily: f64, session: f64) -> SpendSnapshot {
        SpendSnapshot {
            today_utc: "2026-04-11".to_string(),
            daily_spend_usd: daily,
            daily_tokens: TokenCounts::default(),
            daily_records: 1,
            session_id: Some("sess-42".to_string()),
            session_spend_usd: session,
            session_tokens: TokenCounts::default(),
            session_records: 1,
            files_scanned: 1,
            parse_errors: 0,
        }
    }

    #[test]
    fn detects_all_six_agent_protocols() {
        let claude = parse_hook_stdin(
            r#"{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(claude.protocol, HookProtocol::ClaudeCode);
        assert_eq!(claude.session_id.as_deref(), Some("s1"));

        let codex = parse_hook_stdin(
            r#"{"session_id":"s2","turn_id":"turn-99","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(codex.protocol, HookProtocol::Codex);

        let agy = parse_hook_stdin(
            r#"{"conversationId":"conv-7","toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}"#,
        )
        .unwrap();
        assert_eq!(agy.protocol, HookProtocol::Antigravity);
        assert_eq!(agy.session_id.as_deref(), Some("conv-7"));

        let gemini = parse_hook_stdin(
            r#"{"hook_event_name":"BeforeTool","session_id":"g1","tool_name":"run_shell_command","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(gemini.protocol, HookProtocol::GeminiCli);

        let cursor = parse_hook_stdin(r#"{"command":"ls -la","cwd":"/tmp/repo"}"#).unwrap();
        assert_eq!(cursor.protocol, HookProtocol::Cursor);

        let copilot = parse_hook_stdin(
            r#"{"toolName":"bash","toolArgs":"{\"command\":\"ls\"}","sessionId":"cp-1"}"#,
        )
        .unwrap();
        assert_eq!(copilot.protocol, HookProtocol::Copilot);
        assert_eq!(copilot.session_id.as_deref(), Some("cp-1"));
    }

    #[test]
    fn emits_strict_codex_and_antigravity_deny_schemas() {
        let cfg = GuardConfig {
            daily_cap_usd: Some(10.0),
            session_cap_usd: Some(5.0),
            warn_pct: 80.0,
        };
        let eval = evaluate_spend(&sample_snapshot(12.50, 2.00), &cfg);
        assert_eq!(eval.decision, GuardDecision::Deny);

        // Codex strict 3-field hookSpecificOutput, exit 0
        let codex_resp = emit_guard_response(HookProtocol::Codex, &eval);
        assert_eq!(codex_resp.exit_code, 0);
        let v: Value = serde_json::from_str(codex_resp.stdout_json.as_deref().unwrap()).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 1);
        let hso = v["hookSpecificOutput"].as_object().unwrap();
        assert_eq!(hso.len(), 3);
        assert_eq!(hso["hookEventName"], "PreToolUse");
        assert_eq!(hso["permissionDecision"], "deny");
        assert!(
            hso["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("12.5000")
        );

        // Antigravity strict camelCase 2-field decision/reason, exit 0
        let agy_resp = emit_guard_response(HookProtocol::Antigravity, &eval);
        assert_eq!(agy_resp.exit_code, 0);
        let va: Value = serde_json::from_str(agy_resp.stdout_json.as_deref().unwrap()).unwrap();
        assert_eq!(va.as_object().unwrap().len(), 2);
        assert_eq!(va["decision"], "deny");
        assert!(
            va["reason"]
                .as_str()
                .unwrap()
                .contains("SPEND CIRCUIT-BREAKER")
        );
    }

    #[test]
    fn warn_and_allow_thresholds_behave_accurately() {
        let cfg = GuardConfig {
            daily_cap_usd: Some(10.0),
            session_cap_usd: Some(5.0),
            warn_pct: 80.0,
        };

        let ok = evaluate_spend(&sample_snapshot(3.0, 1.0), &cfg);
        assert_eq!(ok.decision, GuardDecision::Allow);

        let warn = evaluate_spend(&sample_snapshot(8.2, 1.0), &cfg);
        assert_eq!(warn.decision, GuardDecision::Warn);
        let claude_warn = emit_guard_response(HookProtocol::ClaudeCode, &warn);
        let vc: Value = serde_json::from_str(claude_warn.stdout_json.as_deref().unwrap()).unwrap();
        assert!(
            vc["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .unwrap()
                .contains("BUDGET WARNING")
        );

        // Codex must NOT emit additionalContext on warn
        let codex_warn = emit_guard_response(HookProtocol::Codex, &warn);
        assert!(codex_warn.stdout_json.is_none());
        assert!(codex_warn.stderr_text.is_some());
        assert_eq!(codex_warn.exit_code, 0);
    }

    #[test]
    fn validates_guard_config_and_generic_deny_exit_code_2() {
        assert!(
            GuardConfig {
                daily_cap_usd: Some(-1.0),
                session_cap_usd: None,
                warn_pct: 80.0,
            }
            .validate()
            .is_err()
        );

        assert!(
            GuardConfig {
                daily_cap_usd: Some(10.0),
                session_cap_usd: None,
                warn_pct: 120.0,
            }
            .validate()
            .is_err()
        );

        let cfg = GuardConfig {
            daily_cap_usd: Some(1.0),
            session_cap_usd: None,
            warn_pct: 80.0,
        };
        let eval = evaluate_spend(&sample_snapshot(2.5, 0.5), &cfg);
        let generic = emit_guard_response(HookProtocol::Generic, &eval);
        assert_eq!(generic.exit_code, 2);
        assert!(generic.stdout_json.is_none());
        assert!(generic.stderr_text.unwrap().contains("AGENTMETER DENY"));
    }
}
