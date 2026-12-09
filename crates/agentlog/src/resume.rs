//! Cross-agent session resume and lossless transcript conversion.
//!
//! Converts any [`NormalizedSession`] into a context-portable continuation format
//! targeting Markdown, Claude Code JSONL, Codex CLI JSONL, Antigravity CLI JSONL,
//! Gemini CLI JSON, or canonical `NormalizedSession` JSON.

use crate::parser::{NormalizedSession, Turn};
use agentkit_core::agents::AgentKind;
use agentkit_core::fs::write_atomic_mode;
use agentkit_core::time_hash::{now_rfc3339, short_sha256};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// Supported target output formats for `agentlog resume`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetFormat {
    Markdown,
    Claude,
    Codex,
    Antigravity,
    Gemini,
    Json,
}

impl TargetFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(Self::Markdown),
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" | "codex-cli" => Ok(Self::Codex),
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "gemini" | "gemini-cli" => Ok(Self::Gemini),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "unsupported target format '{other}'; expected one of: markdown, claude, codex, antigravity, gemini, json"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Gemini => "gemini",
            Self::Json => "json",
        }
    }

    pub fn default_extension(&self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Claude | Self::Codex | Self::Antigravity => "jsonl",
            Self::Gemini | Self::Json => "json",
        }
    }
}

/// Options controlling cross-agent session conversion.
#[derive(Debug, Clone, Copy)]
pub struct ResumeOptions {
    pub target: TargetFormat,
    /// Maximum number of most recent turns to include (`0` means include all turns).
    pub max_turns: usize,
}

impl Default for ResumeOptions {
    fn default() -> Self {
        Self {
            target: TargetFormat::Markdown,
            max_turns: 40,
        }
    }
}

/// Output produced by converting a session to a target format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeResult {
    pub session_id: String,
    pub source_provider: AgentKind,
    pub target_format: TargetFormat,
    pub total_turns: usize,
    pub included_turns: usize,
    pub content: String,
}

/// Convert a [`NormalizedSession`] into the requested target continuation format.
pub fn convert_session(
    session: &NormalizedSession,
    options: &ResumeOptions,
) -> Result<ResumeResult, String> {
    let total_turns = session.turns.len();
    let turns_slice = select_recent_turns(&session.turns, options.max_turns);
    let included_turns = turns_slice.len();

    let content = match options.target {
        TargetFormat::Markdown => render_markdown(session, turns_slice, total_turns),
        TargetFormat::Claude => render_claude_jsonl(session, turns_slice)?,
        TargetFormat::Codex => render_codex_jsonl(session, turns_slice)?,
        TargetFormat::Antigravity => render_antigravity_jsonl(session, turns_slice)?,
        TargetFormat::Gemini => render_gemini_json(session, turns_slice)?,
        TargetFormat::Json => render_canonical_json(session, turns_slice)?,
    };

    Ok(ResumeResult {
        session_id: session.id.clone(),
        source_provider: session.provider,
        target_format: options.target,
        total_turns,
        included_turns,
        content,
    })
}

/// Atomically write rendered resume output to `out_path`, refusing symlinks
/// on both the leaf file and any parent directory component.
pub fn write_resume_output(out_path: &Path, content: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write through symlink '{}'",
                out_path.display()
            ));
        }
        if meta.file_type().is_dir() {
            return Err(format!(
                "output path '{}' is a directory",
                out_path.display()
            ));
        }
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        check_no_symlink_ancestors(parent)?;
    }

    write_atomic_mode(out_path, content.as_bytes(), Some(0o600))
        .map_err(|e| format!("failed to write '{}': {e}", out_path.display()))
}

fn check_no_symlink_ancestors(parent: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => cur.push(".."),
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        if is_macos_system_root_symlink(&cur) {
                            continue;
                        }
                        return Err(format!(
                            "refusing to write through symlink parent directory '{}'",
                            cur.display()
                        ));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(format!(
                            "parent path component '{}' is not a directory",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_macos_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        if matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
            && let Ok(target) = fs::read_link(path)
        {
            return matches!(
                target.to_str(),
                Some("private/tmp" | "private/var" | "private/etc")
            );
        }
        false
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn select_recent_turns(turns: &[Turn], max_turns: usize) -> &[Turn] {
    if max_turns == 0 || turns.len() <= max_turns {
        turns
    } else {
        &turns[turns.len() - max_turns..]
    }
}

fn render_markdown(session: &NormalizedSession, turns: &[Turn], total_turns: usize) -> String {
    let mut out = String::new();
    let omitted = total_turns.saturating_sub(turns.len());

    let mut tools = BTreeSet::new();
    for t in turns {
        for tc in &t.tool_calls {
            tools.insert(tc.as_str());
        }
    }

    let _ = writeln!(out, "# Session Continuation Handoff");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "You are resuming a coding agent session originally started in **{}**.",
        session.provider.as_str()
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Session ID**: `{}`", session.id);
    let _ = writeln!(
        out,
        "- **Source Provider**: `{}`",
        session.provider.as_str()
    );
    let _ = writeln!(out, "- **Title**: {}", session.title);
    if let Some(cwd) = &session.cwd {
        let _ = writeln!(out, "- **Working Directory**: `{cwd}`");
    }
    if let Some(started) = &session.started_at {
        let _ = writeln!(out, "- **Started**: `{started}`");
    }
    if let Some(updated) = &session.updated_at {
        let _ = writeln!(out, "- **Last Updated**: `{updated}`");
    }
    if omitted > 0 {
        let _ = writeln!(
            out,
            "- **Turns Included**: {} of {} ({omitted} earlier turn(s) omitted)",
            turns.len(),
            total_turns
        );
    } else {
        let _ = writeln!(out, "- **Turns Included**: {}", turns.len());
    }
    if !tools.is_empty() {
        let tool_list: Vec<String> = tools.into_iter().map(|t| format!("`{t}`")).collect();
        let _ = writeln!(out, "- **Tools Observed**: {}", tool_list.join(", "));
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Conversation Transcript");

    for (idx, turn) in turns.iter().enumerate() {
        let role_label = display_role(&turn.role);
        let _ = writeln!(out);
        if let Some(ts) = &turn.timestamp {
            let _ = writeln!(out, "### {}. {role_label} (`{ts}`)", idx + 1);
        } else {
            let _ = writeln!(out, "### {}. {role_label}", idx + 1);
        }
        if !turn.tool_calls.is_empty() {
            let calls: Vec<String> = turn.tool_calls.iter().map(|c| format!("`{c}`")).collect();
            let _ = writeln!(out, "_Tool calls: {}_", calls.join(", "));
        }
        if !turn.text.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", turn.text);
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "---");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Continuation Instructions");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Review the transcript above, verify the current workspace state, and continue seamlessly from the final turn without repeating completed work."
    );

    out
}

fn render_claude_jsonl(session: &NormalizedSession, turns: &[Turn]) -> Result<String, String> {
    let mut lines = Vec::with_capacity(turns.len() + 1);

    let mut summary = json!({
        "type": "summary",
        "summary": session.title,
        "sessionId": session.id,
    });
    if let Some(cwd) = &session.cwd
        && let Some(obj) = summary.as_object_mut()
    {
        obj.insert("cwd".to_string(), Value::String(cwd.clone()));
    }
    lines.push(
        serde_json::to_string(&summary).map_err(|e| format!("failed to serialize summary: {e}"))?,
    );

    let fallback_ts = session.started_at.clone().unwrap_or_else(now_rfc3339);
    let mut prev_uuid: Option<String> = None;

    for (idx, turn) in turns.iter().enumerate() {
        let uuid = deterministic_turn_id(&session.id, idx);
        let ts = turn.timestamp.as_deref().unwrap_or(&fallback_ts);

        let (line_type, msg_role, content) = if turn.role == "tool" && turn.tool_calls.is_empty() {
            let block = json!([{
                "type": "tool_result",
                "tool_use_id": format!("toolu_{}_{idx}", short_sha256(session.id.as_bytes(), 8)),
                "content": turn.text,
            }]);
            ("user", "user", block)
        } else if turn.role == "tool" {
            let mut blocks = Vec::new();
            if !turn.text.is_empty() {
                blocks.push(json!({
                    "type": "tool_result",
                    "tool_use_id": format!("toolu_{}_{idx}", short_sha256(session.id.as_bytes(), 8)),
                    "content": turn.text,
                }));
            }
            for (tc_idx, tc_name) in turn.tool_calls.iter().enumerate() {
                blocks.push(json!({
                    "type": "tool_use",
                    "id": format!("toolu_{}_{idx}_{tc_idx}", short_sha256(session.id.as_bytes(), 8)),
                    "name": tc_name,
                    "input": {},
                }));
            }
            ("tool", "tool", Value::Array(blocks))
        } else {
            let role = match turn.role.as_str() {
                "user" | "assistant" | "system" => turn.role.as_str(),
                _ => "assistant",
            };
            let content = if role == "user" && turn.tool_calls.is_empty() {
                Value::String(turn.text.clone())
            } else {
                let mut blocks = Vec::new();
                if !turn.text.is_empty() {
                    blocks.push(json!({
                        "type": "text",
                        "text": turn.text,
                    }));
                }
                for (tc_idx, tc_name) in turn.tool_calls.iter().enumerate() {
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": format!("toolu_{}_{idx}_{tc_idx}", short_sha256(session.id.as_bytes(), 8)),
                        "name": tc_name,
                        "input": {},
                    }));
                }
                Value::Array(blocks)
            };
            (role, role, content)
        };

        let mut record = json!({
            "type": line_type,
            "uuid": uuid,
            "parentUuid": prev_uuid,
            "sessionId": session.id,
            "timestamp": ts,
            "message": {
                "role": msg_role,
                "content": content,
            }
        });
        if let Some(cwd) = &session.cwd
            && let Some(obj) = record.as_object_mut()
        {
            obj.insert("cwd".to_string(), Value::String(cwd.clone()));
        }

        lines.push(
            serde_json::to_string(&record)
                .map_err(|e| format!("failed to serialize Claude turn {idx}: {e}"))?,
        );
        prev_uuid = Some(uuid);
    }

    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

fn render_codex_jsonl(session: &NormalizedSession, turns: &[Turn]) -> Result<String, String> {
    let mut lines = Vec::with_capacity(turns.len() + 2);
    let fallback_ts = session.started_at.clone().unwrap_or_else(now_rfc3339);

    let mut meta_payload = json!({
        "id": session.id,
        "title": session.title,
        "timestamp": fallback_ts,
        "source_provider": session.provider.as_str(),
        "originator": "agentlog",
    });
    if let Some(cwd) = &session.cwd
        && let Some(obj) = meta_payload.as_object_mut()
    {
        obj.insert("cwd".to_string(), Value::String(cwd.clone()));
    }
    let meta = json!({
        "type": "session_meta",
        "timestamp": fallback_ts,
        "payload": meta_payload,
    });
    lines.push(
        serde_json::to_string(&meta)
            .map_err(|e| format!("failed to serialize session_meta: {e}"))?,
    );

    for (idx, turn) in turns.iter().enumerate() {
        let ts = turn.timestamp.as_deref().unwrap_or(&fallback_ts);

        if turn.role == "tool" && turn.tool_calls.is_empty() {
            let item = json!({
                "type": "response_item",
                "timestamp": ts,
                "payload": {
                    "type": "function_call_output",
                    "call_id": format!("call_{idx}"),
                    "output": turn.text,
                }
            });
            lines.push(
                serde_json::to_string(&item)
                    .map_err(|e| format!("failed to serialize Codex tool output {idx}: {e}"))?,
            );
            continue;
        } else if turn.role == "tool" {
            let item = json!({
                "type": "response_item",
                "timestamp": ts,
                "payload": {
                    "type": "message",
                    "role": "tool",
                    "content": turn.text,
                    "tool_calls": turn.tool_calls,
                }
            });
            lines.push(
                serde_json::to_string(&item)
                    .map_err(|e| format!("failed to serialize Codex tool turn {idx}: {e}"))?,
            );
            continue;
        }

        if !turn.text.is_empty() || turn.tool_calls.is_empty() {
            let content_type = if turn.role == "assistant" {
                "output_text"
            } else {
                "input_text"
            };
            let item = json!({
                "type": "response_item",
                "timestamp": ts,
                "payload": {
                    "type": "message",
                    "role": turn.role,
                    "content": [{
                        "type": content_type,
                        "text": turn.text,
                    }]
                }
            });
            lines.push(
                serde_json::to_string(&item)
                    .map_err(|e| format!("failed to serialize Codex turn {idx}: {e}"))?,
            );
        }

        for (tc_idx, tc_name) in turn.tool_calls.iter().enumerate() {
            let call = json!({
                "type": "response_item",
                "timestamp": ts,
                "payload": {
                    "type": "function_call",
                    "name": tc_name,
                    "arguments": "{}",
                    "call_id": format!("call_{idx}_{tc_idx}"),
                }
            });
            lines.push(
                serde_json::to_string(&call)
                    .map_err(|e| format!("failed to serialize Codex function_call {idx}: {e}"))?,
            );
        }
    }

    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

fn render_antigravity_jsonl(session: &NormalizedSession, turns: &[Turn]) -> Result<String, String> {
    let mut lines = Vec::with_capacity(turns.len() + 1);
    let fallback_ts = session.started_at.clone().unwrap_or_else(now_rfc3339);

    let mut meta = json!({
        "type": "session_meta",
        "session_id": session.id,
        "title": session.title,
        "timestamp": fallback_ts,
        "source_provider": session.provider.as_str(),
    });
    if let Some(cwd) = &session.cwd
        && let Some(obj) = meta.as_object_mut()
    {
        obj.insert("cwd".to_string(), Value::String(cwd.clone()));
    }
    lines.push(
        serde_json::to_string(&meta)
            .map_err(|e| format!("failed to serialize Antigravity meta: {e}"))?,
    );

    for (idx, turn) in turns.iter().enumerate() {
        let ts = turn.timestamp.as_deref().unwrap_or(&fallback_ts);
        let line_type = match turn.role.as_str() {
            "user" => "user_message",
            "assistant" => "model_response",
            "tool" => "tool_response",
            _ => "system_message",
        };
        let mut record = json!({
            "type": line_type,
            "role": turn.role,
            "session_id": session.id,
            "timestamp": ts,
            "text": turn.text,
        });
        if !turn.tool_calls.is_empty()
            && let Some(obj) = record.as_object_mut()
        {
            obj.insert("tool_calls".to_string(), json!(turn.tool_calls));
        }
        lines.push(
            serde_json::to_string(&record)
                .map_err(|e| format!("failed to serialize Antigravity turn {idx}: {e}"))?,
        );
    }

    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

fn render_gemini_json(session: &NormalizedSession, turns: &[Turn]) -> Result<String, String> {
    let fallback_ts = session.started_at.clone().unwrap_or_else(now_rfc3339);

    let messages: Vec<Value> = turns
        .iter()
        .map(|turn| {
            let (msg_type, msg_role) = match turn.role.as_str() {
                "user" => ("user", "user"),
                "assistant" => ("gemini", "model"),
                "tool" => ("tool", "tool"),
                "system" => ("system", "system"),
                other => (other, other),
            };
            let mut msg = json!({
                "type": msg_type,
                "role": msg_role,
                "content": turn.text,
                "timestamp": turn.timestamp.as_deref().unwrap_or(&fallback_ts),
            });
            if !turn.tool_calls.is_empty()
                && let Some(obj) = msg.as_object_mut()
            {
                let calls: Vec<Value> = turn
                    .tool_calls
                    .iter()
                    .map(|name| json!({ "name": name }))
                    .collect();
                obj.insert("toolCalls".to_string(), Value::Array(calls));
            }
            msg
        })
        .collect();

    let mut doc = json!({
        "sessionId": session.id,
        "title": session.title,
        "startTime": session.started_at.as_deref().unwrap_or(&fallback_ts),
        "lastUpdated": session.updated_at.as_deref().unwrap_or(&fallback_ts),
        "sourceProvider": session.provider.as_str(),
        "messages": messages,
    });
    if let Some(cwd) = &session.cwd
        && let Some(obj) = doc.as_object_mut()
    {
        obj.insert("cwd".to_string(), Value::String(cwd.clone()));
    }

    let mut rendered = serde_json::to_string_pretty(&doc)
        .map_err(|e| format!("failed to serialize Gemini JSON: {e}"))?;
    rendered.push('\n');
    Ok(rendered)
}

fn render_canonical_json(session: &NormalizedSession, turns: &[Turn]) -> Result<String, String> {
    let projected = NormalizedSession {
        id: session.id.clone(),
        provider: session.provider,
        source_path: session.source_path.clone(),
        title: session.title.clone(),
        cwd: session.cwd.clone(),
        started_at: session.started_at.clone(),
        updated_at: session.updated_at.clone(),
        turns: turns.to_vec(),
    };
    let mut rendered = serde_json::to_string_pretty(&projected)
        .map_err(|e| format!("failed to serialize canonical JSON: {e}"))?;
    rendered.push('\n');
    Ok(rendered)
}

fn display_role(role: &str) -> String {
    match role {
        "user" => "User".to_string(),
        "assistant" => "Assistant".to_string(),
        "system" => "System".to_string(),
        "tool" => "Tool".to_string(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => "Unknown".to_string(),
            }
        }
    }
}

fn deterministic_turn_id(session_id: &str, idx: usize) -> String {
    let seed = format!("{session_id}:{idx}");
    let h = short_sha256(seed.as_bytes(), 32);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_session_content;
    use std::path::PathBuf;

    fn sample_session() -> NormalizedSession {
        NormalizedSession {
            id: "sess-portable-01".to_string(),
            provider: AgentKind::ClaudeCode,
            source_path: PathBuf::from("/workspace/sample.jsonl"),
            title: "Optimize query planner".to_string(),
            cwd: Some("/workspace/db".to_string()),
            started_at: Some("2026-03-01T09:00:00Z".to_string()),
            updated_at: Some("2026-03-01T09:05:00Z".to_string()),
            turns: vec![
                Turn {
                    role: "user".to_string(),
                    timestamp: Some("2026-03-01T09:00:00Z".to_string()),
                    text: "Find why hash join spills to disk.".to_string(),
                    tool_calls: vec![],
                },
                Turn {
                    role: "assistant".to_string(),
                    timestamp: Some("2026-03-01T09:01:00Z".to_string()),
                    text: "Inspecting join operator memory accounting.".to_string(),
                    tool_calls: vec!["Read".to_string(), "Grep".to_string()],
                },
                Turn {
                    role: "tool".to_string(),
                    timestamp: Some("2026-03-01T09:02:00Z".to_string()),
                    text: "memory_budget = 64MB".to_string(),
                    tool_calls: vec![],
                },
                Turn {
                    role: "assistant".to_string(),
                    timestamp: Some("2026-03-01T09:05:00Z".to_string()),
                    text: "Increasing spill threshold and adding unit benchmark.".to_string(),
                    tool_calls: vec!["Edit".to_string()],
                },
            ],
        }
    }

    #[test]
    fn lossless_roundtrip_across_all_structured_targets() {
        let orig = sample_session();

        let cases = [
            (TargetFormat::Claude, "out.jsonl", AgentKind::ClaudeCode),
            (TargetFormat::Codex, "out.jsonl", AgentKind::Codex),
            (
                TargetFormat::Antigravity,
                "out.jsonl",
                AgentKind::Antigravity,
            ),
            (TargetFormat::Gemini, "out.json", AgentKind::GeminiCli),
            (TargetFormat::Json, "out.json", AgentKind::ClaudeCode),
        ];

        for (target, filename, expected_provider) in cases {
            let res = convert_session(
                &orig,
                &ResumeOptions {
                    target,
                    max_turns: 40,
                },
            )
            .unwrap();
            assert_eq!(res.included_turns, orig.turns.len());

            let parsed = parse_session_content(&res.content, Path::new(filename), None);
            assert_eq!(parsed.malformed_lines, 0, "target={target:?}");
            assert_eq!(parsed.sessions.len(), 1, "target={target:?}");
            let rt = &parsed.sessions[0];
            assert_eq!(rt.provider, expected_provider, "target={target:?}");
            assert_eq!(rt.id, orig.id, "target={target:?}");
            assert_eq!(rt.title, orig.title, "target={target:?}");
            assert_eq!(rt.cwd, orig.cwd, "target={target:?}");
            assert_eq!(rt.turns, orig.turns, "target={target:?}");
        }
    }

    #[test]
    fn markdown_handoff_respects_max_turns_and_includes_metadata() {
        let orig = sample_session();
        let res = convert_session(
            &orig,
            &ResumeOptions {
                target: TargetFormat::Markdown,
                max_turns: 2,
            },
        )
        .unwrap();
        assert_eq!(res.total_turns, 4);
        assert_eq!(res.included_turns, 2);
        assert!(res.content.contains("# Session Continuation Handoff"));
        assert!(res.content.contains("2 of 4 (2 earlier turn(s) omitted)"));
        assert!(res.content.contains("`sess-portable-01`"));
        assert!(res.content.contains("`Edit`"));
        assert!(!res.content.contains("Find why hash join spills to disk."));
    }

    #[test]
    fn claude_jsonl_roundtrip_preserves_tool_only_turns() {
        let session = NormalizedSession {
            id: "sess-tool-only".to_string(),
            provider: AgentKind::Codex,
            source_path: PathBuf::from("/workspace/tool-only.jsonl"),
            title: "Tool-only turn preservation".to_string(),
            cwd: Some("/workspace/repo".to_string()),
            started_at: Some("2026-04-01T12:00:00Z".to_string()),
            updated_at: Some("2026-04-01T12:02:00Z".to_string()),
            turns: vec![
                Turn {
                    role: "user".to_string(),
                    timestamp: Some("2026-04-01T12:00:00Z".to_string()),
                    text: "Run diagnostics".to_string(),
                    tool_calls: vec![],
                },
                Turn {
                    role: "assistant".to_string(),
                    timestamp: Some("2026-04-01T12:01:00Z".to_string()),
                    text: String::new(),
                    tool_calls: vec!["Bash".to_string(), "Read".to_string()],
                },
                Turn {
                    role: "tool".to_string(),
                    timestamp: Some("2026-04-01T12:02:00Z".to_string()),
                    text: String::new(),
                    tool_calls: vec!["Grep".to_string()],
                },
            ],
        };

        for (target, file_name) in [
            (TargetFormat::Claude, "out.jsonl"),
            (TargetFormat::Codex, "out.jsonl"),
            (TargetFormat::Antigravity, "out.jsonl"),
            (TargetFormat::Gemini, "out.json"),
            (TargetFormat::Json, "out.json"),
        ] {
            let res = convert_session(
                &session,
                &ResumeOptions {
                    target,
                    max_turns: 40,
                },
            )
            .unwrap();
            let parsed = parse_session_content(&res.content, Path::new(file_name), None);
            assert_eq!(parsed.sessions.len(), 1, "target={target:?}");
            assert_eq!(
                parsed.sessions[0].turns, session.turns,
                "tool-only turns lost on target={target:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_resume_output_rejects_symlink_parent_directory() {
        use std::os::unix::fs::symlink;

        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("agentlog-unit-symparent-{pid}"));
        let outside = std::env::temp_dir().join(format!("agentlog-unit-symoutside-{pid}"));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let link_dir = base.join("linked-parent");
        symlink(&outside, &link_dir).unwrap();

        // Direct child under symlink parent must be rejected.
        let direct = link_dir.join("handoff.md");
        let err1 = write_resume_output(&direct, "hello").unwrap_err();
        assert!(err1.contains("symlink"), "unexpected err: {err1}");
        assert!(!outside.join("handoff.md").exists());

        // Deeply nested non-existent subdir under symlink parent must also be rejected.
        let nested = link_dir.join("sub").join("deep").join("handoff.md");
        let err2 = write_resume_output(&nested, "hello").unwrap_err();
        assert!(err2.contains("symlink"), "unexpected err: {err2}");
        assert!(!outside.join("sub").exists());

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
    }
}
