//! JSON-RPC 2.0 stdio MCP (Model Context Protocol) server exposing `agentmem`
//! procedural memory and context-aware skill ranking tools.

use crate::memory::{
    DEFAULT_CONFIDENCE, DEFAULT_HALF_LIFE_DAYS, MemoryKind, MemoryStore, RecallOptions,
    RememberInput,
};
use crate::skills::{ScanOptions, rank_skills, resolve_skill_dirs};
use agentkit_core::mcp::{McpServer, McpToolDef, run_stdio_server};
use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// MCP server backed by a local `agentmem` JSONL store and configurable skill roots.
#[derive(Debug, Clone)]
pub struct AgentMemMcpServer {
    store_path: PathBuf,
    skills_dirs: Vec<PathBuf>,
}

impl AgentMemMcpServer {
    pub fn new(store_path: PathBuf, skills_dirs: Vec<PathBuf>) -> Self {
        Self {
            store_path,
            skills_dirs,
        }
    }

    pub fn store_path(&self) -> &PathBuf {
        &self.store_path
    }

    pub fn skills_dirs(&self) -> &[PathBuf] {
        &self.skills_dirs
    }

    /// Run the blocking line-delimited JSON-RPC 2.0 stdio loop until stdin EOF.
    pub fn run_stdio(&mut self) -> io::Result<()> {
        run_stdio_server(self)
    }

    fn handle_remember(&self, args: &Value) -> Result<Value, String> {
        let content = require_non_empty_str(args, "content")?;
        let kind = match optional_str(args, "kind")? {
            Some(raw) => MemoryKind::from_str(raw)?,
            None => MemoryKind::Learning,
        };
        let summary = optional_str(args, "summary")?.map(ToOwned::to_owned);
        let tags = optional_string_array(args, "tags")?;
        let confidence = optional_f64(args, "confidence")?.unwrap_or(DEFAULT_CONFIDENCE);
        let evidence = optional_str(args, "evidence")?.map(ToOwned::to_owned);
        let source = optional_str(args, "source")?.map(ToOwned::to_owned);
        let force = optional_bool(args, "force")?.unwrap_or(false);

        let mut store = MemoryStore::load(&self.store_path)?;
        let outcome = store.remember(RememberInput {
            kind,
            content: content.to_string(),
            summary,
            tags,
            confidence,
            evidence,
            source,
            force,
        })?;
        serde_json::to_value(outcome)
            .map_err(|e| format!("failed to serialize remember output: {e}"))
    }

    fn handle_recall(&self, args: &Value) -> Result<Value, String> {
        let query = match args.get("query") {
            Some(Value::String(s)) => s.as_str(),
            Some(_) => return Err("argument 'query' must be a string".to_string()),
            None => return Err("missing required argument 'query'".to_string()),
        };
        let kind = match optional_str(args, "kind")? {
            Some(raw) => Some(MemoryKind::from_str(raw)?),
            None => None,
        };
        let tag = optional_str(args, "tag")?.map(ToOwned::to_owned);
        let include_archived = optional_bool(args, "include_archived")?.unwrap_or(false);
        let limit = optional_usize(args, "limit")?.unwrap_or(10);
        if limit == 0 {
            return Err("argument 'limit' must be at least 1".to_string());
        }
        let half_life_days =
            optional_f64(args, "half_life_days")?.unwrap_or(DEFAULT_HALF_LIFE_DAYS);

        let store = MemoryStore::load(&self.store_path)?;
        let hits = store.recall(
            query,
            &RecallOptions {
                kind,
                tag,
                include_archived,
                limit,
                half_life_days,
            },
        )?;
        Ok(json!({
            "query": query,
            "count": hits.len(),
            "hits": hits
        }))
    }

    fn handle_archive_memory(&self, args: &Value) -> Result<Value, String> {
        let id = require_non_empty_str(args, "id")?;
        let mut store = MemoryStore::load(&self.store_path)?;
        let outcome = store.archive(id)?;
        Ok(json!({
            "id": outcome.memory.id,
            "archived": outcome.memory.archived,
            "already_archived": outcome.already_archived,
            "summary": outcome.memory.summary
        }))
    }

    fn handle_rank_skills(&self, args: &Value) -> Result<Value, String> {
        let context = optional_str(args, "context")?
            .or(optional_str(args, "task")?)
            .or(optional_str(args, "query")?)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing required argument 'context'".to_string())?;

        let arg_dirs: Vec<String> = optional_string_array(args, "dirs")?;
        let limit = optional_usize(args, "limit")?.unwrap_or(5);
        if limit == 0 {
            return Err("argument 'limit' must be at least 1".to_string());
        }

        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let allowlist_roots = resolve_skill_dirs(&self.skills_dirs, false, &cwd);
        let effective_dirs = if !arg_dirs.is_empty() {
            confine_requested_skill_dirs(&arg_dirs, &allowlist_roots, &cwd)?
        } else {
            allowlist_roots
        };

        let report = rank_skills(context, &effective_dirs, limit, &ScanOptions::default());
        serde_json::to_value(report).map_err(|e| format!("failed to serialize skill ranking: {e}"))
    }
}

/// Strictly confine client-supplied `dirs` to canonicalized real directories located
/// inside the server's configured `skills_dirs` allowlist. Prevents arbitrary host
/// filesystem traversal via `rank_skills`.
fn confine_requested_skill_dirs(
    requested: &[String],
    allowlist_roots: &[PathBuf],
    cwd: &Path,
) -> Result<Vec<PathBuf>, String> {
    let canonical_allowlist: Vec<PathBuf> = allowlist_roots
        .iter()
        .filter_map(|root| {
            let abs = if root.is_relative() {
                cwd.join(root)
            } else {
                root.clone()
            };
            let meta = fs::symlink_metadata(&abs).ok()?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return None;
            }
            fs::canonicalize(&abs).ok()
        })
        .collect();

    let mut validated = Vec::with_capacity(requested.len());
    for raw in requested {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("argument 'dirs' entries cannot be empty".to_string());
        }
        let candidate = PathBuf::from(trimmed);
        let resolved = if candidate.is_relative() {
            cwd.join(&candidate)
        } else {
            candidate
        };

        let meta = fs::symlink_metadata(&resolved).map_err(|_| {
            format!("requested skill directory '{trimmed}' is outside allowed skill roots")
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "requested skill directory '{trimmed}' must be a regular directory within allowed skill roots"
            ));
        }

        let canonical = fs::canonicalize(&resolved).map_err(|_| {
            format!("requested skill directory '{trimmed}' is outside allowed skill roots")
        })?;

        let allowed = canonical_allowlist
            .iter()
            .any(|root| canonical.starts_with(root));
        if !allowed {
            return Err(format!(
                "requested skill directory '{trimmed}' is outside the configured allowed skills directories"
            ));
        }

        validated.push(canonical);
    }

    Ok(validated)
}

impl McpServer for AgentMemMcpServer {
    fn server_name(&self) -> &str {
        "agentmem"
    }

    fn server_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn list_tools(&self) -> Vec<McpToolDef> {
        vec![
            McpToolDef {
                name: "remember".to_string(),
                description: "Store a procedural memory (learning, decision, pitfall, or pattern) with SHA-256 + Jaccard deduplication.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "required": ["content"],
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "Full procedural memory content to store."
                        },
                        "kind": {
                            "type": "string",
                            "enum": ["learning", "decision", "pitfall", "pattern"],
                            "default": "learning",
                            "description": "Category of procedural memory."
                        },
                        "summary": {
                            "type": "string",
                            "description": "Optional short one-line summary (auto-generated if omitted)."
                        },
                        "tags": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional searchable tags."
                        },
                        "confidence": {
                            "type": "number",
                            "minimum": 0.0,
                            "maximum": 1.0,
                            "default": 0.85,
                            "description": "Confidence score between 0.0 and 1.0."
                        },
                        "evidence": {
                            "type": "string",
                            "description": "Optional verification evidence or observation."
                        },
                        "source": {
                            "type": "string",
                            "description": "Optional origin or session reference."
                        },
                        "force": {
                            "type": "boolean",
                            "default": false,
                            "description": "Bypass exact/Jaccard duplicate refusal and store anyway."
                        }
                    }
                }),
            },
            McpToolDef {
                name: "recall".to_string(),
                description: "Search procedural memory using BM25 relevance weighted by confidence and recency half-life decay.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "Search query keywords or task description."
                        },
                        "kind": {
                            "type": "string",
                            "enum": ["learning", "decision", "pitfall", "pattern"],
                            "description": "Optional filter by memory kind."
                        },
                        "tag": {
                            "type": "string",
                            "description": "Optional filter by tag."
                        },
                        "include_archived": {
                            "type": "boolean",
                            "default": false,
                            "description": "Include soft-archived memories in results."
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "default": 10,
                            "description": "Maximum number of hits to return."
                        },
                        "half_life_days": {
                            "type": "number",
                            "exclusiveMinimum": 0.0,
                            "default": 30.0,
                            "description": "Recency decay half-life in days."
                        }
                    }
                }),
            },
            McpToolDef {
                name: "archive_memory".to_string(),
                description: "Soft-archive a memory by ID so it is excluded from active recall without deleting audit history.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "required": ["id"],
                    "properties": {
                        "id": {
                            "type": "string",
                            "description": "Memory ID (e.g. mem-xxxxxxxxxxxx) to soft-archive."
                        }
                    }
                }),
            },
            McpToolDef {
                name: "rank_skills".to_string(),
                description: "Rank SKILL.md files for a task context using weighted BM25 (3x name, 2x triggers, 1x description, 1x body).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "required": ["context"],
                    "properties": {
                        "context": {
                            "type": "string",
                            "description": "Current task or user prompt context to match against skills."
                        },
                        "dirs": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional subdirectories within the server's configured allowed skills directories to scan."
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "default": 5,
                            "description": "Maximum number of top-ranked skills to return."
                        }
                    }
                }),
            },
        ]
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        if !arguments.is_object() && !arguments.is_null() {
            return Err("tool arguments must be a JSON object".to_string());
        }
        match name {
            "remember" => self.handle_remember(&arguments),
            "recall" => self.handle_recall(&arguments),
            "archive_memory" => self.handle_archive_memory(&arguments),
            "rank_skills" => self.handle_rank_skills(&arguments),
            other => Err(format!("unknown tool: {other}")),
        }
    }
}

fn require_non_empty_str<'a>(obj: &'a Value, key: &str) -> Result<&'a str, String> {
    match obj.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s.as_str()),
        Some(Value::String(_)) => Err(format!("argument '{key}' cannot be empty")),
        Some(_) => Err(format!("argument '{key}' must be a string")),
        None => Err(format!("missing required argument '{key}'")),
    }
}

fn optional_str<'a>(obj: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn optional_bool(obj: &Value, key: &str) -> Result<Option<bool>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("argument '{key}' must be a boolean")),
    }
}

fn optional_f64(obj: &Value, key: &str) -> Result<Option<f64>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .ok_or_else(|| format!("argument '{key}' must be a finite number"))
            .map(Some),
        Some(_) => Err(format!("argument '{key}' must be a number")),
    }
}

fn optional_usize(obj: &Value, key: &str) -> Result<Option<usize>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|u| usize::try_from(u).ok())
            .ok_or_else(|| format!("argument '{key}' must be a valid non-negative integer"))
            .map(Some),
        Some(_) => Err(format!("argument '{key}' must be a non-negative integer")),
    }
}

fn optional_string_array(obj: &Value, key: &str) -> Result<Vec<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => return Err(format!("all items in '{key}' must be strings")),
                }
            }
            Ok(out)
        }
        Some(_) => Err(format!("argument '{key}' must be an array of strings")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentkit_core::mcp::handle_jsonrpc_line;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static MCP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_workspace(label: &str) -> PathBuf {
        let seq = MCP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentmem-mcp-unit-{}-{}-{seq}",
            label,
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mcp_server_lists_and_executes_all_four_tools() {
        let ws = temp_workspace("tools");
        let store = ws.join(".agentmem").join("memories.jsonl");
        let skills_dir = ws.join("skills");
        let skill_dir = skills_dir.join("docker-hardening");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: docker-hardening\ndescription: Harden container images with non-root users and distroless bases.\ntriggers: [dockerfile, container security]\n---\n\nAlways drop Linux capabilities and run as non-root.\n",
        )
        .unwrap();

        let mut server = AgentMemMcpServer::new(store, vec![skills_dir]);

        // initialize
        let init_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        let init: Value = serde_json::from_str(&init_raw).unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "agentmem");

        // notification returns None
        assert!(
            handle_jsonrpc_line(
                &mut server,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .is_none()
        );

        // tools/list
        let list_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        )
        .unwrap();
        let list: Value = serde_json::from_str(&list_raw).unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["remember", "recall", "archive_memory", "rank_skills"]
        );

        // remember
        let rem_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"remember","arguments":{"content":"Pin Docker base images by sha256 digest","kind":"pattern","tags":["docker","security"],"confidence":0.92}}}"#,
        )
        .unwrap();
        let rem: Value = serde_json::from_str(&rem_raw).unwrap();
        assert_eq!(rem["result"]["isError"], false);
        let rem_payload: Value =
            serde_json::from_str(rem["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(rem_payload["status"], "stored");
        let mem_id = rem_payload["memory"]["id"].as_str().unwrap().to_string();

        // recall
        let rec_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"recall","arguments":{"query":"docker digest","limit":5}}}"#,
        )
        .unwrap();
        let rec: Value = serde_json::from_str(&rec_raw).unwrap();
        assert_eq!(rec["result"]["isError"], false);
        let rec_payload: Value =
            serde_json::from_str(rec["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(rec_payload["count"], 1);
        assert_eq!(rec_payload["hits"][0]["memory"]["id"], mem_id);

        // archive_memory
        let arc_raw = handle_jsonrpc_line(
            &mut server,
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": { "name": "archive_memory", "arguments": { "id": mem_id } }
            })
            .to_string(),
        )
        .unwrap();
        let arc: Value = serde_json::from_str(&arc_raw).unwrap();
        assert_eq!(arc["result"]["isError"], false);
        let arc_payload: Value =
            serde_json::from_str(arc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(arc_payload["archived"], true);

        // rank_skills
        let rank_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"rank_skills","arguments":{"context":"harden dockerfile container security","limit":3}}}"#,
        )
        .unwrap();
        let rank: Value = serde_json::from_str(&rank_raw).unwrap();
        assert_eq!(rank["result"]["isError"], false);
        let rank_payload: Value =
            serde_json::from_str(rank["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(rank_payload["results"][0]["name"], "docker-hardening");

        // unknown tool and missing required arg return MCP isError: true
        let unknown_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"nonexistent","arguments":{}}}"#,
        )
        .unwrap();
        let unknown: Value = serde_json::from_str(&unknown_raw).unwrap();
        assert_eq!(unknown["result"]["isError"], true);

        let bad_arg_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"remember","arguments":{}}}"#,
        )
        .unwrap();
        let bad_arg: Value = serde_json::from_str(&bad_arg_raw).unwrap();
        assert_eq!(bad_arg["result"]["isError"], true);

        // limit == 0 is rejected for both recall and rank_skills
        let zero_recall_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"recall","arguments":{"query":"docker","limit":0}}}"#,
        )
        .unwrap();
        let zero_recall: Value = serde_json::from_str(&zero_recall_raw).unwrap();
        assert_eq!(zero_recall["result"]["isError"], true);

        let zero_rank_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"rank_skills","arguments":{"context":"docker","limit":0}}}"#,
        )
        .unwrap();
        let zero_rank: Value = serde_json::from_str(&zero_rank_raw).unwrap();
        assert_eq!(zero_rank["result"]["isError"], true);

        // H-7: dirs outside allowlist (e.g. "/" or "..") MUST be rejected
        let root_escape_raw = handle_jsonrpc_line(
            &mut server,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"rank_skills","arguments":{"context":"docker","dirs":["/"]}}}"#,
        )
        .unwrap();
        let root_escape: Value = serde_json::from_str(&root_escape_raw).unwrap();
        assert_eq!(root_escape["result"]["isError"], true);
        assert!(
            root_escape["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("outside")
        );

        let parent_escape_dir = ws.join("skills").join("..").display().to_string();
        let parent_escape_raw = handle_jsonrpc_line(
            &mut server,
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "rank_skills",
                    "arguments": {
                        "context": "docker",
                        "dirs": [parent_escape_dir]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        let parent_escape: Value = serde_json::from_str(&parent_escape_raw).unwrap();
        assert_eq!(parent_escape["result"]["isError"], true);

        // Valid subdirectory inside configured skills_dirs IS permitted
        let allowed_sub = ws
            .join("skills")
            .join("docker-hardening")
            .display()
            .to_string();
        let allowed_raw = handle_jsonrpc_line(
            &mut server,
            &json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "rank_skills",
                    "arguments": {
                        "context": "docker container security",
                        "dirs": [allowed_sub]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        let allowed: Value = serde_json::from_str(&allowed_raw).unwrap();
        assert_eq!(allowed["result"]["isError"], false);
        let allowed_payload: Value =
            serde_json::from_str(allowed["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(allowed_payload["results"][0]["name"], "docker-hardening");

        let _ = fs::remove_dir_all(&ws);
    }
}
