//! Stdio JSON-RPC 2.0 MCP (Model Context Protocol) server for `agentpost`.
//!
//! Exposes 8 tools via [`agentkit_core::mcp::McpServer`]:
//! - `register_agent`
//! - `list_agents`
//! - `send_message`
//! - `check_inbox`
//! - `ack_message`
//! - `reserve_paths`
//! - `release_paths`
//! - `list_leases`

use crate::leases::{DEFAULT_LEASE_TTL_SECS, LeaseError};
use crate::store::{Importance, Store, StoreError};
use agentkit_core::mcp::{McpServer, McpToolDef, run_stdio_server};
use serde_json::{Value, json};
use std::io;
use std::str::FromStr;

/// MCP server backed by a local atomic [`Store`].
#[derive(Debug, Clone)]
pub struct AgentPostMcp {
    store: Store,
}

impl AgentPostMcp {
    pub fn new(store: Store) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &Store {
        &self.store
    }
}

/// Run the blocking stdio JSON-RPC 2.0 MCP server loop until stdin EOF.
pub fn run_mcp_stdio(store: Store) -> io::Result<()> {
    let mut server = AgentPostMcp::new(store);
    run_stdio_server(&mut server)
}

impl McpServer for AgentPostMcp {
    fn server_name(&self) -> &str {
        "agentpost"
    }

    fn server_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn list_tools(&self) -> Vec<McpToolDef> {
        vec![
            McpToolDef {
                name: "register_agent".to_string(),
                description: "Register or update an agent identity in the local agentpost store."
                    .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "name": {
                            "type": "string",
                            "description": "Unique agent name (non-empty, not '*')."
                        },
                        "role": {
                            "type": "string",
                            "description": "Optional agent role (e.g. coder, reviewer, coordinator)."
                        },
                        "model": {
                            "type": "string",
                            "description": "Optional model identifier."
                        },
                        "cwd": {
                            "type": "string",
                            "description": "Optional working directory path."
                        }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }),
            },
            McpToolDef {
                name: "list_agents".to_string(),
                description: "List all registered agents and their metadata.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
            },
            McpToolDef {
                name: "send_message".to_string(),
                description:
                    "Send a threaded message to another agent (or '*' to broadcast to all agents)."
                        .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "from": {
                            "type": "string",
                            "description": "Sender agent name."
                        },
                        "to": {
                            "type": "string",
                            "description": "Recipient agent name, or '*' for broadcast."
                        },
                        "subject": {
                            "type": "string",
                            "description": "Message subject line."
                        },
                        "body": {
                            "type": "string",
                            "description": "Message body text."
                        },
                        "thread_id": {
                            "type": "string",
                            "description": "Optional thread ID to reply to; auto-generated if omitted."
                        },
                        "importance": {
                            "type": "string",
                            "enum": ["normal", "high", "urgent"],
                            "default": "normal",
                            "description": "Message importance level."
                        }
                    },
                    "required": ["from", "to", "subject", "body"]
                }),
            },
            McpToolDef {
                name: "check_inbox".to_string(),
                description:
                    "Check an agent's inbox messages, optionally filtering to unacknowledged or a thread."
                        .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "agent": {
                            "type": "string",
                            "description": "Agent name whose inbox to query."
                        },
                        "unread": {
                            "type": "boolean",
                            "default": false,
                            "description": "When true, return only messages not yet acknowledged by this agent."
                        },
                        "thread_id": {
                            "type": "string",
                            "description": "Optional filter for a specific thread ID."
                        },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "description": "Optional maximum number of most-recent messages to return."
                        }
                    },
                    "required": ["agent"]
                }),
            },
            McpToolDef {
                name: "ack_message".to_string(),
                description: "Acknowledge receipt of a message by ID (idempotent).".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "agent": {
                            "type": "string",
                            "description": "Agent name acknowledging the message."
                        },
                        "id": {
                            "type": "string",
                            "description": "Message ID to acknowledge."
                        }
                    },
                    "required": ["agent", "id"]
                }),
            },
            McpToolDef {
                name: "reserve_paths".to_string(),
                description:
                    "Reserve TTL advisory file or directory leases with component-boundary overlap checking."
                        .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "agent": {
                            "type": "string",
                            "description": "Owner agent name."
                        },
                        "paths": {
                            "type": "array",
                            "items": { "type": "string" },
                            "minItems": 1,
                            "description": "List of lexical relative or absolute file/directory paths to reserve."
                        },
                        "ttl_secs": {
                            "type": "integer",
                            "minimum": 1,
                            "default": DEFAULT_LEASE_TTL_SECS,
                            "description": "Lease TTL in seconds (default 600)."
                        },
                        "exclusive": {
                            "type": "boolean",
                            "default": true,
                            "description": "Exclusive write lease (true) or shared read lease (false)."
                        },
                        "reason": {
                            "type": "string",
                            "default": "",
                            "description": "Optional human-readable reason for holding the lease."
                        }
                    },
                    "required": ["agent", "paths"]
                }),
            },
            McpToolDef {
                name: "release_paths".to_string(),
                description: "Release advisory file/directory leases held by an agent.".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "agent": {
                            "type": "string",
                            "description": "Owner agent name."
                        },
                        "paths": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Specific paths to release."
                        },
                        "all": {
                            "type": "boolean",
                            "default": false,
                            "description": "When true, release all leases held by this agent."
                        }
                    },
                    "required": ["agent"]
                }),
            },
            McpToolDef {
                name: "list_leases".to_string(),
                description:
                    "List all active (non-expired) advisory file leases, optionally filtered by agent."
                        .to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "agent": {
                            "type": "string",
                            "description": "Optional filter to leases owned by this agent."
                        }
                    }
                }),
            },
        ]
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
        let args = arguments
            .as_object()
            .ok_or_else(|| "tool arguments must be a JSON object".to_string())?;

        match name {
            "register_agent" => self.tool_register_agent(args),
            "list_agents" => self.tool_list_agents(),
            "send_message" => self.tool_send_message(args),
            "check_inbox" => self.tool_check_inbox(args),
            "ack_message" => self.tool_ack_message(args),
            "reserve_paths" => self.tool_reserve_paths(args),
            "release_paths" => self.tool_release_paths(args),
            "list_leases" => self.tool_list_leases(args),
            other => Err(format!("unknown tool '{other}'")),
        }
    }
}

type JsonMap = serde_json::Map<String, Value>;

impl AgentPostMcp {
    fn tool_register_agent(&self, args: &JsonMap) -> Result<Value, String> {
        let name = req_str(args, "name")?;
        let role = opt_str(args, "role")?;
        let model = opt_str(args, "model")?;
        let cwd = opt_str(args, "cwd")?;

        let record = self
            .store
            .register_agent(name, role, model, cwd)
            .map_err(|e| e.to_string())?;
        Ok(json!(record))
    }

    fn tool_list_agents(&self) -> Result<Value, String> {
        let agents = self.store.list_agents().map_err(|e| e.to_string())?;
        Ok(json!({
            "count": agents.len(),
            "agents": agents,
        }))
    }

    fn tool_send_message(&self, args: &JsonMap) -> Result<Value, String> {
        let from = req_str(args, "from")?;
        let to = req_str(args, "to")?;
        let subject = req_str(args, "subject")?;
        let body = req_str(args, "body")?;
        let thread_id = opt_str_alias(args, "thread_id", "thread")?;
        let importance = match opt_str(args, "importance")? {
            Some(s) => Importance::from_str(s)?,
            None => Importance::Normal,
        };

        let msg = self
            .store
            .send_message(from, to, subject, body, thread_id, importance)
            .map_err(|e| e.to_string())?;
        Ok(json!(msg))
    }

    fn tool_check_inbox(&self, args: &JsonMap) -> Result<Value, String> {
        let agent = req_str(args, "agent")?;
        let unread = opt_bool(args, "unread")?.unwrap_or(false);
        let thread_id = opt_str_alias(args, "thread_id", "thread")?;
        let limit = opt_u64(args, "limit")?
            .map(|n| {
                if n == 0 {
                    return Err("parameter 'limit' must be at least 1".to_string());
                }
                usize::try_from(n).map_err(|_| "limit exceeds usize range".to_string())
            })
            .transpose()?;

        let messages = self
            .store
            .check_inbox(agent, unread, thread_id, limit)
            .map_err(|e| e.to_string())?;
        Ok(json!({
            "agent": agent.trim(),
            "unread_only": unread,
            "count": messages.len(),
            "messages": messages,
        }))
    }

    fn tool_ack_message(&self, args: &JsonMap) -> Result<Value, String> {
        let agent = req_str(args, "agent")?;
        let id = req_str_alias(args, "id", "message_id")?;

        let result = self
            .store
            .ack_message(agent, id)
            .map_err(|e| e.to_string())?;
        Ok(json!({
            "acknowledged": true,
            "already_acked": result.already_acked,
            "message": result.message,
        }))
    }

    fn tool_reserve_paths(&self, args: &JsonMap) -> Result<Value, String> {
        let agent = req_str_alias(args, "agent", "owner")?;
        let paths = req_string_array(args, "paths")?;
        let ttl_secs = opt_u64_alias(args, "ttl_secs", "ttl")?.unwrap_or(DEFAULT_LEASE_TTL_SECS);
        let exclusive = opt_bool(args, "exclusive")?.unwrap_or(true);
        let reason = opt_str(args, "reason")?.unwrap_or("");

        match self
            .store
            .reserve_paths(agent, &paths, ttl_secs, exclusive, reason)
        {
            Ok(granted) => Ok(json!({
                "count": granted.len(),
                "granted": granted,
            })),
            Err(StoreError::Lease(LeaseError::Conflict(conflicts))) => {
                let payload = json!({
                    "error": "lease_conflict",
                    "message": format!("{} path conflict(s) prevented reservation", conflicts.len()),
                    "conflicts": conflicts,
                });
                Err(serde_json::to_string_pretty(&payload)
                    .unwrap_or_else(|_| "lease conflict".to_string()))
            }
            Err(other) => Err(other.to_string()),
        }
    }

    fn tool_release_paths(&self, args: &JsonMap) -> Result<Value, String> {
        let agent = req_str_alias(args, "agent", "owner")?;
        let all = opt_bool(args, "all")?.unwrap_or(false);
        let paths = opt_string_array(args, "paths")?.unwrap_or_default();

        let released = self
            .store
            .release_paths(agent, &paths, all)
            .map_err(|e| e.to_string())?;
        Ok(json!({
            "released_count": released.len(),
            "released": released,
        }))
    }

    fn tool_list_leases(&self, args: &JsonMap) -> Result<Value, String> {
        let agent = opt_str_alias(args, "agent", "owner")?;
        let list = self.store.list_leases(agent).map_err(|e| e.to_string())?;
        Ok(json!({
            "count": list.leases.len(),
            "expired_unpruned": list.expired_unpruned,
            "leases": list.leases,
        }))
    }
}

fn req_str<'a>(args: &'a JsonMap, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string required parameter '{key}'"))
}

fn req_str_alias<'a>(args: &'a JsonMap, primary: &str, alias: &str) -> Result<&'a str, String> {
    if let Some(v) = args.get(primary) {
        return v
            .as_str()
            .ok_or_else(|| format!("parameter '{primary}' must be a string"));
    }
    if let Some(v) = args.get(alias) {
        return v
            .as_str()
            .ok_or_else(|| format!("parameter '{alias}' must be a string"));
    }
    Err(format!("missing required parameter '{primary}'"))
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

fn opt_str_alias<'a>(
    args: &'a JsonMap,
    primary: &str,
    alias: &str,
) -> Result<Option<&'a str>, String> {
    match opt_str(args, primary)? {
        Some(v) => Ok(Some(v)),
        None => opt_str(args, alias),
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

fn opt_u64(args: &JsonMap, key: &str) -> Result<Option<u64>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or_else(|| format!("parameter '{key}' must be a non-negative integer")),
    }
}

fn opt_u64_alias(args: &JsonMap, primary: &str, alias: &str) -> Result<Option<u64>, String> {
    match opt_u64(args, primary)? {
        Some(v) => Ok(Some(v)),
        None => opt_u64(args, alias),
    }
}

fn opt_string_array(args: &JsonMap, key: &str) -> Result<Option<Vec<String>>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("every element of '{key}' must be a string"))?;
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        Some(_) => Err(format!("parameter '{key}' must be an array of strings")),
    }
}

fn req_string_array(args: &JsonMap, key: &str) -> Result<Vec<String>, String> {
    opt_string_array(args, key)?.ok_or_else(|| format!("missing required array parameter '{key}'"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentkit_core::mcp::handle_jsonrpc_line;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static MCP_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let seq = MCP_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            Self(std::env::temp_dir().join(format!(
                "agentpost-mcp-test-{name}-{}-{nanos}-{seq}",
                std::process::id()
            )))
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn call(srv: &mut AgentPostMcp, id: u64, method: &str, params: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        })
        .to_string();
        let raw = handle_jsonrpc_line(srv, &req).expect("request must yield response");
        serde_json::from_str(&raw).expect("response must be valid JSON")
    }

    fn tool_payload(resp: &Value) -> Value {
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("content[0].text must be string");
        serde_json::from_str(text).expect("tool payload must be valid JSON")
    }

    #[test]
    fn mcp_lists_all_eight_tools_and_executes_full_lifecycle() {
        let tmp = TempDir::new("lifecycle");
        let mut srv = AgentPostMcp::new(Store::new(&tmp.0));

        // 1. Initialize & notification
        let init = call(&mut srv, 1, "initialize", json!({}));
        assert_eq!(init["result"]["serverInfo"]["name"], "agentpost");

        let notif = handle_jsonrpc_line(
            &mut srv,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert!(notif.is_none());

        // 2. Verify exact 8 tools
        let list = call(&mut srv, 2, "tools/list", json!({}));
        let tools = list["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            vec![
                "register_agent",
                "list_agents",
                "send_message",
                "check_inbox",
                "ack_message",
                "reserve_paths",
                "release_paths",
                "list_leases",
            ]
        );

        // 3. Register two agents & list
        let r1 = call(
            &mut srv,
            3,
            "tools/call",
            json!({
                "name": "register_agent",
                "arguments": {"name": "alpha", "role": "coder", "model": "m1"}
            }),
        );
        assert_eq!(r1["result"]["isError"], false);
        assert_eq!(tool_payload(&r1)["name"], "alpha");

        let r2 = call(
            &mut srv,
            4,
            "tools/call",
            json!({
                "name": "register_agent",
                "arguments": {"name": "beta", "role": "reviewer"}
            }),
        );
        assert_eq!(r2["result"]["isError"], false);

        let agents = call(
            &mut srv,
            5,
            "tools/call",
            json!({"name": "list_agents", "arguments": {}}),
        );
        assert_eq!(tool_payload(&agents)["count"], 2);

        // 4. Reserve & conflict & release
        let res_ok = call(
            &mut srv,
            6,
            "tools/call",
            json!({
                "name": "reserve_paths",
                "arguments": {
                    "agent": "alpha",
                    "paths": ["./src/"],
                    "ttl_secs": 300,
                    "exclusive": true,
                    "reason": "implementing core"
                }
            }),
        );
        assert_eq!(res_ok["result"]["isError"], false);
        assert_eq!(tool_payload(&res_ok)["granted"][0]["path"], "src");

        let res_conflict = call(
            &mut srv,
            7,
            "tools/call",
            json!({
                "name": "reserve_paths",
                "arguments": {
                    "agent": "beta",
                    "paths": ["src/lib.rs"],
                    "ttl_secs": 300
                }
            }),
        );
        assert_eq!(res_conflict["result"]["isError"], true);
        let conflict_body = tool_payload(&res_conflict);
        assert_eq!(conflict_body["error"], "lease_conflict");
        assert_eq!(
            conflict_body["conflicts"][0]["conflicting_lease"]["owner"],
            "alpha"
        );

        let leases = call(
            &mut srv,
            8,
            "tools/call",
            json!({"name": "list_leases", "arguments": {}}),
        );
        assert_eq!(tool_payload(&leases)["count"], 1);

        let rel = call(
            &mut srv,
            9,
            "tools/call",
            json!({"name": "release_paths", "arguments": {"agent": "alpha", "all": true}}),
        );
        assert_eq!(rel["result"]["isError"], false);
        assert_eq!(tool_payload(&rel)["released_count"], 1);

        // 5. Send -> check_inbox -> ack -> check_inbox(unread)
        let sent = call(
            &mut srv,
            10,
            "tools/call",
            json!({
                "name": "send_message",
                "arguments": {
                    "from": "alpha",
                    "to": "beta",
                    "subject": "Ready for review",
                    "body": "Leases released.",
                    "importance": "high"
                }
            }),
        );
        assert_eq!(sent["result"]["isError"], false);
        let msg_id = tool_payload(&sent)["id"].as_str().unwrap().to_string();

        let inbox1 = call(
            &mut srv,
            11,
            "tools/call",
            json!({"name": "check_inbox", "arguments": {"agent": "beta", "unread": true}}),
        );
        assert_eq!(tool_payload(&inbox1)["count"], 1);

        let ack = call(
            &mut srv,
            12,
            "tools/call",
            json!({"name": "ack_message", "arguments": {"agent": "beta", "id": msg_id}}),
        );
        assert_eq!(ack["result"]["isError"], false);
        assert_eq!(tool_payload(&ack)["acknowledged"], true);

        let inbox2 = call(
            &mut srv,
            13,
            "tools/call",
            json!({"name": "check_inbox", "arguments": {"agent": "beta", "unread": true}}),
        );
        assert_eq!(tool_payload(&inbox2)["count"], 0);

        // 6. Enforce schema minimum: 1 for limit (reject limit == 0)
        let bad_limit = call(
            &mut srv,
            14,
            "tools/call",
            json!({"name": "check_inbox", "arguments": {"agent": "beta", "limit": 0}}),
        );
        assert_eq!(bad_limit["result"]["isError"], true);
        assert!(
            bad_limit["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("limit")
        );

        // 7. Strict JSON-RPC 2.0 protocol validation (-32600 / -32602)
        let missing_version: Value = serde_json::from_str(
            &handle_jsonrpc_line(&mut srv, r#"{"id":15,"method":"ping"}"#).unwrap(),
        )
        .unwrap();
        assert_eq!(missing_version["error"]["code"], -32600);

        let empty_tool_name = call(
            &mut srv,
            16,
            "tools/call",
            json!({"name": "", "arguments": {}}),
        );
        assert_eq!(empty_tool_name["error"]["code"], -32602);

        let non_object_args = call(
            &mut srv,
            17,
            "tools/call",
            json!({"name": "list_agents", "arguments": [1, 2, 3]}),
        );
        assert_eq!(non_object_args["error"]["code"], -32602);
    }
}
