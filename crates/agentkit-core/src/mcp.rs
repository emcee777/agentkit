//! Minimal, strictly compliant JSON-RPC 2.0 stdio MCP (Model Context Protocol) server runtime.
//!
//! Shared cleanly by `agentpost mcp` and `agentmem mcp` with zero async runtime bloat (`tokio`)
//! and bounded per-frame line reading (4 MiB max) to prevent OOM DoS.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

pub const MAX_JSONRPC_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolDef {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

pub trait McpServer {
    fn server_name(&self) -> &str;
    fn server_version(&self) -> &str;
    fn list_tools(&self) -> Vec<McpToolDef>;
    fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, String>;
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message.into() }
    })
    .to_string()
}

/// Process a single JSON-RPC 2.0 line and return an optional JSON response string.
/// Notifications (valid requests without `id`) return `None`.
pub fn handle_jsonrpc_line<S: McpServer>(server: &mut S, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                format!("Parse error: {e}"),
            ));
        }
    };

    let Some(obj) = req.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: JSON-RPC payload must be an object",
        ));
    };

    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        return Some(jsonrpc_error(
            id,
            -32600,
            "Invalid Request: missing or unsupported 'jsonrpc': '2.0'",
        ));
    }

    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(|m| m.as_str()) else {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: missing or non-string 'method'",
        ));
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications have no `id` (or are `notifications/*`) and expect no reply
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap();

    let resp = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": server.server_name(),
                    "version": server.server_version()
                }
            }
        }),
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": server.list_tools()
            }
        }),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(|n| n.as_str()) else {
                return Some(jsonrpc_error(
                    id,
                    -32602,
                    "Invalid params: 'name' must be a non-empty string",
                ));
            };
            if name.trim().is_empty() {
                return Some(jsonrpc_error(
                    id,
                    -32602,
                    "Invalid params: 'name' cannot be empty",
                ));
            }
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                return Some(jsonrpc_error(
                    id,
                    -32602,
                    "Invalid params: 'arguments' must be a JSON object",
                ));
            }
            match server.call_tool(name, args) {
                Ok(result_val) => {
                    let text = match result_val {
                        Value::String(s) => s,
                        other => serde_json::to_string_pretty(&other).unwrap_or_default(),
                    };
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    })
                }
                Err(err_msg) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": err_msg }],
                        "isError": true
                    }
                }),
            }
        }
        other => {
            return Some(jsonrpc_error(
                id,
                -32601,
                format!("Method not found: {other}"),
            ));
        }
    };

    Some(resp.to_string())
}

/// Run the blocking line-delimited JSON-RPC 2.0 stdio loop with a 4 MiB per-line cap.
pub fn run_stdio_server<S: McpServer>(server: &mut S) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut out = stdout.lock();
    run_stdio_loop(server, &mut reader, &mut out)
}

/// Core line-delimited JSON-RPC 2.0 loop over arbitrary buffered reader/writer.
/// Enforces a hard `MAX_JSONRPC_LINE_BYTES` cap and drains oversized frames cleanly
/// up to the exact newline byte so subsequent frames are never corrupted.
pub fn run_stdio_loop<S: McpServer, R: BufRead, W: Write>(
    server: &mut S,
    reader: &mut R,
    out: &mut W,
) -> io::Result<()> {
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let n = reader
            .by_ref()
            .take((MAX_JSONRPC_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        let line_len = if buf.ends_with(b"\n") {
            buf.len().saturating_sub(1)
        } else {
            buf.len()
        };
        if line_len > MAX_JSONRPC_LINE_BYTES
            || (buf.len() > MAX_JSONRPC_LINE_BYTES && !buf.ends_with(b"\n"))
        {
            if !buf.ends_with(b"\n") {
                // Drain remaining bytes up to and including the next '\n' using BufRead::fill_buf
                // so we never consume bytes belonging to the subsequent JSON-RPC message.
                loop {
                    let avail = reader.fill_buf()?;
                    if avail.is_empty() {
                        break;
                    }
                    if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                        reader.consume(pos + 1);
                        break;
                    }
                    let len = avail.len();
                    reader.consume(len);
                }
            }
            let err = jsonrpc_error(
                Value::Null,
                -32600,
                format!(
                    "Invalid Request: line exceeded {} byte limit",
                    MAX_JSONRPC_LINE_BYTES
                ),
            );
            writeln!(out, "{err}")?;
            out.flush()?;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        if let Some(reply) = handle_jsonrpc_line(server, &line) {
            writeln!(out, "{reply}")?;
            out.flush()?;
        }
    }
    Ok(())
}
