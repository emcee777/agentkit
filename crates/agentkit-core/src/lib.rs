//! AgentKit Core — shared `#![forbid(unsafe_code)]` foundation across all AgentKit tools.

#![forbid(unsafe_code)]

pub mod agents;
pub mod bm25;
pub mod fs;
pub mod mcp;
pub mod time_hash;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn rfc3339_formatting_matches_epoch_milestones() {
        assert_eq!(time_hash::format_utc_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            time_hash::format_utc_rfc3339(1_700_000_000),
            "2023-11-14T22:13:20Z"
        );
    }

    #[test]
    fn normalize_lexical_path_preserves_leading_parent_dirs() {
        use std::path::{Path, PathBuf};
        assert_eq!(
            fs::normalize_lexical_path(Path::new("../..")),
            PathBuf::from("../..")
        );
        assert_eq!(
            fs::normalize_lexical_path(Path::new("../../etc/passwd")),
            PathBuf::from("../../etc/passwd")
        );
        assert_eq!(
            fs::normalize_lexical_path(Path::new("a/b/../c")),
            PathBuf::from("a/c")
        );
        assert_eq!(
            fs::normalize_lexical_path(Path::new("/a/../../etc")),
            PathBuf::from("/etc")
        );
    }

    #[test]
    fn mcp_rejects_malformed_jsonrpc_and_invalid_params() {
        let mut srv = EchoMcp;
        let non_obj = mcp::handle_jsonrpc_line(&mut srv, "123").unwrap();
        let v1: Value = serde_json::from_str(&non_obj).unwrap();
        assert_eq!(v1["error"]["code"], -32600);

        let bad_ver =
            mcp::handle_jsonrpc_line(&mut srv, r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#)
                .unwrap();
        let v2: Value = serde_json::from_str(&bad_ver).unwrap();
        assert_eq!(v2["error"]["code"], -32600);

        let missing_name = mcp::handle_jsonrpc_line(
            &mut srv,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{}}"#,
        )
        .unwrap();
        let v3: Value = serde_json::from_str(&missing_name).unwrap();
        assert_eq!(v3["error"]["code"], -32602);
    }

    #[test]
    fn bm25_ranks_most_relevant_doc_first() {
        let mut idx = bm25::Bm25Index::new();
        idx.add_document("d1", "rust async runtime and memory safety");
        idx.add_document("d2", "bash shell parser prevents rm rf root destruction");
        idx.add_document("d3", "python machine learning training loop");

        let hits = idx.search("shell parser rm destruction", 3);
        assert!(!hits.is_empty());
        assert_eq!(hits[0].id, "d2");
    }

    struct EchoMcp;
    impl mcp::McpServer for EchoMcp {
        fn server_name(&self) -> &str {
            "test-echo"
        }
        fn server_version(&self) -> &str {
            "1.0.0"
        }
        fn list_tools(&self) -> Vec<mcp::McpToolDef> {
            vec![mcp::McpToolDef {
                name: "echo".to_string(),
                description: "echo input".to_string(),
                input_schema: json!({"type": "object"}),
            }]
        }
        fn call_tool(&mut self, name: &str, arguments: Value) -> Result<Value, String> {
            if name == "echo" {
                Ok(arguments)
            } else {
                Err(format!("unknown tool {name}"))
            }
        }
    }

    #[test]
    fn mcp_jsonrpc_handshake_and_tool_call() {
        let mut srv = EchoMcp;
        let init = mcp::handle_jsonrpc_line(
            &mut srv,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .unwrap();
        let v: Value = serde_json::from_str(&init).unwrap();
        assert_eq!(v["result"]["serverInfo"]["name"], "test-echo");

        let list = mcp::handle_jsonrpc_line(
            &mut srv,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        )
        .unwrap();
        let vl: Value = serde_json::from_str(&list).unwrap();
        assert_eq!(vl["result"]["tools"][0]["name"], "echo");

        let call = mcp::handle_jsonrpc_line(
            &mut srv,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}"#,
        )
        .unwrap();
        let vc: Value = serde_json::from_str(&call).unwrap();
        assert_eq!(vc["result"]["isError"], false);
        assert!(
            vc["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("hi")
        );
    }

    #[test]
    fn mcp_oversized_line_drain_preserves_following_frame() {
        let mut srv = EchoMcp;
        let mut payload = vec![b'x'; mcp::MAX_JSONRPC_LINE_BYTES + 128];
        payload.push(b'\n');
        payload.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
        payload.push(b'\n');

        let mut reader = std::io::Cursor::new(payload);
        let mut out = Vec::new();
        mcp::run_stdio_loop(&mut srv, &mut reader, &mut out).unwrap();

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "expected error frame + ping reply: {text}");
        let v1: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v1["error"]["code"], -32600);
        let v2: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(v2["id"], 2);
        assert!(v2["result"].is_object());
    }
}
