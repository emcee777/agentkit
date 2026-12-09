#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "agentpost-e2e-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test workspace");
        Self { dir }
    }

    fn store_dir(&self) -> PathBuf {
        self.dir.join(".agentpost")
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agentpost")
}

fn run_cli(store: &Path, args: &[&str]) -> Output {
    Command::new(bin_path())
        .arg("--store")
        .arg(store)
        .args(args)
        .output()
        .expect("spawn agentpost CLI")
}

fn parse_stdout_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "stdout was not valid JSON ({e}):\nstdout:\n{text}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn cli_full_messaging_threads_and_ack_workflow() {
    let ws = TempWorkspace::new("cli-msg");
    let store = ws.store_dir();

    // Register two agents
    let reg_a = run_cli(
        &store,
        &[
            "register",
            "--name",
            "agent-alpha",
            "--role",
            "coder",
            "--model",
            "model-a",
            "--json",
        ],
    );
    assert!(reg_a.status.success());
    let reg_a_json = parse_stdout_json(&reg_a);
    assert_eq!(reg_a_json["name"], "agent-alpha");
    assert_eq!(reg_a_json["role"], "coder");

    let reg_b = run_cli(
        &store,
        &[
            "register",
            "--name",
            "agent-beta",
            "--role",
            "reviewer",
            "--model",
            "model-b",
        ],
    );
    assert!(reg_b.status.success());

    // `who --json` lists both agents
    let who = run_cli(&store, &["who", "--json"]);
    assert!(who.status.success());
    let agents = parse_stdout_json(&who);
    assert_eq!(agents.as_array().unwrap().len(), 2);

    // Send a high-importance threaded message
    let sent1 = run_cli(
        &store,
        &[
            "send",
            "--from",
            "agent-alpha",
            "--to",
            "agent-beta",
            "--subject",
            "Patch ready",
            "--body",
            "Implemented lease engine.",
            "--thread",
            "thr-lease-work",
            "--importance",
            "high",
            "--json",
        ],
    );
    assert!(sent1.status.success());
    let m1 = parse_stdout_json(&sent1);
    let m1_id = m1["id"].as_str().unwrap().to_string();
    assert_eq!(m1["thread_id"], "thr-lease-work");
    assert_eq!(m1["importance"], "high");

    // Send reply in same thread
    let sent2 = run_cli(
        &store,
        &[
            "send",
            "--from",
            "agent-beta",
            "--to",
            "agent-alpha",
            "--subject",
            "Re: Patch ready",
            "--body",
            "Reviewing now.",
            "--thread",
            "thr-lease-work",
            "--importance",
            "normal",
            "--json",
        ],
    );
    assert!(sent2.status.success());

    // Beta unread inbox has 1 message
    let inbox_before = run_cli(
        &store,
        &["inbox", "--agent", "agent-beta", "--unread", "--json"],
    );
    assert!(inbox_before.status.success());
    let inbox_msgs = parse_stdout_json(&inbox_before);
    assert_eq!(inbox_msgs.as_array().unwrap().len(), 1);
    assert_eq!(inbox_msgs[0]["id"], m1_id);

    // Thread view shows both messages in chronological order
    let thread_out = run_cli(&store, &["thread", "thr-lease-work", "--json"]);
    assert!(thread_out.status.success());
    let thread_msgs = parse_stdout_json(&thread_out);
    assert_eq!(thread_msgs.as_array().unwrap().len(), 2);
    assert_eq!(thread_msgs[0]["from"], "agent-alpha");
    assert_eq!(thread_msgs[1]["from"], "agent-beta");

    // Acknowledge m1
    let ack = run_cli(
        &store,
        &["ack", "--agent", "agent-beta", "--id", &m1_id, "--json"],
    );
    assert!(ack.status.success());
    let ack_json = parse_stdout_json(&ack);
    assert_eq!(ack_json["already_acked"], false);
    assert_eq!(ack_json["message"]["acked_by"], json!(["agent-beta"]));

    // Unread inbox for beta is now empty, while full inbox still shows m1
    let inbox_unread = run_cli(
        &store,
        &["inbox", "--agent", "agent-beta", "--unread", "--json"],
    );
    assert!(inbox_unread.status.success());
    assert_eq!(
        parse_stdout_json(&inbox_unread).as_array().unwrap().len(),
        0
    );

    let inbox_all = run_cli(&store, &["inbox", "--agent", "agent-beta", "--json"]);
    assert!(inbox_all.status.success());
    assert_eq!(parse_stdout_json(&inbox_all).as_array().unwrap().len(), 1);

    // Acking an unknown ID fails cleanly
    let bad_ack = run_cli(
        &store,
        &["ack", "--agent", "agent-beta", "--id", "msg-missing"],
    );
    assert!(!bad_ack.status.success());
}

#[test]
fn cli_leases_overlap_shared_expiry_gc_and_doctor() {
    let ws = TempWorkspace::new("cli-leases");
    let store = ws.store_dir();

    // Alpha reserves `./src/` -> canonicalizes to `src`
    let r1 = run_cli(
        &store,
        &[
            "reserve",
            "--agent",
            "alpha",
            "--paths",
            "./src/",
            "--ttl",
            "600",
            "--reason",
            "core refactor",
            "--json",
        ],
    );
    assert!(r1.status.success());
    let r1_json = parse_stdout_json(&r1);
    assert_eq!(r1_json["ok"], true);
    assert_eq!(r1_json["granted"][0]["path"], "src");
    let alpha_lease_id = r1_json["granted"][0]["id"].as_str().unwrap().to_string();

    // Beta attempting `src/lib.rs` MUST conflict with exit code 2 and structured conflict JSON
    let r_conflict = run_cli(
        &store,
        &[
            "reserve",
            "--agent",
            "beta",
            "--paths",
            "src/lib.rs",
            "--json",
        ],
    );
    assert_eq!(r_conflict.status.code(), Some(2));
    let conflict_json = parse_stdout_json(&r_conflict);
    assert_eq!(conflict_json["ok"], false);
    assert_eq!(
        conflict_json["conflicts"][0]["requested_path"],
        "src/lib.rs"
    );
    assert_eq!(
        conflict_json["conflicts"][0]["conflicting_lease"]["owner"],
        "alpha"
    );
    assert_eq!(
        conflict_json["conflicts"][0]["conflicting_lease"]["path"],
        "src"
    );

    // Beta attempting `src2/lib.rs` MUST SUCCEED (component boundary!)
    let r_src2 = run_cli(
        &store,
        &[
            "reserve",
            "--agent",
            "beta",
            "--paths",
            "src2/lib.rs",
            "--ttl",
            "600",
            "--json",
        ],
    );
    assert!(r_src2.status.success());
    assert_eq!(
        parse_stdout_json(&r_src2)["granted"][0]["path"],
        "src2/lib.rs"
    );

    // Path traversal escape `../outside` MUST be rejected
    let r_escape = run_cli(
        &store,
        &["reserve", "--agent", "beta", "--paths", "../outside"],
    );
    assert!(!r_escape.status.success());

    // Self-renewal by alpha preserves lease ID and extends TTL
    let r_renew = run_cli(
        &store,
        &[
            "reserve", "--agent", "alpha", "--paths", "src", "--ttl", "1200", "--json",
        ],
    );
    assert!(r_renew.status.success());
    let r_renew_json = parse_stdout_json(&r_renew);
    assert_eq!(r_renew_json["granted"][0]["id"], alpha_lease_id);

    // Shared leases on `docs` and `docs/readme.md` coexist
    let s1 = run_cli(
        &store,
        &[
            "reserve",
            "--agent",
            "reader-1",
            "--paths",
            "docs/readme.md",
            "--shared",
            "--json",
        ],
    );
    assert!(s1.status.success());
    let s2 = run_cli(
        &store,
        &[
            "reserve", "--agent", "reader-2", "--paths", "docs", "--shared", "--json",
        ],
    );
    assert!(s2.status.success());

    // Exclusive writer on `docs/readme.md` conflicts with BOTH shared leases
    let w_conflict = run_cli(
        &store,
        &[
            "reserve",
            "--agent",
            "writer-1",
            "--paths",
            "docs/readme.md",
            "--json",
        ],
    );
    assert_eq!(w_conflict.status.code(), Some(2));
    assert_eq!(
        parse_stdout_json(&w_conflict)["conflicts"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // List leases
    let leases_out = run_cli(&store, &["leases", "--json"]);
    assert!(leases_out.status.success());
    assert_eq!(parse_stdout_json(&leases_out).as_array().unwrap().len(), 4);

    // Release alpha's specific path and beta's --all
    let rel_alpha = run_cli(
        &store,
        &["release", "--agent", "alpha", "--paths", "./src/", "--json"],
    );
    assert!(rel_alpha.status.success());
    assert_eq!(parse_stdout_json(&rel_alpha)["released_count"], 1);

    let rel_beta = run_cli(&store, &["release", "--agent", "beta", "--all", "--json"]);
    assert!(rel_beta.status.success());
    assert_eq!(parse_stdout_json(&rel_beta)["released_count"], 1);

    // Inject an already-expired lease directly into leases.json and verify `gc` prunes it
    let leases_path = store.join("leases.json");
    let mut disk_leases: Vec<Value> =
        serde_json::from_str(&fs::read_to_string(&leases_path).unwrap()).unwrap();
    disk_leases.push(json!({
        "id": "lse-expired00001",
        "owner": "ghost",
        "path": "stale/file.rs",
        "exclusive": true,
        "reason": "expired test",
        "created_at": 1000,
        "expires_at": 1060
    }));
    fs::write(
        &leases_path,
        serde_json::to_string_pretty(&disk_leases).unwrap(),
    )
    .unwrap();

    // Doctor reports 1 expired lease and ok=true
    let doc_before = run_cli(&store, &["doctor", "--json"]);
    assert!(doc_before.status.success());
    let doc_json = parse_stdout_json(&doc_before);
    assert_eq!(doc_json["ok"], true);
    assert_eq!(doc_json["expired_leases"], 1);
    assert_eq!(doc_json["active_leases"], 2);

    // GC prunes the expired lease
    let gc = run_cli(&store, &["gc", "--json"]);
    assert!(gc.status.success());
    let gc_json = parse_stdout_json(&gc);
    assert_eq!(gc_json["pruned_count"], 1);
    assert_eq!(gc_json["active_count"], 2);

    // Multi-path batch reservation rolls back cleanly when any path conflicts
    let batch_fail = run_cli(
        &store,
        &[
            "reserve",
            "--agent",
            "writer-2",
            "--paths",
            "free/file.rs",
            "docs/guide.md",
            "--json",
        ],
    );
    assert_eq!(batch_fail.status.code(), Some(2));
    // Confirm `free/file.rs` was NOT left reserved
    let leases_after = run_cli(&store, &["leases", "--json"]);
    assert!(leases_after.status.success());
    assert_eq!(
        parse_stdout_json(&leases_after).as_array().unwrap().len(),
        2
    );

    // Human-readable output sanity checks (non-JSON modes)
    assert!(run_cli(&store, &["leases"]).status.success());
    assert!(run_cli(&store, &["doctor"]).status.success());
    assert!(run_cli(&store, &["who"]).status.success());
}

fn send_rpc(
    stdin: &mut std::process::ChildStdin,
    reader: &mut BufReader<std::process::ChildStdout>,
    req: Value,
) -> Value {
    writeln!(stdin, "{req}").expect("write JSON-RPC line");
    stdin.flush().expect("flush stdin");

    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read JSON-RPC response");
    assert!(n > 0, "MCP server closed stdout unexpectedly");
    serde_json::from_str(&line).expect("parse JSON-RPC response")
}

#[test]
fn cli_doctor_detects_corrupt_store_and_exits_nonzero() {
    let ws = TempWorkspace::new("cli-corrupt");
    let store = ws.store_dir();
    fs::create_dir_all(&store).unwrap();
    fs::write(store.join("messages.jsonl"), "{\"id\":1}\nnot-json\n").unwrap();

    let out = run_cli(&store, &["doctor", "--json"]);
    assert!(!out.status.success());
    let doc = parse_stdout_json(&out);
    assert_eq!(doc["ok"], false);
    assert!(!doc["issues"].as_array().unwrap().is_empty());
}

#[test]
fn live_mcp_stdio_jsonrpc_subprocess_end_to_end() {
    let ws = TempWorkspace::new("mcp-stdio");
    let store = ws.store_dir();

    let mut child = Command::new(bin_path())
        .arg("--store")
        .arg(&store)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentpost mcp");

    let mut stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);

    let parse_tool_text = |resp: &Value| -> Value {
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("MCP content[0].text");
        serde_json::from_str(text).expect("tool JSON content")
    };

    // 1. initialize
    let init = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "e2e-harness", "version": "1.0.0" }
            }
        }),
    );
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["serverInfo"]["name"], "agentpost");

    // 2. notifications/initialized (must produce NO output)
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    // 3. tools/list
    let tools_resp = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
    );
    assert_eq!(tools_resp["id"], 2);
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 8);
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(tool_names.contains(&"register_agent"));
    assert!(tool_names.contains(&"list_agents"));
    assert!(tool_names.contains(&"send_message"));
    assert!(tool_names.contains(&"check_inbox"));
    assert!(tool_names.contains(&"ack_message"));
    assert!(tool_names.contains(&"reserve_paths"));
    assert!(tool_names.contains(&"release_paths"));
    assert!(tool_names.contains(&"list_leases"));

    // 4. register_agent (alice & bob) + list_agents
    let reg_alice = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "register_agent",
                "arguments": {"name": "alice", "role": "builder", "model": "model-x"}
            }
        }),
    );
    assert_eq!(reg_alice["result"]["isError"], false);
    assert_eq!(parse_tool_text(&reg_alice)["name"], "alice");

    let reg_bob = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "register_agent",
                "arguments": {"name": "bob", "role": "auditor", "model": "model-y"}
            }
        }),
    );
    assert_eq!(reg_bob["result"]["isError"], false);

    let list_agents = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": { "name": "list_agents", "arguments": {} }
        }),
    );
    assert_eq!(list_agents["result"]["isError"], false);
    assert_eq!(parse_tool_text(&list_agents)["count"], 2);

    // 5. reserve_paths: alice reserves ./src/
    let res_alice = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "reserve_paths",
                "arguments": {
                    "agent": "alice",
                    "paths": ["./src/"],
                    "ttl_secs": 300,
                    "exclusive": true,
                    "reason": "editing module"
                }
            }
        }),
    );
    assert_eq!(res_alice["result"]["isError"], false);
    assert_eq!(parse_tool_text(&res_alice)["granted"][0]["path"], "src");

    // 6. reserve_paths conflict on second agent (bob tries src/lib.rs)
    let res_bob_conflict = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "reserve_paths",
                "arguments": {
                    "agent": "bob",
                    "paths": ["src/lib.rs"],
                    "ttl_secs": 300
                }
            }
        }),
    );
    assert_eq!(res_bob_conflict["result"]["isError"], true);
    let conflict_payload = parse_tool_text(&res_bob_conflict);
    assert_eq!(conflict_payload["error"], "lease_conflict");
    assert_eq!(
        conflict_payload["conflicts"][0]["requested_path"],
        "src/lib.rs"
    );
    assert_eq!(
        conflict_payload["conflicts"][0]["conflicting_lease"]["owner"],
        "alice"
    );

    // 7. reserve_paths non-overlapping sibling (bob reserves src2/lib.rs) + list_leases
    let res_bob_ok = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "reserve_paths",
                "arguments": {
                    "agent": "bob",
                    "paths": ["src2/lib.rs"]
                }
            }
        }),
    );
    assert_eq!(res_bob_ok["result"]["isError"], false);

    let list_leases = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 70,
            "method": "tools/call",
            "params": { "name": "list_leases", "arguments": {} }
        }),
    );
    assert_eq!(list_leases["result"]["isError"], false);
    assert_eq!(parse_tool_text(&list_leases)["count"], 2);

    // 8. send_message (alice -> bob)
    let send_msg = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "send_message",
                "arguments": {
                    "from": "alice",
                    "to": "bob",
                    "subject": "Handoff",
                    "body": "Please audit src2/lib.rs.",
                    "importance": "urgent"
                }
            }
        }),
    );
    assert_eq!(send_msg["result"]["isError"], false);
    let msg_payload = parse_tool_text(&send_msg);
    let msg_id = msg_payload["id"].as_str().unwrap().to_string();

    // 9. check_inbox (bob, unread)
    let inbox_before = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "check_inbox",
                "arguments": {"agent": "bob", "unread": true}
            }
        }),
    );
    assert_eq!(inbox_before["result"]["isError"], false);
    assert_eq!(parse_tool_text(&inbox_before)["count"], 1);

    // 10. ack_message (bob)
    let ack = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "ack_message",
                "arguments": {"agent": "bob", "id": msg_id}
            }
        }),
    );
    assert_eq!(ack["result"]["isError"], false);
    assert_eq!(parse_tool_text(&ack)["acknowledged"], true);

    // 11. check_inbox (bob, unread) is now 0
    let inbox_after = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "check_inbox",
                "arguments": {"agent": "bob", "unread": true}
            }
        }),
    );
    assert_eq!(inbox_after["result"]["isError"], false);
    assert_eq!(parse_tool_text(&inbox_after)["count"], 0);

    // 12. release_paths (alice releases src)
    let rel_alice = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "release_paths",
                "arguments": {"agent": "alice", "paths": ["src"]}
            }
        }),
    );
    assert_eq!(rel_alice["result"]["isError"], false);
    assert_eq!(parse_tool_text(&rel_alice)["released_count"], 1);

    // 13. Invalid tool name, limit: 0, strict JSON-RPC -32600/-32602, & unknown method
    let bad_limit = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 125,
            "method": "tools/call",
            "params": {"name": "check_inbox", "arguments": {"agent": "bob", "limit": 0}}
        }),
    );
    assert_eq!(bad_limit["result"]["isError"], true);

    let bad_tool = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}}
        }),
    );
    assert_eq!(bad_tool["result"]["isError"], true);

    let bad_version = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "id": 135,
            "method": "ping"
        }),
    );
    assert_eq!(bad_version["error"]["code"], -32600);

    let bad_args = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 136,
            "method": "tools/call",
            "params": {"name": "list_agents", "arguments": "not-an-object"}
        }),
    );
    assert_eq!(bad_args["error"]["code"], -32602);

    let bad_method = send_rpc(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "unknown/method"
        }),
    );
    assert_eq!(bad_method["error"]["code"], -32601);

    // Server still responds cleanly to ping after errors
    let ping = send_rpc(
        &mut stdin,
        &mut reader,
        json!({"jsonrpc": "2.0", "id": 15, "method": "ping"}),
    );
    assert_eq!(ping["id"], 15);
    assert!(ping["result"].is_object());

    // Close stdin cleanly and verify exit status 0 + empty stderr
    drop(stdin);
    let output = child.wait_with_output().expect("wait for mcp child");
    assert!(
        output.status.success(),
        "mcp server exited with {:?}, stderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected stderr from mcp server: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Verify CLI immediately observes the exact same store state written by MCP
    let cli_who = run_cli(&store, &["who", "--json"]);
    assert!(cli_who.status.success());
    assert_eq!(parse_stdout_json(&cli_who).as_array().unwrap().len(), 2);

    let cli_leases = run_cli(&store, &["leases", "--json"]);
    assert!(cli_leases.status.success());
    // Alice released `src`, so only bob's `src2/lib.rs` remains active
    let remaining_leases = parse_stdout_json(&cli_leases);
    assert_eq!(remaining_leases.as_array().unwrap().len(), 1);
    assert_eq!(remaining_leases[0]["owner"], "bob");
}
