//! Subprocess CLI integration tests for `agentlog`.
//!
//! Uses isolated synthetic multi-provider session fixtures inside `std::env::temp_dir()`.

#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("agentlog-it-{label}-{pid}-{n}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_agentlog(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_agentlog"))
        .args(args)
        .output()
        .expect("execute agentlog binary")
}

fn write_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, contents).expect("write fixture file");
}

/// Build a synthetic multi-provider session corpus (Claude, Codex, Antigravity, Gemini, Cursor)
/// including malformed lines and non-session noise.
fn populate_synthetic_corpus(root: &Path) {
    // 1. Claude Code JSONL (with text + tool_use blocks + malformed lines)
    let claude = concat!(
        r#"{"type":"summary","summary":"Zero-allocation Raft log replication","sessionId":"claude-raft-001","cwd":"/work/raft"}"#,
        "\n",
        "<<<CORRUPTED LINE THAT MUST BE SKIPPED>>>\n",
        r#"{"type":"user","sessionId":"claude-raft-001","cwd":"/work/raft","timestamp":"2026-05-01T09:00:00Z","message":{"role":"user","content":"Implement zero-allocation Raft log replication with checksum verification."}}"#,
        "\n",
        r#"{"type":"assistant","sessionId":"claude-raft-001","cwd":"/work/raft","timestamp":"2026-05-01T09:01:00Z","message":{"role":"assistant","content":[{"type":"text","text":"Let me inspect src/raft_log.rs and check the CRC32 frame header."},{"type":"tool_use","id":"toolu_1","name":"Read","input":{"file_path":"src/raft_log.rs"}},{"type":"tool_use","id":"toolu_2","name":"Grep","input":{"pattern":"crc32"}}]}}"#,
        "\n",
        r#"{"type":"user","sessionId":"claude-raft-001","cwd":"/work/raft","timestamp":"2026-05-01T09:02:00Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"frame_header: 16 bytes"}]}}"#,
        "\n",
        r#"{"type":"assistant","sessionId":"claude-raft-001","cwd":"/work/raft","timestamp":"2026-05-01T09:05:00Z","message":{"role":"assistant","content":[{"type":"text","text":"Added zero-copy slice borrowing and CRC32 frame validation to Raft log entries."},{"type":"tool_use","id":"toolu_3","name":"Edit","input":{"file_path":"src/raft_log.rs"}}]}}"#,
        "\n",
        r#"{"truncated_trailing_json":"#,
        "\n",
    );
    write_file(&root.join("claude/proj-a/raft.jsonl"), claude.as_bytes());

    // 2. Codex CLI JSONL (session_meta + response_item + function_call + event_msg)
    let codex = concat!(
        r#"{"type":"session_meta","timestamp":"2026-05-02T10:00:00Z","payload":{"id":"codex-sql-002","cwd":"/work/db"}}"#,
        "\n",
        r#"{"type":"response_item","timestamp":"2026-05-02T10:00:05Z","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Fix postgres migration deadlock when acquiring advisory locks in parallel workers."}]}}"#,
        "\n",
        r#"{"type":"event_msg","timestamp":"2026-05-02T10:00:05Z","payload":{"type":"user_message","message":"Fix postgres migration deadlock when acquiring advisory locks in parallel workers."}}"#,
        "\n",
        r#"{"type":"response_item","timestamp":"2026-05-02T10:01:00Z","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Checking lock ordering across migration transactions to eliminate the postgres deadlock."}]}}"#,
        "\n",
        r#"{"type":"response_item","timestamp":"2026-05-02T10:01:05Z","payload":{"type":"function_call","name":"shell_command","arguments":"{\"cmd\":\"cargo test\"}"}}"#,
        "\n",
        r#"{"type":"event_msg","timestamp":"2026-05-02T10:02:00Z","payload":{"type":"agent_message","message":"Sorted advisory lock keys deterministically; migration deadlock tests pass."}}"#,
        "\n",
    );
    write_file(
        &root.join("codex/2026/05/02/rollout-002.jsonl"),
        codex.as_bytes(),
    );

    // 3. Antigravity CLI JSONL (user_message, model_response, tool_call)
    let antigravity = concat!(
        r#"{"type":"user_message","session_id":"agy-bm25-003","cwd":"/work/search","timestamp":"2026-05-03T11:00:00Z","text":"Benchmark Okapi BM25 inverted index tokenization throughput."}"#,
        "\n",
        r#"{"type":"model_response","session_id":"agy-bm25-003","timestamp":"2026-05-03T11:01:00Z","text":"Profiling BM25 postings list construction and snippet extraction."}"#,
        "\n",
        r#"{"type":"tool_call","session_id":"agy-bm25-003","timestamp":"2026-05-03T11:01:10Z","name":"run_command"}"#,
        "\n",
    );
    write_file(
        &root.join(".gemini/antigravity-cli/brain/conv-3/transcript.jsonl"),
        antigravity.as_bytes(),
    );

    // 4. Gemini CLI JSON ({sessionId, messages})
    let gemini = r#"{
        "sessionId": "gemini-tls-004",
        "cwd": "/work/proxy",
        "startTime": "2026-05-04T12:00:00Z",
        "lastUpdated": "2026-05-04T12:04:00Z",
        "messages": [
            {
                "type": "user",
                "content": "Configure mutual TLS client certificate rotation without dropping active HTTP/2 streams.",
                "timestamp": "2026-05-04T12:00:00Z"
            },
            {
                "type": "gemini",
                "content": "Using ArcSwap around the rustls ServerConfig enables zero-downtime certificate reloads.",
                "timestamp": "2026-05-04T12:04:00Z",
                "toolCalls": [{"name": "write_file"}]
            }
        ]
    }"#;
    write_file(
        &root.join(".gemini/tmp/hash-abc/chats/session-004.json"),
        gemini.as_bytes(),
    );

    // 5. Cursor JSON ({id, messages})
    let cursor = r#"{
        "id": "cursor-css-005",
        "title": "Responsive dashboard grid",
        "workspace": "/work/ui",
        "createdAt": "2026-05-05T14:00:00Z",
        "messages": [
            {"role": "user", "text": "Fix sidebar collapse animation and postgres status badge alignment."},
            {"role": "assistant", "content": "Updated CSS grid template columns and badge flex alignment."}
        ]
    }"#;
    write_file(&root.join("cursor/chats/chat-005.json"), cursor.as_bytes());

    // 6. Unrelated config JSON (0 turns -> ignored cleanly)
    write_file(
        &root.join("settings.json"),
        br#"{"theme":"dark","telemetry":false}"#,
    );

    // 7. Non-UTF-8 binary garbage with .jsonl extension (skipped gracefully, never panics)
    write_file(
        &root.join("corrupt-binary.jsonl"),
        &[0xff, 0xfe, 0x00, 0x80],
    );
}

#[test]
fn cli_list_discovers_all_providers_and_filters() {
    let dir = TempDir::new("list");
    populate_synthetic_corpus(dir.path());
    let root_str = dir.path().to_str().unwrap();

    let out = run_agentlog(&["list", "--root", root_str, "--json"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(json["total"], 5);
    assert_eq!(json["shown"], 5);

    let sessions = json["sessions"].as_array().unwrap();
    // Sorted by most recent updated_at descending: cursor (May 5) -> gemini (May 4) -> agy (May 3) -> codex (May 2) -> claude (May 1)
    assert_eq!(sessions[0]["id"], "cursor-css-005");
    assert_eq!(sessions[1]["id"], "gemini-tls-004");
    assert_eq!(sessions[2]["id"], "agy-bm25-003");
    assert_eq!(sessions[3]["id"], "codex-sql-002");
    assert_eq!(sessions[4]["id"], "claude-raft-001");

    // Verify provider filter
    let filtered = run_agentlog(&[
        "list",
        "--root",
        root_str,
        "--provider",
        "antigravity",
        "--json",
    ]);
    assert!(filtered.status.success());
    let fjson: Value = serde_json::from_slice(&filtered.stdout).unwrap();
    assert_eq!(fjson["total"], 1);
    assert_eq!(fjson["sessions"][0]["id"], "agy-bm25-003");
    assert_eq!(fjson["sessions"][0]["provider"], "antigravity");

    // Verify limit
    let limited = run_agentlog(&["list", "--root", root_str, "--limit", "2", "--json"]);
    assert!(limited.status.success());
    let ljson: Value = serde_json::from_slice(&limited.stdout).unwrap();
    assert_eq!(ljson["total"], 5);
    assert_eq!(ljson["shown"], 2);

    // Invalid provider errors cleanly
    let bad = run_agentlog(&["list", "--root", root_str, "--provider", "nonexistent"]);
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown provider"));
}

#[test]
fn cli_search_bm25_ranking_accuracy_and_speed() {
    let dir = TempDir::new("search");
    populate_synthetic_corpus(dir.path());
    let root_str = dir.path().to_str().unwrap();

    // Query matches codex-sql-002 strongly ("postgres migration deadlock") and cursor-css-005 weakly ("postgres").
    let out = run_agentlog(&[
        "search",
        "postgres migration deadlock",
        "--root",
        root_str,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["total_sessions_indexed"], 5);
    let hits = json["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0]["session_id"], "codex-sql-002");
    assert_eq!(hits[0]["provider"], "codex");
    assert_eq!(hits[1]["session_id"], "cursor-css-005");
    assert!(hits[0]["score"].as_f64().unwrap() > hits[1]["score"].as_f64().unwrap());
    assert!(
        hits[0]["snippet"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("deadlock")
    );

    // Speed check: BM25 index + search must complete well under 50ms.
    let elapsed_us = json["elapsed_us"].as_u64().unwrap();
    assert!(
        elapsed_us < 50_000,
        "BM25 search exceeded 50ms budget: {elapsed_us} us"
    );

    // Multi-word unquoted search + human output includes provider, session ID, snippet, and elapsed time.
    let human = run_agentlog(&["search", "Raft", "CRC32", "replication", "--root", root_str]);
    assert!(human.status.success());
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("[claude]"));
    assert!(stdout.contains("claude-raft-001"));
    assert!(stdout.contains("µs") || stdout.contains("ms"));
    assert!(stdout.to_lowercase().contains("raft"));
}

#[test]
fn cli_show_supports_exact_and_prefix_matching() {
    let dir = TempDir::new("show");
    populate_synthetic_corpus(dir.path());
    let root_str = dir.path().to_str().unwrap();

    // Unique prefix match
    let out = run_agentlog(&["show", "claude-raft", "--root", root_str, "--json"]);
    assert!(out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["id"], "claude-raft-001");
    assert_eq!(json["provider"], "claude-code");
    assert_eq!(json["turns"].as_array().unwrap().len(), 4);

    // Human output
    let human = run_agentlog(&["show", "gemini-tls-004", "--root", root_str]);
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("Session:  gemini-tls-004"));
    assert!(text.contains("Provider: gemini"));
    assert!(text.contains("ArcSwap"));

    // Non-existent session fails with non-zero exit code
    let missing = run_agentlog(&["show", "does-not-exist", "--root", root_str]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("not found"));
}

#[test]
fn cli_resume_lossless_cross_provider_conversion_all_targets() {
    let dir = TempDir::new("resume");
    let export_dir = TempDir::new("resume-exports");
    populate_synthetic_corpus(dir.path());
    let root_str = dir.path().to_str().unwrap();

    // Load canonical original Claude session for exact comparison.
    let orig_out = run_agentlog(&["show", "claude-raft-001", "--root", root_str, "--json"]);
    assert!(orig_out.status.success());
    let orig_json: Value = serde_json::from_slice(&orig_out.stdout).unwrap();

    // 1. Markdown output to stdout (with --max-turns truncation check)
    let md_out = run_agentlog(&[
        "resume",
        "claude-raft-001",
        "--to",
        "markdown",
        "--max-turns",
        "2",
        "--root",
        root_str,
    ]);
    assert!(
        md_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&md_out.stderr)
    );
    let md = String::from_utf8_lossy(&md_out.stdout);
    assert!(md.contains("# Session Continuation Handoff"));
    assert!(md.contains("`claude-raft-001`"));
    assert!(md.contains("2 of 4 (2 earlier turn(s) omitted)"));
    assert!(md.contains("`Edit`"));
    assert!(md.contains("## Continuation Instructions"));

    // 2. Structured formats -> write atomically with --out, then re-parse via `agentlog show --root <file> --json`!
    let targets = [
        ("claude", "exported-claude.jsonl", "claude-code"),
        ("codex", "exported-codex.jsonl", "codex"),
        ("antigravity", "exported-agy.jsonl", "antigravity"),
        ("gemini", "exported-gemini.json", "gemini-cli"),
        ("json", "exported-canonical.json", "claude-code"),
    ];

    for (fmt, filename, expected_provider) in targets {
        let out_file = export_dir.path().join(filename);
        let out_file_str = out_file.to_str().unwrap();

        let res = run_agentlog(&[
            "resume",
            "claude-raft-001",
            "--to",
            fmt,
            "--max-turns",
            "40",
            "--root",
            root_str,
            "--out",
            out_file_str,
        ]);
        assert!(
            res.status.success(),
            "resume --to {fmt} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(out_file.exists(), "output file should exist for {fmt}");

        // Re-parse exported file directly through agentlog CLI without any provider hint directory!
        let re_parsed =
            run_agentlog(&["show", "claude-raft-001", "--root", out_file_str, "--json"]);
        assert!(
            re_parsed.status.success(),
            "re-parse failed for {fmt}: {}",
            String::from_utf8_lossy(&re_parsed.stderr)
        );
        let rt_json: Value = serde_json::from_slice(&re_parsed.stdout).unwrap();
        assert_eq!(
            rt_json["provider"], expected_provider,
            "provider mismatch for target {fmt}"
        );
        assert_eq!(rt_json["id"], orig_json["id"], "id mismatch for {fmt}");
        assert_eq!(
            rt_json["title"], orig_json["title"],
            "title mismatch for {fmt}"
        );
        assert_eq!(rt_json["cwd"], orig_json["cwd"], "cwd mismatch for {fmt}");
        assert_eq!(
            rt_json["turns"], orig_json["turns"],
            "turns not preserved losslessly for {fmt}"
        );
    }
}

#[test]
fn cli_stats_and_doctor_report_malformed_lines_and_skip_symlinks() {
    let dir = TempDir::new("security");
    let outside = TempDir::new("outside");
    populate_synthetic_corpus(dir.path());

    // Place a valid session outside `--root` and create both file and dir symlinks inside `--root`.
    let secret_file = outside.path().join("outside-session.jsonl");
    write_file(
        &secret_file,
        br#"{"type":"user","sessionId":"secret-symlink-999","timestamp":"2026-05-06T00:00:00Z","message":{"role":"user","content":"MUST NEVER BE FOLLOWED"}}"#,
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&secret_file, dir.path().join("linked-file.jsonl")).expect("create file symlink");
        symlink(outside.path(), dir.path().join("linked-dir")).expect("create dir symlink");
    }

    let root_str = dir.path().to_str().unwrap();

    // Symlinked session MUST NOT appear in list or search.
    let list_out = run_agentlog(&["list", "--root", root_str, "--json"]);
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["total"], 5);
    assert!(
        !String::from_utf8_lossy(&list_out.stdout).contains("secret-symlink-999"),
        "symlink target leaked into session list!"
    );

    // Stats report malformed lines (2 in claude fixture) and skipped symlinks (2 on Unix).
    let stats_out = run_agentlog(&["stats", "--root", root_str, "--json"]);
    assert!(stats_out.status.success());
    let stats_json: Value = serde_json::from_slice(&stats_out.stdout).unwrap();
    assert_eq!(stats_json["total_sessions"], 5);
    assert_eq!(stats_json["malformed_lines"], 2);
    #[cfg(unix)]
    assert_eq!(stats_json["symlinks_skipped"], 2);

    // Doctor reports diagnostics cleanly.
    let doc_out = run_agentlog(&["doctor", "--root", root_str, "--json"]);
    assert!(doc_out.status.success());
    let doc_json: Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["healthy"], true);
    assert_eq!(doc_json["total_sessions"], 5);
    assert_eq!(doc_json["malformed_lines"], 2);
    #[cfg(unix)]
    assert_eq!(doc_json["symlinks_skipped"], 2);

    // Refuse overwriting an existing symlink or writing under a symlink parent directory via `resume --out`.
    #[cfg(unix)]
    {
        let out_symlink = dir.path().join("linked-file.jsonl");
        let refuse = run_agentlog(&[
            "resume",
            "claude-raft-001",
            "--to",
            "markdown",
            "--root",
            root_str,
            "--out",
            out_symlink.to_str().unwrap(),
        ]);
        assert!(!refuse.status.success());
        assert!(String::from_utf8_lossy(&refuse.stderr).contains("symlink"));

        let out_under_symlink_dir = dir
            .path()
            .join("linked-dir")
            .join("nested")
            .join("handoff.md");
        let refuse_parent = run_agentlog(&[
            "resume",
            "claude-raft-001",
            "--to",
            "markdown",
            "--root",
            root_str,
            "--out",
            out_under_symlink_dir.to_str().unwrap(),
        ]);
        assert!(!refuse_parent.status.success());
        assert!(String::from_utf8_lossy(&refuse_parent.stderr).contains("symlink"));
        assert!(!outside.path().join("nested").exists());
    }

    // Doctor on a non-existent root returns WARN without crashing.
    let missing_root = dir.path().join("no-such-dir");
    let doc_missing = run_agentlog(&["doctor", "--root", missing_root.to_str().unwrap(), "--json"]);
    assert!(doc_missing.status.success());
    let dm_json: Value = serde_json::from_slice(&doc_missing.stdout).unwrap();
    assert_eq!(dm_json["healthy"], false);
    assert_eq!(dm_json["status"], "WARN");
}

#[test]
fn cli_enforces_16mib_file_cap_and_fast_bm25_at_scale() {
    let dir = TempDir::new("scale-and-cap");
    let root = dir.path();

    // Create 60 synthetic sessions across providers plus 1 oversized (>16 MiB) file.
    for i in 0..60 {
        let content = format!(
            "{{\"type\":\"user_message\",\"session_id\":\"bulk-{i:03}\",\"timestamp\":\"2026-06-01T10:{:02}:00Z\",\"text\":\"Synthetic session {i} working on distributed consensus module {i}.\"}}\n{{\"type\":\"model_response\",\"session_id\":\"bulk-{i:03}\",\"timestamp\":\"2026-06-01T10:{:02}:30Z\",\"text\":\"Verified invariants for partition {i}.\"}}\n",
            i % 60,
            i % 60
        );
        write_file(
            &root.join(format!("antigravity/s-{i:03}.jsonl")),
            content.as_bytes(),
        );
    }

    // Add a distinctive needle session.
    write_file(
        &root.join("codex/needle.jsonl"),
        concat!(
            r#"{"type":"session_meta","timestamp":"2026-06-02T00:00:00Z","payload":{"id":"needle-wal-01","cwd":"/work/wal"}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-06-02T00:00:01Z","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"Repair write-ahead log checksum mismatch during fsync recovery"}]}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-06-02T00:00:02Z","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Fixed CRC32C trailer verification on WAL segment replay."}]}}"#,
            "\n",
        )
        .as_bytes(),
    );

    // Create an oversized file (16 MiB + 64 bytes) using File::set_len (instant sparse file on APFS/ext4).
    let oversized_path = root.join("claude/oversized.jsonl");
    fs::create_dir_all(oversized_path.parent().unwrap()).unwrap();
    let f = fs::File::create(&oversized_path).unwrap();
    f.set_len((16 * 1024 * 1024 + 64) as u64).unwrap();

    let root_str = root.to_str().unwrap();

    let search_out = run_agentlog(&[
        "search",
        "write-ahead checksum fsync recovery",
        "--root",
        root_str,
        "--json",
    ]);
    assert!(
        search_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&search_out.stderr)
    );
    let sjson: Value = serde_json::from_slice(&search_out.stdout).unwrap();
    assert_eq!(sjson["total_sessions_indexed"], 61);
    assert_eq!(sjson["hits"][0]["session_id"], "needle-wal-01");
    let elapsed_us = sjson["elapsed_us"].as_u64().unwrap();
    assert!(
        elapsed_us < 50_000,
        "61-session BM25 search exceeded 50ms budget: {elapsed_us} us"
    );

    let stats_out = run_agentlog(&["stats", "--root", root_str, "--json"]);
    assert!(stats_out.status.success());
    let stjson: Value = serde_json::from_slice(&stats_out.stdout).unwrap();
    assert_eq!(stjson["total_sessions"], 61);
    assert_eq!(stjson["oversized_files"], 1);
}

#[test]
fn cli_resume_cross_provider_matrix_preserves_turns() {
    let dir = TempDir::new("matrix");
    let export_dir = TempDir::new("matrix-out");
    populate_synthetic_corpus(dir.path());
    let root_str = dir.path().to_str().unwrap();

    // Convert each source provider to a different target provider and verify round-trip turns.
    let pairs = [
        (
            "codex-sql-002",
            "claude",
            "codex-to-claude.jsonl",
            "claude-code",
        ),
        ("agy-bm25-003", "gemini", "agy-to-gemini.json", "gemini-cli"),
        ("gemini-tls-004", "codex", "gemini-to-codex.jsonl", "codex"),
        (
            "cursor-css-005",
            "antigravity",
            "cursor-to-agy.jsonl",
            "antigravity",
        ),
    ];

    for (session_id, target_fmt, file_name, expected_provider) in pairs {
        let orig_out = run_agentlog(&["show", session_id, "--root", root_str, "--json"]);
        assert!(orig_out.status.success());
        let orig: Value = serde_json::from_slice(&orig_out.stdout).unwrap();

        let out_path = export_dir.path().join(file_name);
        let out_str = out_path.to_str().unwrap();

        let res = run_agentlog(&[
            "resume", session_id, "--to", target_fmt, "--root", root_str, "--out", out_str,
        ]);
        assert!(
            res.status.success(),
            "{session_id} -> {target_fmt} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );

        let rt_out = run_agentlog(&["show", session_id, "--root", out_str, "--json"]);
        assert!(rt_out.status.success());
        let rt: Value = serde_json::from_slice(&rt_out.stdout).unwrap();
        assert_eq!(rt["provider"], expected_provider);
        assert_eq!(rt["id"], orig["id"]);
        // Verify role, text, and tool_calls match for every turn (timestamps may be synthesized if absent in source like Cursor).
        let orig_turns = orig["turns"].as_array().unwrap();
        let rt_turns = rt["turns"].as_array().unwrap();
        assert_eq!(orig_turns.len(), rt_turns.len());
        for (a, b) in orig_turns.iter().zip(rt_turns.iter()) {
            assert_eq!(a["role"], b["role"]);
            assert_eq!(a["text"], b["text"]);
            assert_eq!(a["tool_calls"], b["tool_calls"]);
        }
    }
}
