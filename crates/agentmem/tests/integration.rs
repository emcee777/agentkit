#![forbid(unsafe_code)]

use agentkit_core::time_hash::{format_utc_rfc3339, now_epoch_secs};
use agentmem::memory::{Memory, MemoryKind, compute_fingerprint};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("agentmem-e2e-{label}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn store_path(&self) -> PathBuf {
        self.root.join(".agentmem").join("memories.jsonl")
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn agentmem_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentmem")
}

fn run_cli(cwd: &Path, args: &[&str]) -> Output {
    Command::new(agentmem_bin())
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn agentmem binary")
}

fn stdout_json(out: &Output) -> Value {
    let raw = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&raw).unwrap_or_else(|e| {
        panic!(
            "expected valid JSON stdout (status={:?}, stderr={}): {e}\nstdout:\n{raw}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn cli_remember_dedup_exact_and_high_jaccard_and_force() {
    let ws = TempWorkspace::new("dedup");
    let store = ws.store_path();
    let store_s = store.to_str().unwrap();

    // 1. Store original memory
    let first = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "remember",
            "Always verify cargo clippy with deny warnings across all targets before committing",
            "--kind",
            "pitfall",
            "--tags",
            "rust,ci,quality",
            "--confidence",
            "0.92",
            "--evidence",
            "caught unused imports in integration tests",
            "--source",
            "ci-pipeline",
            "--json",
        ],
    );
    assert!(
        first.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let v1 = stdout_json(&first);
    assert_eq!(v1["status"], "stored");
    assert_eq!(v1["forced"], false);
    let original_id = v1["memory"]["id"].as_str().unwrap().to_string();
    assert!(original_id.starts_with("mem-"));

    // 2. Exact duplicate (different spacing & casing) -> refused with exit code 2
    let exact = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "remember",
            "  ALWAYS verify   cargo clippy with deny warnings across all targets before committing ",
            "--json",
        ],
    );
    assert_eq!(exact.status.code(), Some(2));
    let v_exact = stdout_json(&exact);
    assert_eq!(v_exact["status"], "duplicate");
    assert_eq!(v_exact["reason"], "exact_fingerprint");
    assert_eq!(v_exact["existing_id"], original_id);

    // 3. High-Jaccard near-duplicate (>= 0.78, same MemoryKind, high bigram overlap) -> refused with exit code 2
    let near = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "remember",
            "Always verify cargo clippy with deny warnings across all targets before merging",
            "--kind",
            "pitfall",
            "--json",
        ],
    );
    assert_eq!(near.status.code(), Some(2));
    let v_near = stdout_json(&near);
    assert_eq!(v_near["status"], "duplicate");
    assert_eq!(v_near["reason"], "high_similarity");
    assert_eq!(v_near["existing_id"], original_id);
    assert!(v_near["similarity"].as_f64().unwrap() >= 0.78);

    // 3b. Different MemoryKind near-duplicate is NOT refused by fuzzy Jaccard dedup
    let diff_kind = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "remember",
            "Always verify cargo clippy with deny warnings across all targets before merging",
            "--kind",
            "decision",
            "--json",
        ],
    );
    assert!(diff_kind.status.success());
    assert_eq!(stdout_json(&diff_kind)["status"], "stored");

    // 3c. Word-order inversion & numeric differences are NOT falsely refused
    for text in [
        "Prefer X over Y",
        "Prefer Y over X",
        "Use exit code 0",
        "Use exit code 2",
    ] {
        let res = run_cli(
            ws.path(),
            &[
                "--store", store_s, "remember", text, "--kind", "pattern", "--json",
            ],
        );
        assert!(res.status.success(), "should not refuse '{text}'");
        assert_eq!(stdout_json(&res)["status"], "stored");
    }

    // 4. --force overrides duplicate protection and creates a distinct ID
    let forced = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "remember",
            "Always verify cargo clippy with deny warnings across all targets before committing",
            "--force",
            "--json",
        ],
    );
    assert!(forced.status.success());
    let v_forced = stdout_json(&forced);
    assert_eq!(v_forced["status"], "stored");
    assert_eq!(v_forced["forced"], true);
    assert_ne!(v_forced["memory"]["id"].as_str().unwrap(), original_id);
}

#[test]
fn cli_recall_ranking_recency_confidence_and_future_timestamp_clamp() {
    let ws = TempWorkspace::new("ranking");
    let store = ws.store_path();
    fs::create_dir_all(store.parent().unwrap()).unwrap();

    let now = now_epoch_secs();
    let old_ts = now.saturating_sub(120 * 86_400);
    let fresh_ts = now.saturating_sub(600);
    let future_ts = now + 14 * 86_400;

    let old_content = "Use atomic temp file rename to avoid partial jsonl checkpoint corruption";
    let fresh_content =
        "Atomic temp file rename prevents partial jsonl checkpoint corruption on crash";
    let future_content = "Prefer explicit clock saturation when computing recency half life";

    let records = [
        Memory {
            id: "mem-old000000001".to_string(),
            kind: MemoryKind::Learning,
            content: old_content.to_string(),
            summary: old_content.to_string(),
            tags: vec!["storage".to_string()],
            confidence: 0.25,
            evidence: None,
            source: None,
            created_at: old_ts,
            created_iso: format_utc_rfc3339(old_ts),
            archived: false,
            fingerprint: compute_fingerprint(old_content),
        },
        Memory {
            id: "mem-fresh0000002".to_string(),
            kind: MemoryKind::Pattern,
            content: fresh_content.to_string(),
            summary: fresh_content.to_string(),
            tags: vec!["storage".to_string(), "durability".to_string()],
            confidence: 0.96,
            evidence: Some("crash-recovery benchmark".to_string()),
            source: None,
            created_at: fresh_ts,
            created_iso: format_utc_rfc3339(fresh_ts),
            archived: false,
            fingerprint: compute_fingerprint(fresh_content),
        },
        Memory {
            id: "mem-future000003".to_string(),
            kind: MemoryKind::Decision,
            content: future_content.to_string(),
            summary: future_content.to_string(),
            tags: vec!["time".to_string()],
            confidence: 0.9,
            evidence: None,
            source: None,
            created_at: future_ts,
            created_iso: format_utc_rfc3339(future_ts),
            archived: false,
            fingerprint: compute_fingerprint(future_content),
        },
    ];

    let jsonl = records
        .iter()
        .map(|m| serde_json::to_string(m).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&store, jsonl).unwrap();

    let store_s = store.to_str().unwrap();

    // Fresh + high confidence must outrank old + low confidence
    let out = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "recall",
            "atomic temp file rename jsonl checkpoint corruption",
            "--limit",
            "5",
            "--json",
        ],
    );
    assert!(out.status.success());
    let hits = stdout_json(&out);
    let arr = hits.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["memory"]["id"], "mem-fresh0000002");
    assert_eq!(arr[1]["memory"]["id"], "mem-old000000001");
    assert!(arr[0]["score"].as_f64().unwrap() > arr[1]["score"].as_f64().unwrap());

    // Kind + tag filtering
    let filtered = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "recall",
            "atomic rename",
            "--kind",
            "learning",
            "--tag",
            "storage",
            "--json",
        ],
    );
    assert!(filtered.status.success());
    let f_arr = stdout_json(&filtered);
    assert_eq!(f_arr.as_array().unwrap().len(), 1);
    assert_eq!(f_arr[0]["memory"]["id"], "mem-old000000001");

    // Future timestamp clamps age to 0.0 and recency_factor to exactly 1.0 (never NaN or >1.0)
    let future_out = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "recall",
            "clock saturation recency half life",
            "--json",
        ],
    );
    assert!(future_out.status.success());
    let future_hits = stdout_json(&future_out);
    assert_eq!(future_hits.as_array().unwrap().len(), 1);
    assert_eq!(future_hits[0]["memory"]["id"], "mem-future000003");
    assert_eq!(future_hits[0]["age_days"].as_f64().unwrap(), 0.0);
    assert_eq!(future_hits[0]["recency_factor"].as_f64().unwrap(), 1.0);
    assert!(future_hits[0]["score"].as_f64().unwrap().is_finite());
}

#[test]
fn cli_soft_archive_stats_and_export_markdown_and_json() {
    let ws = TempWorkspace::new("archive-export");
    let store = ws.store_path();
    let store_s = store.to_str().unwrap();

    let r1 = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "remember",
            "Keep serialization structs backwards compatible with serde defaults",
            "--kind",
            "decision",
            "--tags",
            "serde,compat",
            "--json",
        ],
    );
    assert!(r1.status.success());
    let id1 = stdout_json(&r1)["memory"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let r2 = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "remember",
            "Use bounded file reads to defend against FIFO stalls and giant logs",
            "--kind",
            "pattern",
            "--tags",
            "security,fs",
            "--json",
        ],
    );
    assert!(r2.status.success());

    // Archive first memory
    let arc = run_cli(ws.path(), &["--store", store_s, "archive", &id1, "--json"]);
    assert!(arc.status.success());
    let arc_json = stdout_json(&arc);
    assert_eq!(arc_json["memory"]["archived"], true);
    assert_eq!(arc_json["already_archived"], false);

    // Raw JSONL file MUST still contain both records (soft-delete, never hard-delete)
    let raw_lines: Vec<String> = fs::read_to_string(&store)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(raw_lines.len(), 2);

    // Default recall excludes archived memory
    let rec_active = run_cli(
        ws.path(),
        &["--store", store_s, "recall", "serde defaults", "--json"],
    );
    assert!(rec_active.status.success());
    assert_eq!(stdout_json(&rec_active).as_array().unwrap().len(), 0);

    // --include-archived finds it
    let rec_all = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "recall",
            "serde defaults",
            "--include-archived",
            "--json",
        ],
    );
    assert!(rec_all.status.success());
    let all_arr = stdout_json(&rec_all);
    assert_eq!(all_arr.as_array().unwrap().len(), 1);
    assert_eq!(all_arr[0]["memory"]["id"], id1);

    // stats --json
    let stats_out = run_cli(ws.path(), &["--store", store_s, "stats", "--json"]);
    assert!(stats_out.status.success());
    let stats = stdout_json(&stats_out);
    assert_eq!(stats["total"], 2);
    assert_eq!(stats["active"], 1);
    assert_eq!(stats["archived"], 1);

    // export markdown & json
    let md_out = run_cli(
        ws.path(),
        &["--store", store_s, "export", "--format", "markdown"],
    );
    assert!(md_out.status.success());
    let md_str = String::from_utf8_lossy(&md_out.stdout);
    assert!(md_str.contains("# Procedural Memory Export"));
    assert!(md_str.contains("bounded file reads"));
    assert!(!md_str.contains("serde defaults"));

    let json_all_out = run_cli(
        ws.path(),
        &[
            "--store",
            store_s,
            "export",
            "--format",
            "json",
            "--include-archived",
        ],
    );
    assert!(json_all_out.status.success());
    assert_eq!(stdout_json(&json_all_out).as_array().unwrap().len(), 2);
}

#[test]
fn cli_skills_scan_catches_malformed_broken_link_duplicate_and_budget_warning() {
    let ws = TempWorkspace::new("skills-scan");

    // Create default workspace roots: .claude/skills, .codex/skills, .agents/skills
    let s_valid_with_issues = ws.path().join(".claude/skills/perf-audit");
    let s_dup = ws.path().join(".codex/skills/perf-audit-dup");
    let s_malformed = ws.path().join(".agents/skills/malformed-fm");
    let s_empty = ws.path().join(".agents/skills/empty-body");
    fs::create_dir_all(&s_valid_with_issues).unwrap();
    fs::create_dir_all(&s_dup).unwrap();
    fs::create_dir_all(&s_malformed).unwrap();
    fs::create_dir_all(&s_empty).unwrap();

    fs::write(s_valid_with_issues.join("checklist.md"), "# Checklist\n").unwrap();
    let long_desc = "x".repeat(340);
    fs::write(
        s_valid_with_issues.join("SKILL.md"),
        format!(
            "---\nname: perf-audit\ndescription: {long_desc}\ntriggers: [benchmark, profiler]\nuser_invocable: true\ndisable-model-invocation: false\n---\n\nSee [ok](./checklist.md#s1) and [broken](./does-not-exist.md) and `[ignored](./inline.md)`.\n\n```\n[ignored-fence](./fenced.md)\n```\n"
        ),
    )
    .unwrap();

    fs::write(
        s_dup.join("skill.md"),
        "---\nname: perf-audit\ndescription: Duplicate skill in codex directory.\n---\n\nDuplicate body content.\n",
    )
    .unwrap();

    fs::write(
        s_malformed.join("SKILL.md"),
        "---\nname: broken-frontmatter\ndescription: missing closing delimiter\n",
    )
    .unwrap();

    fs::write(
        s_empty.join("SKILL.md"),
        "---\ndescription: Missing name and empty body.\n---\n",
    )
    .unwrap();

    // Symlink must NOT be followed on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = ws.path().join("external-skill");
        fs::create_dir_all(&outside).unwrap();
        fs::write(
            outside.join("SKILL.md"),
            "---\nname: symlinked-secret\ndescription: Should never be followed.\n---\n\nHidden.\n",
        )
        .unwrap();
        let link_dest = ws.path().join(".agents/skills/symlink-link");
        let _ = symlink(&outside, &link_dest);
    }

    // Run default workspace scan (no --dir flags)
    let out = run_cli(ws.path(), &["skills", "scan", "--json"]);
    assert!(out.status.success());
    let report = stdout_json(&out);

    assert_eq!(report["total_skills"], 4);
    assert!(report["error_count"].as_u64().unwrap() >= 5);
    assert!(report["warning_count"].as_u64().unwrap() >= 1);

    let all_codes: Vec<String> = report["skills"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|s| s["issues"].as_array().unwrap().iter())
        .map(|i| i["code"].as_str().unwrap().to_string())
        .collect();

    assert!(all_codes.contains(&"description_budget_exceeded".to_string()));
    assert!(all_codes.contains(&"broken_relative_link".to_string()));
    assert!(all_codes.contains(&"duplicate_skill_name".to_string()));
    assert!(all_codes.contains(&"unterminated_frontmatter".to_string()));
    assert!(all_codes.contains(&"missing_name".to_string()));
    assert!(all_codes.contains(&"missing_body".to_string()));

    // Verify symlinked skill was NOT discovered
    let all_names: Vec<&str> = report["skills"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["frontmatter"]["name"].as_str())
        .collect();
    assert!(!all_names.contains(&"symlinked-secret"));

    // --strict exits 2 when lint errors are present
    let strict = run_cli(ws.path(), &["skills", "scan", "--strict"]);
    assert_eq!(strict.status.code(), Some(2));
}

#[test]
fn cli_skills_rank_returns_exact_right_skill_first() {
    let ws = TempWorkspace::new("skills-rank");
    let root = ws.path().join("skills-pack");
    let specs = [
        (
            "sqlite-wal-recovery",
            "Recover corrupt SQLite WAL journals and verify PRAGMA integrity_check safely.",
            "[sqlite, wal recovery, database corruption]",
            "Always copy both .db and -wal files before running sqlite3 recovery steps.",
        ),
        (
            "graphql-schema-design",
            "Design backwards-compatible GraphQL schemas and cursor pagination.",
            "[graphql, schema, relay pagination]",
            "Avoid breaking field nullability changes in GraphQL production schemas.",
        ),
        (
            "kubernetes-network-policy",
            "Author default-deny Kubernetes NetworkPolicy manifests for multi-tenant namespaces.",
            "[kubernetes, netpol, pod firewall]",
            "Verify DNS egress on UDP 53 when enforcing default-deny egress policies.",
        ),
        (
            "rust-ffi-isolation",
            "Isolate foreign bindings behind safe Rust wrappers and audit safety invariants.",
            "[rust, ffi, bindgen]",
            "Prefer pure Rust crates before introducing any C recovery or FFI layer.",
        ),
    ];

    for (name, desc, triggers, body) in specs {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("SKILL.md"),
            format!(
                "---\nname: {name}\ndescription: {desc}\ntriggers: {triggers}\n---\n\n{body}\n"
            ),
        )
        .unwrap();
    }

    let out = run_cli(
        ws.path(),
        &[
            "skills",
            "rank",
            "Recover a damaged sqlite wal journal after sudden power loss",
            "--dir",
            root.to_str().unwrap(),
            "--limit",
            "3",
            "--json",
        ],
    );
    assert!(out.status.success());
    let report = stdout_json(&out);
    let results = report["results"].as_array().unwrap();
    assert!(!results.is_empty());
    assert!(results.len() <= 3);
    assert_eq!(results[0]["name"], "sqlite-wal-recovery");
    assert!(results[0]["name_score"].as_f64().unwrap() > 0.0);
    assert!(results[0]["triggers_score"].as_f64().unwrap() > 0.0);
}

#[test]
fn cli_mcp_stdio_jsonrpc_e2e_roundtrip() {
    let ws = TempWorkspace::new("mcp-e2e");
    let store = ws.store_path();
    let skills_dir = ws.path().join("mcp-skills");

    let s1 = skills_dir.join("cargo-release-hygiene");
    let s2 = skills_dir.join("css-grid-layout");
    fs::create_dir_all(&s1).unwrap();
    fs::create_dir_all(&s2).unwrap();
    fs::write(
        s1.join("SKILL.md"),
        "---\nname: cargo-release-hygiene\ndescription: Verify Cargo.lock, offline clippy, and semver before tagging a Rust crate release.\ntriggers: [cargo release, crate publish, rust tag]\n---\n\nRun cargo clippy --offline -- -D warnings and cargo test --offline.\n",
    )
    .unwrap();
    fs::write(
        s2.join("SKILL.md"),
        "---\nname: css-grid-layout\ndescription: Responsive CSS Grid patterns for dashboards.\ntriggers: [css, layout, grid]\n---\n\nUse minmax() and auto-fit for fluid cards.\n",
    )
    .unwrap();

    let mut child = Command::new(agentmem_bin())
        .current_dir(ws.path())
        .args([
            "mcp",
            "--store",
            store.to_str().unwrap(),
            "--skills-dir",
            skills_dir.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentmem mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let send_and_read = |stdin: &mut std::process::ChildStdin,
                         reader: &mut BufReader<std::process::ChildStdout>,
                         msg: Value|
     -> Value {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF from MCP server");
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("invalid JSON-RPC line '{line}': {e}"))
    };

    // 1. initialize
    let init = send_and_read(
        &mut stdin,
        &mut reader,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    );
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["serverInfo"]["name"], "agentmem");

    // 2. notification (produces NO response)
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .unwrap();
    stdin.flush().unwrap();

    // 3. ping (confirms notification didn't emit a stray response)
    let ping = send_and_read(
        &mut stdin,
        &mut reader,
        json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
    );
    assert_eq!(ping["id"], 2);

    // 4. tools/list
    let tools = send_and_read(
        &mut stdin,
        &mut reader,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
    );
    let tool_names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec!["remember", "recall", "archive_memory", "rank_skills"]
    );

    // 5. tools/call -> remember
    let rem = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "remember",
                "arguments": {
                    "content": "Always run offline cargo tests with isolated target directories",
                    "kind": "pattern",
                    "tags": ["rust", "cargo"],
                    "confidence": 0.95
                }
            }
        }),
    );
    assert_eq!(rem["result"]["isError"], false);
    let rem_body: Value =
        serde_json::from_str(rem["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rem_body["status"], "stored");
    let mem_id = rem_body["memory"]["id"].as_str().unwrap().to_string();

    // 6. tools/call -> remember duplicate
    let dup = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "remember",
                "arguments": {
                    "content": "Always run offline cargo tests with isolated target directories"
                }
            }
        }),
    );
    assert_eq!(dup["result"]["isError"], false);
    let dup_body: Value =
        serde_json::from_str(dup["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(dup_body["status"], "duplicate");
    assert_eq!(dup_body["existing_id"], mem_id);

    // 7. tools/call -> recall
    let rec = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "recall",
                "arguments": {
                    "query": "offline cargo target directories",
                    "limit": 5
                }
            }
        }),
    );
    assert_eq!(rec["result"]["isError"], false);
    let rec_body: Value =
        serde_json::from_str(rec["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rec_body["count"], 1);
    assert_eq!(rec_body["hits"][0]["memory"]["id"], mem_id);

    // 8. tools/call -> archive_memory
    let arc = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "archive_memory",
                "arguments": { "id": mem_id }
            }
        }),
    );
    assert_eq!(arc["result"]["isError"], false);
    let arc_body: Value =
        serde_json::from_str(arc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(arc_body["archived"], true);

    // 9. tools/call -> recall after archive returns 0 active hits
    let rec_after = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "recall",
                "arguments": { "query": "offline cargo target directories" }
            }
        }),
    );
    let rec_after_body: Value =
        serde_json::from_str(rec_after["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rec_after_body["count"], 0);

    // 10. tools/call -> rank_skills
    let rank = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "rank_skills",
                "arguments": {
                    "context": "prepare a rust crate publish with cargo release checks",
                    "limit": 3
                }
            }
        }),
    );
    assert_eq!(rank["result"]["isError"], false);
    let rank_body: Value =
        serde_json::from_str(rank["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rank_body["results"][0]["name"], "cargo-release-hygiene");

    // 11. H-7 E2E: rank_skills rejects host directory traversal (`dirs: ["/"]`)
    let traversal = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "rank_skills",
                "arguments": {
                    "context": "cargo release",
                    "dirs": ["/"]
                }
            }
        }),
    );
    assert_eq!(traversal["result"]["isError"], true);
    assert!(
        traversal["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("outside")
    );

    // 12. LOW E2E: limit == 0 is rejected in recall
    let zero_limit = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "recall",
                "arguments": {
                    "query": "cargo",
                    "limit": 0
                }
            }
        }),
    );
    assert_eq!(zero_limit["result"]["isError"], true);

    // Close stdin and ensure clean shutdown
    drop(stdin);
    let status = child.wait().expect("wait on agentmem mcp");
    assert!(status.success(), "MCP server exited with {status:?}");
}

#[test]
fn cli_doctor_reports_healthy_workspace() {
    let ws = TempWorkspace::new("doctor");
    let store = ws.store_path();
    let skill_dir = ws.path().join(".agents/skills/clean-skill");
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: clean-skill\ndescription: A clean, valid skill definition.\ntriggers: [clean]\n---\n\nFollow standard conventions.\n",
    )
    .unwrap();

    let out = run_cli(
        ws.path(),
        &[
            "--store",
            store.to_str().unwrap(),
            "doctor",
            "--dir",
            ws.path().join(".agents/skills").to_str().unwrap(),
            "--json",
        ],
    );
    assert!(out.status.success());
    let report = stdout_json(&out);
    assert_eq!(report["ok"], true);
    assert_eq!(report["store"]["healthy"], true);
    assert_eq!(report["skills"]["total_skills"], 1);
    assert_eq!(report["skills"]["valid_skills"], 1);
    assert_eq!(report["skills"]["error_count"], 0);
}
