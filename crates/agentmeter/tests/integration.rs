#![forbid(unsafe_code)]

use agentkit_core::time_hash::{format_utc_rfc3339, now_epoch_secs};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "agentmeter-it-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_agentmeter")
}

fn run_cli(args: &[&str], home: &Path, stdin_data: Option<&str>) -> Output {
    let mut cmd = Command::new(bin_path());
    cmd.args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("spawn agentmeter binary");
    if let Some(input) = stdin_data {
        let mut stdin = child.stdin.take().expect("open stdin");
        stdin.write_all(input.as_bytes()).expect("write hook stdin");
    }
    child.wait_with_output().expect("wait for agentmeter")
}

#[test]
fn report_multi_provider_usd_calculations_and_grouping() {
    let tmp = TempDirGuard::new("report");
    let home = tmp.path().join("home");
    let root = tmp.path().join("logs");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(root.join(".claude").join("projects").join("alpha")).unwrap();
    fs::create_dir_all(root.join(".codex").join("sessions")).unwrap();
    fs::create_dir_all(root.join(".gemini").join("tmp")).unwrap();

    let now = now_epoch_secs();
    let ts_today = format_utc_rfc3339(now);
    let ts_yesterday = format_utc_rfc3339(now.saturating_sub(86_400));

    // 1. Claude Sonnet 4.5: 1M in ($3) + 500k out ($7.50) + 2M cache_read ($0.60) + 1M cache_write ($3.75) = $14.85
    //    Includes duplicate streaming message.id to verify deduplication.
    fs::write(
        root.join(".claude")
            .join("projects")
            .join("alpha")
            .join("sess-c1.jsonl"),
        format!(
            concat!(
                "{{\"type\":\"assistant\",\"sessionId\":\"sess-c1\",\"cwd\":\"/work/repo-a\",\"timestamp\":\"{ts}\",\"message\":{{\"id\":\"msg_dedup\",\"model\":\"claude-sonnet-4-5-20250929\",\"usage\":{{\"input_tokens\":1000000,\"output_tokens\":100000,\"cache_read_input_tokens\":2000000,\"cache_creation_input_tokens\":1000000}}}}}}\n",
                "{{\"type\":\"assistant\",\"sessionId\":\"sess-c1\",\"cwd\":\"/work/repo-a\",\"timestamp\":\"{ts}\",\"message\":{{\"id\":\"msg_dedup\",\"model\":\"claude-sonnet-4-5-20250929\",\"usage\":{{\"input_tokens\":1000000,\"output_tokens\":500000,\"cache_read_input_tokens\":2000000,\"cache_creation_input_tokens\":1000000}}}}}}\n"
            ),
            ts = ts_today
        ),
    )
    .unwrap();

    // 2. Codex gpt-5-codex: 1M in ($1.25) + 100k out ($1.00) + 4M cached ($0.50) = $2.75
    fs::write(
        root.join(".codex").join("sessions").join("rollout.jsonl"),
        format!(
            concat!(
                "{{\"type\":\"session_meta\",\"payload\":{{\"id\":\"sess-x1\",\"cwd\":\"/work/repo-b\",\"model\":\"gpt-5-codex\"}}}}\n",
                "{{\"timestamp\":\"{ts}\",\"type\":\"event_msg\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"last_token_usage\":{{\"input_tokens\":1000000,\"cached_input_tokens\":4000000,\"output_tokens\":100000}}}}}}}}\n"
            ),
            ts = ts_today
        ),
    )
    .unwrap();

    // 3. Gemini 2.5 Pro: promptTokenCount=2M includes 1M cached ->
    //    1M uncached input ($1.25) + 200k candidates ($2.00) + 1M cached ($0.125) = $3.375
    fs::write(
        root.join(".gemini").join("tmp").join("session.json"),
        format!(
            r#"{{
                "sessionId": "sess-g1",
                "cwd": "/work/repo-c",
                "messages": [
                    {{
                        "timestamp": "{ts_yesterday}",
                        "modelVersion": "gemini-2.5-pro",
                        "usageMetadata": {{
                            "promptTokenCount": 2000000,
                            "candidatesTokenCount": 200000,
                            "cachedContentTokenCount": 1000000
                        }}
                    }}
                ]
            }}"#
        ),
    )
    .unwrap();

    // 4. Generic unknown model -> fallback estimated pricing ($3 in / $15 out): 1M in ($3) + 0 out = $3.00
    fs::write(
        root.join("generic.jsonl"),
        format!(
            r#"{{"provider":"custom","model":"exotic-unknown-v9","session_id":"sess-u1","project":"/work/repo-d","timestamp":"{ts_today}","usage":{{"input_tokens":1000000,"output_tokens":0}}}}"#
        ),
    )
    .unwrap();

    let out = run_cli(
        &[
            "report",
            "--days",
            "7",
            "--by",
            "provider",
            "--root",
            root.to_str().unwrap(),
            "--json",
        ],
        &home,
        None,
    );
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("valid report JSON");
    assert_eq!(report["files_scanned"], 4);
    assert_eq!(report["records_matched"], 4);
    assert_eq!(report["parse_errors"], 0);

    // Total USD = 14.85 + 2.75 + 3.375 + 3.00 = 23.975
    let total_usd = report["totals"]["total_usd"].as_f64().unwrap();
    assert!(
        (total_usd - 23.975).abs() < 1e-6,
        "expected $23.975, got {total_usd}"
    );
    assert_eq!(report["totals"]["has_estimated_pricing"], true);

    let buckets = report["buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 4);
    // Highest spender (claude = $14.85) sorted first
    assert_eq!(buckets[0]["key"], "claude");
    assert!((buckets[0]["total_usd"].as_f64().unwrap() - 14.85).abs() < 1e-6);

    // Also verify `--by day` and `--by project` and human table mode succeed cleanly.
    for dim in ["model", "day", "project", "session"] {
        let res = run_cli(
            &[
                "report",
                "--days",
                "7",
                "--by",
                dim,
                "--root",
                root.to_str().unwrap(),
            ],
            &home,
            None,
        );
        assert!(res.status.success());
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert!(stdout.contains("TOTAL"));
    }
}

#[test]
fn report_zero_tokens_and_empty_dir_never_produce_nan() {
    let tmp = TempDirGuard::new("zero-nan");
    let home = tmp.path().join("home");
    let empty_root = tmp.path().join("empty");
    let zero_root = tmp.path().join("zero");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&empty_root).unwrap();
    fs::create_dir_all(&zero_root).unwrap();

    let ts = format_utc_rfc3339(now_epoch_secs());
    fs::write(
        zero_root.join("zero.jsonl"),
        format!(
            r#"{{"provider":"claude","model":"claude-haiku-4-5","session_id":"s0","timestamp":"{ts}","usage":{{"input_tokens":0,"output_tokens":0}}}}"#
        ),
    )
    .unwrap();

    for root in [&empty_root, &zero_root] {
        let out = run_cli(
            &[
                "report",
                "--days",
                "7",
                "--root",
                root.to_str().unwrap(),
                "--json",
            ],
            &home,
            None,
        );
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains("NaN"));
        let v: Value = serde_json::from_str(&text).expect("valid JSON");
        assert_eq!(v["totals"]["cache_hit_ratio"].as_f64(), Some(0.0));
        assert_eq!(v["totals"]["total_usd"].as_f64(), Some(0.0));
    }
}

#[test]
fn pricing_toml_override_applies_to_pricing_and_report() {
    let tmp = TempDirGuard::new("pricing-override");
    let home = tmp.path().join("home");
    let root = tmp.path().join("logs");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&root).unwrap();

    let override_path = tmp.path().join("pricing.toml");
    fs::write(
        &override_path,
        r#"
[models."claude-sonnet-4-5"]
provider = "claude"
input_per_m = 10.0
output_per_m = 20.0
cache_read_per_m = 1.0
cache_write_per_m = 10.0
"#,
    )
    .unwrap();

    let ts = format_utc_rfc3339(now_epoch_secs());
    fs::write(
        root.join("usage.jsonl"),
        format!(
            r#"{{"provider":"claude","model":"claude-sonnet-4-5","session_id":"sp1","timestamp":"{ts}","usage":{{"input_tokens":1000000,"output_tokens":500000}}}}"#
        ),
    )
    .unwrap();

    let pricing_out = run_cli(
        &[
            "pricing",
            "--pricing",
            override_path.to_str().unwrap(),
            "--model",
            "claude-sonnet-4-5-20250929",
            "--json",
        ],
        &home,
        None,
    );
    assert!(pricing_out.status.success());
    let pv: Value = serde_json::from_slice(&pricing_out.stdout).unwrap();
    assert_eq!(pv["from_override"], true);
    assert!((pv["rate"]["input_per_m"].as_f64().unwrap() - 10.0).abs() < 1e-9);

    let report_out = run_cli(
        &[
            "report",
            "--days",
            "7",
            "--root",
            root.to_str().unwrap(),
            "--pricing",
            override_path.to_str().unwrap(),
            "--json",
        ],
        &home,
        None,
    );
    assert!(report_out.status.success());
    let rv: Value = serde_json::from_slice(&report_out.stdout).unwrap();
    // 1M * $10 + 0.5M * $20 = $20.00
    assert!((rv["totals"]["total_usd"].as_f64().unwrap() - 20.0).abs() < 1e-6);
}

#[test]
fn guard_circuit_breaker_allow_warn_deny_across_claude_codex_antigravity_and_more() {
    let tmp = TempDirGuard::new("guard");
    let home = tmp.path().join("home");
    let root = tmp.path().join("logs");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&root).unwrap();

    let ts_today = format_utc_rfc3339(now_epoch_secs());
    // Seed $8.50 of spend today in session "sess-hot":
    // claude-sonnet-4-5: 1M in ($3.00) + 366,667 out ($5.500005) ~= $8.50
    fs::write(
        root.join("today.jsonl"),
        format!(
            r#"{{"type":"assistant","sessionId":"sess-hot","timestamp":"{ts_today}","message":{{"model":"claude-sonnet-4-5","usage":{{"input_tokens":1000000,"output_tokens":366667}}}}}}"#
        ),
    )
    .unwrap();

    let claude_in = r#"{"hook_event_name":"PreToolUse","session_id":"sess-hot","tool_name":"Bash","tool_input":{"command":"cargo test"}}"#;
    let codex_in = r#"{"session_id":"sess-hot","turn_id":"turn-123","tool_name":"Bash","tool_input":{"command":"cargo test"}}"#;
    let agy_in = r#"{"conversationId":"sess-hot","toolCall":{"name":"run_command","args":{"CommandLine":"cargo test"}}}"#;
    let gemini_in = r#"{"hook_event_name":"BeforeTool","session_id":"sess-hot","tool_name":"run_shell_command","tool_input":{"command":"cargo test"}}"#;
    let cursor_in = r#"{"session_id":"sess-hot","command":"cargo test","cwd":"/work/repo"}"#;
    let copilot_in =
        r#"{"sessionId":"sess-hot","toolName":"bash","toolArgs":"{\"command\":\"cargo test\"}"}"#;

    // 1. ALLOW ($8.50 < $50 daily cap, < $20 session cap -> 17% & 42.5% < 80%)
    let allow_claude = run_cli(
        &[
            "guard",
            "--daily-cap",
            "50",
            "--session-cap",
            "20",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(claude_in),
    );
    assert_eq!(allow_claude.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&allow_claude.stdout)
            .trim()
            .is_empty()
    );

    let allow_agy = run_cli(
        &[
            "guard",
            "--daily-cap",
            "50",
            "--session-cap",
            "20",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(agy_in),
    );
    assert_eq!(allow_agy.status.code(), Some(0));
    let agy_allow_json: Value = serde_json::from_slice(&allow_agy.stdout).unwrap();
    assert_eq!(agy_allow_json["decision"], "allow");
    assert_eq!(agy_allow_json.as_object().unwrap().len(), 1);

    // 2. WARN ($8.50 / $10.00 = 85% >= 80% warn_pct)
    let warn_claude = run_cli(
        &[
            "guard",
            "--daily-cap",
            "10",
            "--session-cap",
            "20",
            "--warn-pct",
            "80",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(claude_in),
    );
    assert_eq!(warn_claude.status.code(), Some(0));
    let wc_json: Value = serde_json::from_slice(&warn_claude.stdout).unwrap();
    assert!(
        wc_json["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("BUDGET WARNING")
    );

    // Codex must NOT emit unknown stdout fields on WARN
    let warn_codex = run_cli(
        &[
            "guard",
            "--daily-cap",
            "10",
            "--session-cap",
            "20",
            "--warn-pct",
            "80",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(codex_in),
    );
    assert_eq!(warn_codex.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&warn_codex.stdout)
            .trim()
            .is_empty()
    );
    assert!(String::from_utf8_lossy(&warn_codex.stderr).contains("AGENTMETER WARN"));

    // 3. DENY ($8.50 >= $5.00 daily cap) across ALL 6 protocols!
    // 3a. Claude Code
    let deny_claude = run_cli(
        &[
            "guard",
            "--daily-cap",
            "5",
            "--session-cap",
            "10",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(claude_in),
    );
    assert_eq!(deny_claude.status.code(), Some(0));
    let dc: Value = serde_json::from_slice(&deny_claude.stdout).unwrap();
    assert_eq!(dc["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(dc["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        dc["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("SPEND CIRCUIT-BREAKER")
    );

    // 3b. Codex CLI — STRICT 3-field `hookSpecificOutput`, exit 0!
    let deny_codex = run_cli(
        &[
            "guard",
            "--daily-cap",
            "5",
            "--session-cap",
            "10",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(codex_in),
    );
    assert_eq!(deny_codex.status.code(), Some(0));
    let dx: Value = serde_json::from_slice(&deny_codex.stdout).unwrap();
    assert_eq!(dx.as_object().unwrap().len(), 1);
    let hso = dx["hookSpecificOutput"].as_object().unwrap();
    assert_eq!(hso.len(), 3);
    assert_eq!(hso["hookEventName"], "PreToolUse");
    assert_eq!(hso["permissionDecision"], "deny");
    assert!(
        hso["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("daily spend")
    );

    // 3c. Antigravity CLI — STRICT camelCase 2-field `decision` / `reason` ONLY, exit 0!
    let deny_agy = run_cli(
        &[
            "guard",
            "--daily-cap",
            "5",
            "--session-cap",
            "10",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(agy_in),
    );
    assert_eq!(deny_agy.status.code(), Some(0));
    let da: Value = serde_json::from_slice(&deny_agy.stdout).unwrap();
    assert_eq!(da.as_object().unwrap().len(), 2);
    assert_eq!(da["decision"], "deny");
    assert!(
        da["reason"]
            .as_str()
            .unwrap()
            .contains("SPEND CIRCUIT-BREAKER")
    );

    // 3d. Gemini CLI
    let deny_gemini = run_cli(
        &[
            "guard",
            "--daily-cap",
            "50",
            "--session-cap",
            "5",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(gemini_in),
    );
    assert_eq!(deny_gemini.status.code(), Some(0));
    let dg: Value = serde_json::from_slice(&deny_gemini.stdout).unwrap();
    assert_eq!(dg["decision"], "deny");
    assert!(dg["reason"].as_str().unwrap().contains("sess-hot"));
    assert!(dg["systemMessage"].as_str().is_some());

    // 3e. Cursor
    let deny_cursor = run_cli(
        &[
            "guard",
            "--daily-cap",
            "5",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(cursor_in),
    );
    assert_eq!(deny_cursor.status.code(), Some(0));
    let dcur: Value = serde_json::from_slice(&deny_cursor.stdout).unwrap();
    assert_eq!(dcur["permission"], "deny");
    assert!(dcur["agent_message"].as_str().is_some());

    // 3f. Copilot
    let deny_copilot = run_cli(
        &[
            "guard",
            "--daily-cap",
            "5",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(copilot_in),
    );
    assert_eq!(deny_copilot.status.code(), Some(0));
    let dcop: Value = serde_json::from_slice(&deny_copilot.stdout).unwrap();
    assert_eq!(dcop["permissionDecision"], "deny");
    assert!(dcop["permissionDecisionReason"].as_str().is_some());

    // 3g. Generic fallback exits 2 + stderr on deny
    let deny_generic = run_cli(
        &[
            "guard",
            "--daily-cap",
            "5",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some("{}"),
    );
    assert_eq!(deny_generic.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&deny_generic.stdout)
            .trim()
            .is_empty()
    );
    assert!(String::from_utf8_lossy(&deny_generic.stderr).contains("AGENTMETER DENY"));
}

#[test]
fn profile_save_switch_permissions_and_zero_secret_leakage() {
    let tmp = TempDirGuard::new("profiles");
    let home = tmp.path().join("home");
    let store = tmp.path().join("store");
    fs::create_dir_all(home.join(".claude")).unwrap();

    let canary_work = "sk-ant-CANARY-WORK-SECRET-987654321";
    let canary_personal = "sk-ant-CANARY-PERSONAL-SECRET-123456789";

    let creds_work = format!(r#"{{"oauthToken":"{canary_work}"}}"#);
    let creds_personal = format!(r#"{{"oauthToken":"{canary_personal}"}}"#);

    let live_creds = home.join(".claude").join(".credentials.json");
    let live_settings = home.join(".claude").join("settings.json");

    fs::write(&live_creds, &creds_work).unwrap();
    fs::write(&live_settings, r#"{"model":"claude-opus-4-6"}"#).unwrap();

    // 1. Save "work" profile
    let save_work = run_cli(
        &[
            "profile",
            "save",
            "--provider",
            "claude",
            "--name",
            "work",
            "--store",
            store.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ],
        &home,
        None,
    );
    assert!(
        save_work.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&save_work.stderr)
    );
    assert_no_secret_leak(&save_work, &[canary_work, canary_personal, "CANARY"]);

    // 2. Replace live credentials with "personal" and save "personal" profile
    fs::write(&live_creds, &creds_personal).unwrap();
    fs::write(&live_settings, r#"{"model":"claude-sonnet-4-5"}"#).unwrap();

    let save_personal = run_cli(
        &[
            "profile",
            "save",
            "--provider",
            "claude",
            "--name",
            "personal",
            "--store",
            store.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
            "--json",
        ],
        &home,
        None,
    );
    assert!(save_personal.status.success());
    assert_no_secret_leak(&save_personal, &[canary_work, canary_personal, "CANARY"]);

    // 3. List & status (both human and JSON) — must NEVER leak secrets
    for extra in [&[][..], &["--json"][..]] {
        let mut list_args = vec![
            "profile",
            "list",
            "--provider",
            "claude",
            "--store",
            store.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ];
        list_args.extend_from_slice(extra);
        let list_out = run_cli(&list_args, &home, None);
        assert!(list_out.status.success());
        assert_no_secret_leak(&list_out, &[canary_work, canary_personal, "CANARY"]);

        let mut status_args = vec![
            "profile",
            "status",
            "--provider",
            "claude",
            "--store",
            store.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ];
        status_args.extend_from_slice(extra);
        let status_out = run_cli(&status_args, &home, None);
        assert!(status_out.status.success());
        assert_no_secret_leak(&status_out, &[canary_work, canary_personal, "CANARY"]);
    }

    // 4. Switch back to "work"
    let use_work = run_cli(
        &[
            "profile",
            "use",
            "--provider",
            "claude",
            "--name",
            "work",
            "--store",
            store.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ],
        &home,
        None,
    );
    assert!(use_work.status.success());
    assert_no_secret_leak(&use_work, &[canary_work, canary_personal, "CANARY"]);

    // Confirm live credential & settings were atomically restored to "work"
    assert_eq!(fs::read_to_string(&live_creds).unwrap(), creds_work);
    assert_eq!(
        fs::read_to_string(&live_settings).unwrap(),
        r#"{"model":"claude-opus-4-6"}"#
    );

    // Confirm 0600 permissions on stored snapshot, manifest, active pointer, AND restored live files
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let paths_to_check = [
            store
                .join("claude")
                .join("work")
                .join("files")
                .join(".claude")
                .join(".credentials.json"),
            store.join("claude").join("work").join("manifest.json"),
            store.join("claude").join("active.json"),
            live_creds.clone(),
            live_settings.clone(),
        ];
        for p in paths_to_check {
            let mode = fs::metadata(&p)
                .unwrap_or_else(|e| panic!("stat {}: {e}", p.display()))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode,
                0o600,
                "expected 0600 on {}, got {:04o}",
                p.display(),
                mode
            );
        }
    }

    // 5. Reject unsafe traversal profile names
    let bad = run_cli(
        &[
            "profile",
            "save",
            "--provider",
            "claude",
            "--name",
            "../escape",
            "--store",
            store.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ],
        &home,
        None,
    );
    assert!(!bad.status.success());

    // 6. Doctor reports healthy on clean 0600 store, and flags loosened permissions
    let doc_ok = run_cli(
        &[
            "doctor",
            "--store",
            store.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
            "--json",
        ],
        &home,
        None,
    );
    assert!(doc_ok.status.success());
    let dv: Value = serde_json::from_slice(&doc_ok.stdout).unwrap();
    assert_eq!(dv["healthy"], true);
    assert_eq!(dv["saved_profiles"], 2);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let snap_file = store
            .join("claude")
            .join("work")
            .join("files")
            .join(".claude")
            .join(".credentials.json");
        fs::set_permissions(&snap_file, fs::Permissions::from_mode(0o644)).unwrap();

        let doc_bad = run_cli(
            &[
                "doctor",
                "--store",
                store.to_str().unwrap(),
                "--home",
                home.to_str().unwrap(),
                "--json",
            ],
            &home,
            None,
        );
        assert_eq!(doc_bad.status.code(), Some(1));
        let dv_bad: Value = serde_json::from_slice(&doc_bad.stdout).unwrap();
        assert_eq!(dv_bad["healthy"], false);
        assert!(
            !dv_bad["insecure_permission_findings"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    // 7. Delete profile "personal" (also exercises --home consistency flag)
    let del = run_cli(
        &[
            "profile",
            "delete",
            "--provider",
            "claude",
            "--name",
            "personal",
            "--store",
            store.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
        ],
        &home,
        None,
    );
    assert!(del.status.success());
    assert_no_secret_leak(&del, &[canary_work, canary_personal, "CANARY"]);
}

#[test]
fn guard_fails_closed_with_exit_2_on_malformed_json_oversized_stdin_and_broken_pricing() {
    let tmp = TempDirGuard::new("guard-fail-closed");
    let home = tmp.path().join("home");
    let root = tmp.path().join("logs");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&root).unwrap();

    // 1. Malformed hook JSON -> fail closed with exit 2
    let malformed = run_cli(
        &[
            "guard",
            "--daily-cap",
            "10",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some("{not-valid-json"),
    );
    assert_eq!(malformed.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("invalid hook JSON"));

    // 2. Broken pricing.toml -> fail closed with exit 2
    let bad_pricing = tmp.path().join("broken-pricing.toml");
    fs::write(
        &bad_pricing,
        "[models.\"x\"]\ninput_per_m = -5.0\noutput_per_m = 1.0\n",
    )
    .unwrap();
    let broken = run_cli(
        &[
            "guard",
            "--daily-cap",
            "10",
            "--root",
            root.to_str().unwrap(),
            "--pricing",
            bad_pricing.to_str().unwrap(),
        ],
        &home,
        Some(r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#),
    );
    assert_eq!(broken.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&broken.stderr).contains("invalid pricing rate"));

    // 3. Oversized stdin (> 2 MiB) -> fail closed with exit 2
    let huge = format!("{{\"pad\":\"{}\"}}", "a".repeat(2 * 1024 * 1024 + 64));
    let oversized = run_cli(
        &[
            "guard",
            "--daily-cap",
            "10",
            "--root",
            root.to_str().unwrap(),
        ],
        &home,
        Some(&huge),
    );
    assert_eq!(oversized.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&oversized.stderr).contains("exceeded maximum"));
}

#[test]
fn report_maps_antigravity_nested_under_dot_gemini_correctly() {
    let tmp = TempDirGuard::new("agy-path");
    let home = tmp.path().join("home");
    let agy_dir = tmp
        .path()
        .join("logs")
        .join(".gemini")
        .join("antigravity-cli")
        .join("brain")
        .join("conv-1");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&agy_dir).unwrap();

    let ts = format_utc_rfc3339(now_epoch_secs());
    fs::write(
        agy_dir.join("turn.json"),
        format!(
            r#"{{"sessionId":"conv-1","timestamp":"{ts}","model":"gemini-3-pro","usageMetadata":{{"promptTokenCount":1000,"candidatesTokenCount":200,"cachedContentTokenCount":400}}}}"#
        ),
    )
    .unwrap();

    let out = run_cli(
        &[
            "report",
            "--days",
            "7",
            "--by",
            "provider",
            "--root",
            tmp.path().join("logs").to_str().unwrap(),
            "--json",
        ],
        &home,
        None,
    );
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let buckets = v["buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0]["key"], "antigravity");
    // Uncached input = 1000 - 400 = 600, cached = 400
    assert_eq!(buckets[0]["input_tokens"], 600);
    assert_eq!(buckets[0]["cache_read_tokens"], 400);
}

fn assert_no_secret_leak(output: &Output, forbidden: &[&str]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in forbidden {
        assert!(
            !stdout.contains(secret),
            "SECRET LEAKED TO STDOUT: found '{secret}' in:\n{stdout}"
        );
        assert!(
            !stderr.contains(secret),
            "SECRET LEAKED TO STDERR: found '{secret}' in:\n{stderr}"
        );
    }
}

#[test]
fn report_days_filter_and_full_pricing_table_cli() {
    let tmp = TempDirGuard::new("days-pricing");
    let home = tmp.path().join("home");
    let root = tmp.path().join("logs");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&root).unwrap();

    let now = now_epoch_secs();
    let ts_now = format_utc_rfc3339(now);
    let ts_old = format_utc_rfc3339(now.saturating_sub(30 * 86_400));

    fs::write(
        root.join("mixed.jsonl"),
        format!(
            concat!(
                "{{\"provider\":\"claude\",\"model\":\"claude-opus-4-6\",\"session_id\":\"s-new\",\"timestamp\":\"{ts_now}\",\"usage\":{{\"input_tokens\":1000000,\"output_tokens\":0}}}}\n",
                "{{\"provider\":\"claude\",\"model\":\"claude-opus-4-6\",\"session_id\":\"s-old\",\"timestamp\":\"{ts_old}\",\"usage\":{{\"input_tokens\":1000000,\"output_tokens\":0}}}}\n"
            ),
            ts_now = ts_now,
            ts_old = ts_old
        ),
    )
    .unwrap();

    let seven_day = run_cli(
        &[
            "report",
            "--days",
            "7",
            "--root",
            root.to_str().unwrap(),
            "--json",
        ],
        &home,
        None,
    );
    assert!(seven_day.status.success());
    let v7: Value = serde_json::from_slice(&seven_day.stdout).unwrap();
    assert_eq!(v7["records_matched"], 1);
    assert!((v7["totals"]["total_usd"].as_f64().unwrap() - 5.0).abs() < 1e-6);

    let all_time = run_cli(
        &[
            "report",
            "--days",
            "0",
            "--root",
            root.to_str().unwrap(),
            "--json",
        ],
        &home,
        None,
    );
    assert!(all_time.status.success());
    let vall: Value = serde_json::from_slice(&all_time.stdout).unwrap();
    assert_eq!(vall["records_matched"], 2);
    assert!((vall["totals"]["total_usd"].as_f64().unwrap() - 10.0).abs() < 1e-6);

    let pricing_json = run_cli(&["pricing", "--json"], &home, None);
    assert!(pricing_json.status.success());
    let pv: Value = serde_json::from_slice(&pricing_json.stdout).unwrap();
    assert!(pv["builtin_count"].as_u64().unwrap() >= 30);

    let pricing_human = run_cli(&["pricing"], &home, None);
    assert!(pricing_human.status.success());
    let ph = String::from_utf8_lossy(&pricing_human.stdout);
    assert!(ph.contains("claude-opus-4-6"));
    assert!(ph.contains("gpt-5-codex"));
    assert!(ph.contains("gemini-2.5-pro"));
    assert!(ph.contains("grok-4"));
}
