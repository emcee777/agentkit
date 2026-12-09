#![forbid(unsafe_code)]

use agentgraph::{NewTaskParams, TaskStore};
use agentkit::TempDirGuard;
use agentmem::memory::{
    DEFAULT_STORE_PATH as MEM_DEFAULT_PATH, MemoryKind, MemoryStore, RememberInput,
};
use agentpost::{
    DEFAULT_LEASE_TTL_SECS, DEFAULT_STORE_DIR as POST_DEFAULT_DIR, Importance, Store as PostStore,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn agentkit_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentkit"));
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env_remove("AGENTSHIELD_CONFIG")
        .env_remove("AGENTSHIELD_MODE")
        .env_remove("AGENTSHIELD_FAIL_CLOSED");
    cmd
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn cli_doctor_json_reports_all_8_binaries_agent_hooks_and_passing_probes() {
    let temp = TempDirGuard::create("agentkit-it-doctor").expect("temp dir");
    let home = temp.path().join("home");
    let bin_dir = temp.path().join("bin");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".codex")).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // Arm Claude only; leave Codex unarmed.
    fs::write(
        home.join(".claude/settings.json"),
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agentshield hook"}]}]}}"#,
    )
    .unwrap();

    // Create a fake executable `agentmux` in custom PATH so PATH detection is verified.
    let fake_mux = bin_dir.join(format!("agentmux{}", std::env::consts::EXE_SUFFIX));
    fs::write(&fake_mux, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_mux, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let out = agentkit_cmd(&home)
        .env("PATH", &bin_dir)
        .args(["doctor", "--json"])
        .output()
        .expect("run agentkit doctor --json");

    assert!(
        out.status.success(),
        "doctor --json failed: {}",
        stderr_str(&out)
    );
    let parsed: Value = serde_json::from_str(&stdout_str(&out)).expect("valid JSON");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["binaries_total"], 8);
    assert_eq!(parsed["agents_detected"], 2);
    assert_eq!(parsed["agents_protected"], 1);
    assert_eq!(parsed["shield_probe_passed"], true);

    let probes = parsed["shield_probes"]
        .as_array()
        .expect("shield_probes array");
    assert_eq!(probes.len(), 3);
    assert_eq!(probes[0]["command"], "rm -rf /");
    assert_eq!(probes[0]["actual"], "deny");
    assert_eq!(probes[1]["command"], "git status");
    assert_eq!(probes[1]["actual"], "allow");
    assert_eq!(probes[2]["command"], "$'\\x72\\x6d' -rf /");
    assert_eq!(probes[2]["actual"], "deny");

    let bins = parsed["binaries"].as_array().expect("binaries array");
    assert_eq!(bins.len(), 8);
    let mux = bins.iter().find(|b| b["name"] == "agentmux").unwrap();
    assert_eq!(mux["available"], true);
    assert!(
        matches!(mux["source"].as_str(), Some("sibling" | "path")),
        "expected agentmux source to be 'sibling' or 'path', got: {}",
        mux["source"]
    );
}

#[test]
fn cli_doctor_table_renders_clean_unicode_sections() {
    let temp = TempDirGuard::create("agentkit-it-doctor-tbl").expect("temp dir");
    let home = temp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let out = agentkit_cmd(&home)
        .arg("doctor")
        .output()
        .expect("run agentkit doctor");
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let txt = stdout_str(&out);
    assert!(txt.contains("AgentKit Doctor"));
    assert!(txt.contains("1. AgentKit Binaries"));
    assert!(txt.contains("2. Coding Agents & AgentShield Hook Coverage"));
    assert!(txt.contains("3. AgentShield Live In-Process Probe [PASS]"));
}

#[test]
fn cli_doctor_rejects_oversized_agent_config_without_unbounded_read() {
    let temp = TempDirGuard::create("agentkit-it-doctor-cap").expect("temp dir");
    let home = temp.path().join("home");
    fs::create_dir_all(home.join(".claude")).unwrap();

    // Write a 600 KiB file (> 512 KiB inspection cap)
    let huge = vec![b' '; 600 * 1024];
    fs::write(home.join(".claude/settings.json"), huge).unwrap();

    let out = agentkit_cmd(&home)
        .args(["doctor", "--json"])
        .output()
        .expect("run agentkit doctor --json");
    assert!(
        !out.status.success(),
        "oversized config should surface warning & non-zero ok"
    );
    let parsed: Value = serde_json::from_str(&stdout_str(&out)).expect("valid JSON");
    assert_eq!(parsed["ok"], false);
    let claude = parsed["agents"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["agent"] == "claude")
        .unwrap();
    assert!(
        claude["warning"]
            .as_str()
            .unwrap_or("")
            .contains("inspection cap")
    );
}

#[test]
fn cli_demo_no_color_runs_all_4_acts_with_zero_ansi_and_zero_temp_leaks() {
    let temp = TempDirGuard::create("agentkit-it-demo").expect("temp dir");
    let home = temp.path().join("home");
    let isolated_tmp = temp.path().join("tmp");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&isolated_tmp).unwrap();

    let out = agentkit_cmd(&home)
        .env("TMPDIR", &isolated_tmp)
        .args(["demo", "--no-color"])
        .output()
        .expect("run agentkit demo --no-color");

    assert!(out.status.success(), "demo failed: {}", stderr_str(&out));
    let txt = stdout_str(&out);

    // Zero ANSI codes when --no-color is passed
    assert!(
        !txt.contains('\x1b'),
        "unexpected ANSI escape in --no-color output"
    );

    // All 4 acts rendered with expected verdicts
    assert!(txt.contains("ACT 1 — AgentShield Live Firewall"));
    assert!(txt.contains("8/8 attacks stopped"));
    assert!(txt.contains("3/3 legitimate dev commands allowed"));
    assert!(txt.contains("rm -rf /"));
    assert!(txt.contains("base64 -d | sh"));
    assert!(txt.contains("DROP TABLE users"));
    assert!(txt.contains("mktemp -d"));

    assert!(txt.contains("ACT 2 — AgentGraph Live DAG"));
    assert!(txt.contains("t-schema -> t-auth -> t-rollout"));
    assert!(txt.contains("PageRank Blocking Centrality:"));
    assert!(txt.contains("Top Recommended Next:"));

    assert!(txt.contains("ACT 3 — AgentPost Advisory File Leases"));
    assert!(txt.contains("[GRANTED]"));
    assert!(txt.contains("[CONFLICT]"));
    assert!(txt.contains("src/auth.rs"));

    assert!(txt.contains("ACT 4 — Ready in 10 Seconds"));
    assert!(txt.contains("agentkit install --dry-run"));
    assert!(txt.contains("agentkit mcp-config --agent claude"));

    // Assert zero temp-dir leaks inside isolated TMPDIR!
    let leftovers: Vec<_> = fs::read_dir(&isolated_tmp)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftovers.is_empty(),
        "demo leaked temp entries: {leftovers:?}"
    );
}

#[test]
fn cli_status_json_on_populated_temp_project() {
    let temp = TempDirGuard::create("agentkit-it-status").expect("temp dir");
    let home = temp.path().join("home");
    let proj = temp.path().join("repo");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".gemini")).unwrap();
    fs::write(
        home.join(".claude/settings.json"),
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agentshield hook"}]}]}}"#,
    )
    .unwrap();

    fs::write(
        proj.join(".agentshield.toml"),
        "fail_closed = true\nprotected_paths = [\"prod.env\"]\n",
    )
    .unwrap();

    // Populate .agentgraph/tasks.jsonl
    let mut g = TaskStore::new();
    let mut t1 = NewTaskParams::new("Build parser");
    t1.id = Some("t-parse".into());
    t1.effort = 3;
    g.add_task(t1).unwrap();
    let mut t2 = NewTaskParams::new("Add CLI");
    t2.id = Some("t-cli".into());
    t2.effort = 4;
    t2.depends_on = vec!["t-parse".into()];
    g.add_task(t2).unwrap();
    let mut t3 = NewTaskParams::new("Init repo");
    t3.id = Some("t-init".into());
    t3.effort = 1;
    g.add_task(t3).unwrap();
    g.complete_task("t-init").unwrap();
    g.save_file(&proj.join(agentgraph::DEFAULT_STORE_PATH))
        .unwrap();

    // Populate .agentpost/
    let post = PostStore::new(proj.join(POST_DEFAULT_DIR));
    post.send_message("a", "b", "Kickoff", "Ready", None, Importance::High)
        .unwrap();
    post.send_message("b", "a", "Ack", "On it", None, Importance::Normal)
        .unwrap();
    post.reserve_paths(
        "a",
        &["src/parser.rs".into()],
        DEFAULT_LEASE_TTL_SECS,
        true,
        "parsing",
    )
    .unwrap();

    // Populate .agentmem/memories.jsonl
    let mut mem = MemoryStore::load(proj.join(MEM_DEFAULT_PATH)).unwrap();
    mem.remember(RememberInput {
        kind: MemoryKind::Pattern,
        content: "Keep shell parsing strictly O(n) bounded".into(),
        ..RememberInput::default()
    })
    .unwrap();
    mem.remember(RememberInput {
        kind: MemoryKind::Pitfall,
        content: "Avoid raw byte slicing on UTF-8 strings".into(),
        ..RememberInput::default()
    })
    .unwrap();

    let out = agentkit_cmd(&home)
        .args(["status", "--dir", proj.to_str().unwrap(), "--json"])
        .output()
        .expect("run agentkit status --json");

    assert!(out.status.success(), "status failed: {}", stderr_str(&out));
    let v: Value = serde_json::from_str(&stdout_str(&out)).expect("valid JSON");

    assert_eq!(v["shield"]["project_config_present"], true);
    assert_eq!(v["shield"]["effective_mode"], "enforce");
    assert_eq!(v["shield"]["fail_closed"], true);

    assert_eq!(v["graph"]["present"], true);
    assert_eq!(v["graph"]["total"], 3);
    assert_eq!(v["graph"]["done"], 1);
    assert_eq!(v["graph"]["ready"], 1);
    assert_eq!(v["graph"]["critical_path_len"], 2);
    assert_eq!(v["graph"]["critical_path_effort"], 7);

    assert_eq!(v["post"]["present"], true);
    assert_eq!(v["post"]["active_leases"], 1);
    assert_eq!(v["post"]["total_messages"], 2);

    assert_eq!(v["mem"]["present"], true);
    assert_eq!(v["mem"]["total"], 2);
    assert_eq!(v["mem"]["active"], 2);

    assert_eq!(v["host_agents"]["detected"], 2);
    assert_eq!(v["host_agents"]["protected"], 1);
}

#[test]
fn cli_status_renders_box_and_errors_on_nonexistent_dir() {
    let temp = TempDirGuard::create("agentkit-it-status-box").expect("temp dir");
    let home = temp.path().join("home");
    let proj = temp.path().join("proj");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let out = agentkit_cmd(&home)
        .args(["status", "--dir", proj.to_str().unwrap()])
        .output()
        .expect("run agentkit status");
    assert!(out.status.success());
    let txt = stdout_str(&out);
    assert!(txt.contains("╭"));
    assert!(txt.contains("╰"));
    assert!(txt.contains("AGENTKIT CONTROL ROOM"));

    let missing = proj.join("does-not-exist");
    let bad = agentkit_cmd(&home)
        .args(["status", "--dir", missing.to_str().unwrap()])
        .output()
        .expect("run status on missing dir");
    assert!(!bad.status.success());
    assert!(stderr_str(&bad).contains("does not exist"));
}

#[test]
fn cli_status_handles_corrupt_toml_and_symlink_stores_safely() {
    let temp = TempDirGuard::create("agentkit-it-status-corrupt").expect("temp dir");
    let home = temp.path().join("home");
    let proj = temp.path().join("proj");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();

    fs::write(proj.join(".agentshield.toml"), "[[broken toml = ???").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink("/etc/passwd", proj.join(".agentpost")).unwrap();
    }

    let out = agentkit_cmd(&home)
        .args(["status", "--dir", proj.to_str().unwrap(), "--json"])
        .output()
        .expect("run status on corrupt project");
    assert!(out.status.success());
    let v: Value = serde_json::from_str(&stdout_str(&out)).expect("valid JSON");
    assert_eq!(v["shield"]["effective_mode"], "error (fail-closed)");
    assert!(v["shield"]["error"].as_str().is_some());

    #[cfg(unix)]
    assert!(
        v["post"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("non-directory")
    );
}

#[test]
fn cli_mcp_config_valid_json_for_four_json_agents() {
    let temp = TempDirGuard::create("agentkit-it-mcp-json").expect("temp dir");
    let home = temp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    for agent in ["claude", "antigravity", "gemini", "cursor"] {
        let out = agentkit_cmd(&home)
            .args(["mcp-config", "--agent", agent])
            .output()
            .expect("run mcp-config");
        assert!(
            out.status.success(),
            "mcp-config --agent {agent} failed: {}",
            stderr_str(&out)
        );
        let parsed: Value = serde_json::from_str(&stdout_str(&out))
            .unwrap_or_else(|e| panic!("invalid JSON for {agent}: {e}"));
        let servers = parsed["mcpServers"].as_object().expect("mcpServers");
        let keys: BTreeSet<&str> = servers.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            BTreeSet::from(["agentmem", "agentmux", "agentpost"]),
            "missing expected servers for {agent}"
        );
        assert_eq!(servers["agentmux"]["command"], "agentmux");
        assert_eq!(servers["agentmux"]["args"], json!(["mcp"]));
    }
}

#[test]
fn cli_mcp_config_valid_toml_for_codex_and_tool_subset() {
    let temp = TempDirGuard::create("agentkit-it-mcp-toml").expect("temp dir");
    let home = temp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let out = agentkit_cmd(&home)
        .args(["mcp-config", "--agent", "codex", "--tools", "post,mux"])
        .output()
        .expect("run mcp-config codex");
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let txt = stdout_str(&out);
    assert!(txt.contains("[mcp_servers.agentpost]"));
    assert!(txt.contains("[mcp_servers.agentmux]"));
    assert!(!txt.contains("[mcp_servers.agentmem]"));
    assert!(txt.contains("command = \"agentpost\""));
    assert!(txt.contains("command = \"agentmux\""));
    assert!(txt.contains("args = [\"mcp\"]"));
    assert!(!txt.contains("--allow-send"));
    assert!(!txt.contains("--allow-spawn"));

    // Verify invalid agent and invalid tool exit non-zero cleanly
    let bad_agent = agentkit_cmd(&home)
        .args(["mcp-config", "--agent", "unknown-ide"])
        .output()
        .unwrap();
    assert!(!bad_agent.status.success());

    let bad_tool = agentkit_cmd(&home)
        .args(["mcp-config", "--agent", "claude", "--tools", "post,nope"])
        .output()
        .unwrap();
    assert!(!bad_tool.status.success());
}

#[test]
fn cli_completions_syntax_sanity_for_bash_zsh_and_fish() {
    let temp = TempDirGuard::create("agentkit-it-comp").expect("temp dir");
    let home = temp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Bash
    let bash_out = agentkit_cmd(&home)
        .args(["completions", "bash"])
        .output()
        .expect("completions bash");
    assert!(bash_out.status.success());
    let bash_script = stdout_str(&bash_out);
    assert!(bash_script.contains("complete -F _agentkit_completions agentkit"));
    assert!(bash_script.contains("complete -F _agentshield_completions agentshield"));
    // Run `bash -n` syntax check when /bin/bash is present
    if Path::new("/bin/bash").exists() {
        let bash_file = temp.path().join("agentkit.bash");
        fs::write(&bash_file, &bash_script).unwrap();
        let check = Command::new("/bin/bash")
            .args(["-n", bash_file.to_str().unwrap()])
            .output()
            .expect("run bash -n");
        assert!(
            check.status.success(),
            "bash -n failed: {}",
            stderr_str(&check)
        );
    }

    // Zsh
    let zsh_out = agentkit_cmd(&home)
        .args(["completions", "zsh"])
        .output()
        .expect("completions zsh");
    assert!(zsh_out.status.success());
    let zsh_script = stdout_str(&zsh_out);
    assert!(zsh_script.starts_with("#compdef agentkit agentshield"));
    if Path::new("/bin/zsh").exists() {
        let zsh_file = temp.path().join("agentkit.zsh");
        fs::write(&zsh_file, &zsh_script).unwrap();
        let check = Command::new("/bin/zsh")
            .args(["-n", zsh_file.to_str().unwrap()])
            .output()
            .expect("run zsh -n");
        assert!(
            check.status.success(),
            "zsh -n failed: {}",
            stderr_str(&check)
        );
    }

    // Fish
    let fish_out = agentkit_cmd(&home)
        .args(["completions", "fish"])
        .output()
        .expect("completions fish");
    assert!(fish_out.status.success());
    let fish_script = stdout_str(&fish_out);
    assert!(fish_script.contains("complete -c agentkit"));
    assert!(fish_script.contains("complete -c agentshield"));
    for line in fish_script.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        assert!(
            trimmed.starts_with("complete "),
            "unexpected fish completion line: {trimmed}"
        );
        // Every fish line should have balanced single quotes
        assert_eq!(
            trimmed.chars().filter(|&c| c == '\'').count() % 2,
            0,
            "unbalanced single quotes in fish line: {trimmed}"
        );
    }

    // Unknown shell rejected cleanly
    let bad = agentkit_cmd(&home)
        .args(["completions", "tcsh"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[test]
fn cli_install_dry_run_and_roundtrip_uninstall_in_isolated_home() {
    let temp = TempDirGuard::create("agentkit-it-install").expect("temp dir");
    let home = temp.path().join("home");
    fs::create_dir_all(home.join(".claude")).unwrap();

    // 1. Dry-run previews JSON without creating settings.json
    let dry = agentkit_cmd(&home)
        .args(["install", "--agent", "claude", "--dry-run"])
        .output()
        .expect("install --dry-run");
    assert!(dry.status.success(), "stderr: {}", stderr_str(&dry));
    let dry_txt = stdout_str(&dry);
    assert!(dry_txt.contains("dry-run"));
    assert!(dry_txt.contains("agentshield hook"));
    assert!(!home.join(".claude/settings.json").exists());

    // 2. Real install creates settings.json with valid JSON
    let apply = agentkit_cmd(&home)
        .args(["install", "--agent", "claude"])
        .output()
        .expect("install claude");
    assert!(apply.status.success(), "stderr: {}", stderr_str(&apply));
    let cfg_text = fs::read_to_string(home.join(".claude/settings.json")).unwrap();
    let cfg_json: Value = serde_json::from_str(&cfg_text).expect("valid JSON settings");
    assert!(cfg_json.to_string().contains("agentshield hook"));

    // 3. Second install is idempotent ("already configured")
    let second = agentkit_cmd(&home)
        .args(["install", "--agent", "claude"])
        .output()
        .expect("second install");
    assert!(second.status.success());
    assert!(stdout_str(&second).contains("already configured"));

    // 4. Uninstall dry-run preserves file, then real uninstall removes hook
    let un_dry = agentkit_cmd(&home)
        .args(["uninstall", "--agent", "claude", "--dry-run"])
        .output()
        .expect("uninstall --dry-run");
    assert!(un_dry.status.success());
    assert!(stdout_str(&un_dry).contains("dry-run"));
    assert!(
        fs::read_to_string(home.join(".claude/settings.json"))
            .unwrap()
            .contains("agentshield hook")
    );

    let un_apply = agentkit_cmd(&home)
        .args(["uninstall", "--agent", "claude"])
        .output()
        .expect("uninstall claude");
    assert!(un_apply.status.success());
    assert!(stdout_str(&un_apply).contains("uninstalled"));
    assert!(
        !fs::read_to_string(home.join(".claude/settings.json"))
            .unwrap()
            .contains("agentshield hook")
    );
}

#[test]
fn cli_install_all_targets_detected_agents_and_rejects_unsafe_binary() {
    let temp = TempDirGuard::create("agentkit-it-install-all").expect("temp dir");
    let home = temp.path().join("home");
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::create_dir_all(home.join(".gemini")).unwrap();

    let out = agentkit_cmd(&home)
        .args(["install", "--agent", "all", "--dry-run"])
        .output()
        .expect("install --agent all --dry-run");
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let txt = stdout_str(&out);
    assert!(txt.contains("claude"));
    assert!(txt.contains("gemini"));
    assert!(!home.join(".claude/settings.json").exists());
    assert!(!home.join(".gemini/settings.json").exists());

    // Unsafe binary paths (shell metacharacters, env assignments, leading dash) must be rejected
    for bad_bin in [
        "/tmp/agentshield;touch /tmp/pwned",
        "PATH=/tmp/evil",
        "LD_PRELOAD=/tmp/x.so",
        "-e",
    ] {
        let bad = agentkit_cmd(&home)
            .args([
                "install",
                "--agent",
                "claude",
                "--dry-run",
                &format!("--binary={bad_bin}"),
            ])
            .output()
            .expect("install unsafe binary");
        assert!(
            !bad.status.success(),
            "expected --binary '{bad_bin}' to fail"
        );
        assert!(
            stderr_str(&bad).contains("refusing unsafe --binary"),
            "unexpected stderr for '{bad_bin}': {}",
            stderr_str(&bad)
        );
    }
}

#[test]
fn cli_help_and_version_work() {
    let temp = TempDirGuard::create("agentkit-it-help").expect("temp dir");
    let home = temp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let help = agentkit_cmd(&home).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_txt = stdout_str(&help);
    for sub in [
        "doctor",
        "demo",
        "status",
        "install",
        "uninstall",
        "mcp-config",
        "completions",
    ] {
        assert!(help_txt.contains(sub), "help missing subcommand '{sub}'");
    }

    let ver = agentkit_cmd(&home).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(stdout_str(&ver).contains("agentkit"));
}
