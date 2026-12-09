//! Comprehensive offline integration tests for `agentmux` (CLI, MuxController,
//! ANSI/state engine, security defenses, bounded capture, and stdio MCP server).

#![forbid(unsafe_code)]

use agentkit_core::mcp::handle_jsonrpc_line;
use agentmux::{
    AgentMuxMcp, AgentPreset, Layout, MAX_PANES, McpPolicy, MockTmuxRunner, MuxController,
    PaneState, SendOptions, SendTarget, SpawnOptions, SystemTmuxRunner, TmuxRunner,
    classify_pane_state, format_argv_preview, parse_agent_spec, resolve_pane_target,
    sanitize_terminal_text, strip_ansi, validate_cwd, validate_layout, validate_pane_target,
    validate_send_text, validate_session_name,
};
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

fn mcp_call(srv: &mut AgentMuxMcp<MockTmuxRunner>, id: u64, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    })
    .to_string();
    let raw = handle_jsonrpc_line(srv, &req).expect("JSON-RPC request must produce a response");
    serde_json::from_str(&raw).expect("JSON-RPC response must be valid JSON")
}

fn tool_json(resp: &Value) -> Value {
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool content[0].text must be a string");
    serde_json::from_str(text).expect("tool text must parse as JSON")
}

fn sample_five_pane_list() -> String {
    [
        "swarm\t0\t0\t%0\t0\t\t1\tclaude\t/tmp/workspace\tclaude-1",
        "swarm\t0\t1\t%1\t0\t\t0\tzsh\t/tmp/workspace\tshell-1",
        "swarm\t0\t2\t%2\t0\t\t0\tcodex\t/tmp/workspace\tcodex-1",
        "swarm\t0\t3\t%3\t0\t\t0\tagy\t/tmp/workspace\tantigravity-1",
        "swarm\t0\t4\t%4\t1\t137\t0\tgemini\t/tmp/workspace\tgemini-1",
    ]
    .join("\n")
}

#[test]
fn all_seven_agent_presets_parse_and_expand_cleanly() {
    let entries =
        parse_agent_spec("claude:1,codex:1,antigravity:1,agy:1,gemini:1,cursor:1,aider:1,shell:1")
            .expect("all presets must parse");
    assert_eq!(entries.len(), 8);
    assert_eq!(entries[0].preset, AgentPreset::Claude);
    assert_eq!(entries[1].preset, AgentPreset::Codex);
    assert_eq!(entries[2].preset, AgentPreset::Antigravity);
    assert_eq!(entries[3].preset, AgentPreset::Antigravity);
    assert_eq!(entries[4].preset, AgentPreset::Gemini);
    assert_eq!(entries[5].preset, AgentPreset::Cursor);
    assert_eq!(entries[6].preset, AgentPreset::Aider);
    assert_eq!(entries[7].preset, AgentPreset::Shell);
}

#[test]
fn max_pane_cap_prevents_fork_bombs() {
    assert!(parse_agent_spec("claude:32").is_ok());
    let over = parse_agent_spec("claude:33").unwrap_err();
    assert!(over.contains(&MAX_PANES.to_string()));

    let combined_over = parse_agent_spec("claude:10,codex:10,agy:10,shell:3").unwrap_err();
    assert!(combined_over.contains(&MAX_PANES.to_string()));
}

#[test]
fn spawn_dry_run_builds_safe_argv_plan_without_invoking_tmux() {
    let mock = MockTmuxRunner::new().with_available(false);
    let mux = MuxController::new(mock.clone());

    let res = mux
        .spawn(&SpawnOptions {
            session: "dev-swarm".to_string(),
            agents_spec: "claude:2,codex:1,agy:1,shell:1".to_string(),
            cwd: Some("/tmp/my workspace".to_string()),
            layout: Layout::MainVertical,
            dry_run: true,
        })
        .expect("dry-run must succeed even when tmux is unavailable");

    assert!(res.dry_run);
    assert_eq!(res.pane_count, 5);
    assert!(
        mock.recorded_calls().is_empty(),
        "dry-run must never call runner"
    );

    // Verify first command is `new-session -d -s dev-swarm -c '/tmp/my workspace' -- claude`
    assert_eq!(
        res.commands[0],
        vec![
            "new-session",
            "-d",
            "-s",
            "dev-swarm",
            "-c",
            "/tmp/my workspace",
            "--",
            "claude",
        ]
    );
    // Verify shell pane does NOT pass a shell command after `--`
    let shell_split = res
        .commands
        .iter()
        .rfind(|c| c.first().map(String::as_str) == Some("split-window"))
        .expect("must have split-window for shell pane");
    assert_eq!(
        shell_split,
        &vec![
            "split-window",
            "-t",
            "=dev-swarm:",
            "-c",
            "/tmp/my workspace",
        ]
    );
    // Verify final layout command uses `=<session>:` exact window match and `--`
    assert_eq!(
        res.commands.last().unwrap(),
        &vec!["select-layout", "-t", "=dev-swarm:", "--", "main-vertical"]
    );
    // Verify no command ever invokes `sh -c`
    for cmd in &res.commands {
        assert!(
            !cmd.iter()
                .any(|arg| arg == "sh"
                    || arg == "-c" && cmd.first().map(String::as_str) == Some("sh"))
        );
    }
}

#[test]
fn spawn_live_executes_every_planned_tmux_command_in_order() {
    let mock = MockTmuxRunner::new();
    let mux = MuxController::new(mock.clone());

    let res = mux
        .spawn(&SpawnOptions {
            session: "alpha".to_string(),
            agents_spec: "claude:1,agy:1".to_string(),
            cwd: None,
            layout: Layout::EvenHorizontal,
            dry_run: false,
        })
        .expect("live spawn should succeed with mock");

    assert!(!res.dry_run);
    assert_eq!(res.pane_count, 2);
    assert_eq!(mock.recorded_calls(), res.commands);
    assert_eq!(
        mock.recorded_calls(),
        vec![
            vec!["new-session", "-d", "-s", "alpha", "--", "claude"],
            vec!["select-pane", "-t", "=alpha:", "-T", "claude-1"],
            vec!["split-window", "-t", "=alpha:", "--", "agy"],
            vec!["select-pane", "-t", "=alpha:", "-T", "antigravity-1"],
            vec!["select-layout", "-t", "=alpha:", "--", "even-horizontal"],
        ]
    );
}

#[test]
fn list_sessions_parses_rows_and_handles_no_server_gracefully() {
    let mock = MockTmuxRunner::new();
    mock.on_subcommand(
        "list-sessions",
        Ok("alpha\t2\t1\t1700000000\nbeta_v2\t1\t0\t0\n".to_string()),
    );
    let mux = MuxController::new(mock.clone());
    let sessions = mux.list_sessions().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].name, "alpha");
    assert_eq!(sessions[0].windows, 2);
    assert!(sessions[0].attached);
    assert_eq!(sessions[0].created_at, "2023-11-14T22:13:20Z");
    assert_eq!(sessions[1].name, "beta_v2");
    assert!(!sessions[1].attached);

    // "no server running" returns empty Vec instead of failing
    let empty_mock = MockTmuxRunner::new();
    empty_mock.on_subcommand(
        "list-sessions",
        Err("tmux exited with status 1: no server running on /tmp/tmux-1000/default".to_string()),
    );
    let empty_mux = MuxController::new(empty_mock);
    assert!(empty_mux.list_sessions().unwrap().is_empty());

    // Unavailable tmux binary still returns clean Err
    let missing_mock = MockTmuxRunner::new().with_available(false);
    let missing_mux = MuxController::new(missing_mock);
    let err = missing_mux.list_sessions().unwrap_err();
    assert!(err.contains("tmux binary not found"));
}

#[test]
fn status_classifies_all_five_pane_states_end_to_end() {
    let mock = MockTmuxRunner::new();
    mock.on_subcommand("list-panes", Ok(sample_five_pane_list()));
    mock.on_prefix(
        ["capture-pane", "-p", "-t", "=swarm:0.0"],
        Ok("\x1b[32mEditing src/lib.rs...\x1b[0m\nRunning cargo check...".to_string()),
    );
    mock.on_prefix(
        ["capture-pane", "-p", "-t", "=swarm:0.1"],
        Ok("done\ndev@host:~/project$ ".to_string()),
    );
    mock.on_prefix(
        ["capture-pane", "-p", "-t", "=swarm:0.2"],
        Ok("\x1b[1;33mAllow tool?\x1b[0m Bash(cargo test)\nProceed? [y/N]".to_string()),
    );
    mock.on_prefix(
        ["capture-pane", "-p", "-t", "=swarm:0.3"],
        Ok("thread 'main' panicked at src/main.rs:9:5:\nunexpected EOF".to_string()),
    );
    mock.on_prefix(
        ["capture-pane", "-p", "-t", "=swarm:0.4"],
        Ok("Pane is dead (status 137)".to_string()),
    );

    let mux = MuxController::new(mock);
    let report = mux.status("swarm", 40).unwrap();

    assert_eq!(report.total_panes, 5);
    assert_eq!(report.counts.active, 1);
    assert_eq!(report.counts.idle, 1);
    assert_eq!(report.counts.waiting_approval, 1);
    assert_eq!(report.counts.error, 1);
    assert_eq!(report.counts.exited, 1);

    assert_eq!(report.panes[0].state, PaneState::Active);
    assert_eq!(report.panes[0].role, Some(AgentPreset::Claude));
    assert_eq!(report.panes[1].state, PaneState::Idle);
    assert_eq!(report.panes[1].role, Some(AgentPreset::Shell));
    assert_eq!(report.panes[2].state, PaneState::WaitingApproval);
    assert_eq!(report.panes[2].role, Some(AgentPreset::Codex));
    assert_eq!(report.panes[3].state, PaneState::Error);
    assert_eq!(report.panes[3].role, Some(AgentPreset::Antigravity));
    assert_eq!(report.panes[4].state, PaneState::Exited);
    assert_eq!(report.panes[4].dead_status, Some(137));
    assert_eq!(report.panes[4].role, Some(AgentPreset::Gemini));
}

#[test]
fn send_defaults_to_literal_mode_with_option_terminator_and_supports_raw_and_enter() {
    let mock = MockTmuxRunner::new();
    let mux = MuxController::new(mock.clone());

    // Literal mode with leading hyphen text (flag-injection defense!) + Enter
    let res = mux
        .send(&SendOptions {
            session: "dev".to_string(),
            target: SendTarget::Pane("0.1".to_string()),
            text: "-l --dangerous C-c".to_string(),
            enter: true,
            raw: false,
        })
        .unwrap();

    assert!(res.literal);
    assert!(res.enter);
    assert_eq!(res.targets, vec!["dev:0.1"]);
    assert_eq!(
        mock.recorded_calls(),
        vec![
            vec![
                "send-keys",
                "-t",
                "=dev:0.1",
                "-l",
                "--",
                "-l --dangerous C-c"
            ],
            vec!["send-keys", "-t", "=dev:0.1", "--", "Enter"],
        ]
    );

    mock.clear_calls();

    // Raw mode omits `-l` but STILL keeps `--` before key token
    let res_raw = mux
        .send(&SendOptions {
            session: "dev".to_string(),
            target: SendTarget::Pane("1".to_string()),
            text: "C-c".to_string(),
            enter: false,
            raw: true,
        })
        .unwrap();
    assert!(!res_raw.literal);
    assert_eq!(res_raw.targets, vec!["dev:.1"]);
    assert_eq!(
        mock.recorded_calls(),
        vec![vec!["send-keys", "-t", "=dev:.1", "--", "C-c"]]
    );
}

#[test]
fn send_supports_all_and_role_filtering_with_aliases() {
    let mock = MockTmuxRunner::new();
    mock.on_subcommand("list-panes", Ok(sample_five_pane_list()));
    let mux = MuxController::new(mock.clone());

    // Role alias `agy` matches pane titled `antigravity-1` running `agy`
    let by_role = mux
        .send(&SendOptions {
            session: "swarm".to_string(),
            target: SendTarget::Role("agy".to_string()),
            text: "check tests".to_string(),
            enter: true,
            raw: false,
        })
        .unwrap();
    assert_eq!(by_role.targets, vec!["swarm:0.3"]);

    // Broadcast to all 5 panes
    mock.clear_calls();
    let broadcast = mux
        .send(&SendOptions {
            session: "swarm".to_string(),
            target: SendTarget::All,
            text: "pause".to_string(),
            enter: false,
            raw: false,
        })
        .unwrap();
    assert_eq!(broadcast.targets.len(), 5);
    // 1 list-panes + 5 send-keys calls
    assert_eq!(mock.recorded_calls().len(), 6);

    // Unmatched valid role fails cleanly
    let err = mux
        .send(&SendOptions {
            session: "swarm".to_string(),
            target: SendTarget::Role("aider".to_string()),
            text: "hi".to_string(),
            enter: false,
            raw: false,
        })
        .unwrap_err();
    assert!(err.contains("no panes matching role 'aider'"));
}

#[test]
fn send_rejects_empty_nul_oversized_and_raw_newlines() {
    let mock = MockTmuxRunner::new();
    let mux = MuxController::new(mock.clone());

    for bad in ["", "hello\0world"] {
        assert!(
            mux.send(&SendOptions {
                session: "dev".to_string(),
                target: SendTarget::Pane("0.0".to_string()),
                text: bad.to_string(),
                enter: false,
                raw: false,
            })
            .is_err()
        );
    }

    assert!(
        mux.send(&SendOptions {
            session: "dev".to_string(),
            target: SendTarget::Pane("0.0".to_string()),
            text: "C-c\nrm -rf /".to_string(),
            enter: false,
            raw: true,
        })
        .is_err()
    );

    assert!(mock.recorded_calls().is_empty());
}

#[test]
fn capture_preserves_or_strips_ansi_and_validates_inputs() {
    let mock = MockTmuxRunner::new();
    mock.on_subcommand(
        "capture-pane",
        Ok("\x1b[36mBuilding 🚀\x1b[0m\n\x1b]0;title\x07ok\n".to_string()),
    );
    let mux = MuxController::new(mock.clone());

    let raw = mux.capture("dev", "0.0", 50, false).unwrap();
    assert!(raw.content.contains("\x1b[36m"));
    assert!(!raw.ansi_stripped);

    let clean = mux.capture("dev", "0.0", 50, true).unwrap();
    assert_eq!(clean.content, "Building 🚀\nok\n");
    assert!(clean.ansi_stripped);

    // Invalid line counts & cross-session escape rejected before runner invocation
    mock.clear_calls();
    assert!(mux.capture("dev", "0.0", 0, true).is_err());
    assert!(mux.capture("dev", "0.0", 99_999, true).is_err());
    assert!(mux.capture("dev", "other:0.0", 50, true).is_err());
    assert!(mux.capture("-evil", "0.0", 50, true).is_err());
    assert!(mux.capture("dev", "-evil", 50, true).is_err());
    assert!(mock.recorded_calls().is_empty());
}

#[test]
fn kill_handles_hard_and_graceful_modes_for_session_and_pane() {
    let mock = MockTmuxRunner::new();
    mock.on_subcommand("list-panes", Ok(sample_five_pane_list()));
    let mux = MuxController::new(mock.clone());

    // Hard kill session
    let k1 = mux.kill("swarm", None, false).unwrap();
    assert!(!k1.graceful);
    assert_eq!(
        mock.recorded_calls(),
        vec![vec!["kill-session", "-t", "=swarm"]]
    );

    // Hard kill single pane
    mock.clear_calls();
    let k2 = mux.kill("swarm", Some("0.2"), false).unwrap();
    assert_eq!(k2.target.as_deref(), Some("swarm:0.2"));
    assert_eq!(
        mock.recorded_calls(),
        vec![vec!["kill-pane", "-t", "=swarm:0.2"]]
    );

    // Graceful single pane sends C-c
    mock.clear_calls();
    let k3 = mux.kill("swarm", Some("0.2"), true).unwrap();
    assert!(k3.graceful);
    assert_eq!(
        mock.recorded_calls(),
        vec![vec!["send-keys", "-t", "=swarm:0.2", "--", "C-c"]]
    );

    // Graceful whole session sends C-c to all 5 panes
    mock.clear_calls();
    let k4 = mux.kill("swarm", None, true).unwrap();
    assert!(k4.graceful);
    assert_eq!(k4.affected_targets.len(), 5);
    assert_eq!(
        mock.recorded_calls()[1],
        vec!["send-keys", "-t", "=swarm:0.0", "--", "C-c"]
    );
    assert_eq!(
        mock.recorded_calls()[5],
        vec!["send-keys", "-t", "=swarm:0.4", "--", "C-c"]
    );
}

#[test]
fn ansi_stripper_never_panics_on_adversarial_multibyte_utf8_sequences() {
    let tricky_inputs = [
        "\x1b",
        "\x1b[",
        "\x1b]",
        "\x1b[38;2;255;0;128m🎨🔥日本語\x1b[0m",
        "\x1b[31;1;🚀trailing",
        "\x1b]0;🔥title\x1b\\body\x1b]8;;https://example.org\x07click",
        "\x1bP1$r0m\x1b\\after-dcs",
        "\x1b_apc payload 🚀\x1b\\after-apc",
        "\x1b(0\x1b)B\x1b#8\x1b%Ghello 世界",
        "\x1b]0;unterminated-osc-🚀",
        "\u{009b}1;31mC1-CSI-中\u{009b}0m",
        "\u{009d}0;C1-OSC\u{009c}after",
    ];
    for sample in tricky_inputs {
        let stripped = strip_ansi(sample);
        assert!(
            !stripped.contains('\x1b'),
            "stripped output must not retain ESC for {sample:?}"
        );
    }
    assert_eq!(
        strip_ansi("\x1b[38;2;255;0;128m🎨🔥日本語\x1b[0m"),
        "🎨🔥日本語"
    );
    assert_eq!(strip_ansi("\x1bP1$r0m\x1b\\after-dcs"), "after-dcs");
    assert_eq!(
        strip_ansi("\x1b_apc payload 🚀\x1b\\after-apc"),
        "after-apc"
    );
}

#[test]
fn state_classifier_edge_cases_cover_approval_error_idle_active_exited() {
    // Approval beats earlier error text so blocked agent is surfaced
    let (st, _) = classify_pane_state(
        false,
        "claude",
        "Error: previous build failed\nAllow tool? Write(src/fix.rs)\nApprove? [y/N]",
    );
    assert_eq!(st, PaneState::WaitingApproval);

    // Dead pane always wins over any tail text
    let (st, _) = classify_pane_state(true, "claude", "Allow tool? [y/N]");
    assert_eq!(st, PaneState::Exited);

    // Empty shell is Idle; empty agent process is Active (starting up)
    assert_eq!(classify_pane_state(false, "bash", "").0, PaneState::Idle);
    assert_eq!(
        classify_pane_state(false, "claude", "").0,
        PaneState::Active
    );

    // Python traceback -> Error
    let (st, _) = classify_pane_state(
        false,
        "aider",
        "Traceback (most recent call last):\n  File \"app.py\", line 1\nRuntimeError: boom",
    );
    assert_eq!(st, PaneState::Error);
}

#[test]
fn validation_helpers_reject_all_injection_vectors() {
    assert!(validate_session_name("-s").is_err());
    assert!(validate_session_name("a.b").is_err());
    assert!(validate_session_name("ok;whoami").is_err());
    assert!(validate_pane_target("-t").is_err());
    assert!(resolve_pane_target("sess", "other:0.0").is_err());
    assert!(validate_cwd("").is_err());
    assert!(validate_cwd("-evil-dir").is_err());
    assert!(validate_cwd("/tmp/\0x").is_err());
    assert!(validate_cwd("/tmp/#(touch /tmp/pwned)").is_err());
    assert!(validate_cwd("/tmp/#{pane_current_path}").is_err());
    assert!(validate_layout("tiled;id").is_err());
    assert!(validate_send_text("").is_err());
    assert!(validate_send_text("a\0b").is_err());
}

#[test]
fn sanitize_terminal_text_and_classifier_strip_malicious_pane_escapes() {
    let malicious_title = "\x1b]52;c;cHdu\x07\x1b[31mFAKE\x08\r\n\u{0085}clean";
    let clean = sanitize_terminal_text(malicious_title);
    assert!(!clean.chars().any(char::is_control));
    assert!(!clean.contains('\x1b'));
    assert!(clean.contains("FAKE"));
    assert!(clean.contains("clean"));

    let (_, reason_active) = classify_pane_state(false, "claude\x1b[2J\x07\r", "compiling...");
    assert!(!reason_active.chars().any(char::is_control));
    assert!(!reason_active.contains('\x1b'));

    let (_, reason_idle) = classify_pane_state(false, "zsh\x1b]2;pwn\x07", "");
    assert!(!reason_idle.chars().any(char::is_control));
    assert!(!reason_idle.contains('\x1b'));
}

#[test]
fn format_argv_preview_strictly_quotes_all_shell_metacharacters() {
    let args = vec![
        "new-session".to_string(),
        "-d".to_string(),
        "-s".to_string(),
        "dev".to_string(),
        "-c".to_string(),
        "/tmp/a&b".to_string(),
        "/tmp/a|b".to_string(),
        "/tmp/x*y?[z]".to_string(),
        "~/(sub)!{a}".to_string(),
        "it's".to_string(),
        "".to_string(),
        "=dev:".to_string(),
    ];
    let rendered = format_argv_preview(&args);
    assert_eq!(
        rendered,
        "new-session -d -s dev -c '/tmp/a&b' '/tmp/a|b' '/tmp/x*y?[z]' '~/(sub)!{a}' 'it'\\''s' '' '=dev:'"
    );
}

#[test]
fn status_propagates_capture_errors_fail_closed() {
    let mock = MockTmuxRunner::new();
    mock.on_subcommand("list-panes", Ok(sample_five_pane_list()));
    mock.on_subcommand(
        "capture-pane",
        Err("tmux stdout exceeded 4194304 byte safety limit".to_string()),
    );
    let mux = MuxController::new(mock);
    let err = mux.status("swarm", 40).unwrap_err();
    assert!(err.contains("safety limit"));
}

#[test]
fn system_runner_enforces_bounded_stdout_limit_on_real_child_process() {
    // Invoke our own compiled binary with `--help` (hundreds of bytes) under a tiny 16-byte cap.
    let bin = env!("CARGO_BIN_EXE_agentmux");
    let runner = SystemTmuxRunner::with_binary(bin).with_max_stdout_bytes(16);
    let err = runner.run(&["--help".to_string()]).unwrap_err();
    assert!(
        err.contains("exceeded 16 byte safety limit"),
        "expected bounded stdout overflow error, got: {err}"
    );
}

#[test]
fn mcp_default_read_only_mode_lists_three_tools_and_blocks_mutations() {
    let mock = MockTmuxRunner::new();
    mock.on_subcommand("list-sessions", Ok("swarm\t1\t0\t1700000000\n".to_string()));
    mock.on_subcommand("list-panes", Ok(sample_five_pane_list()));
    mock.on_subcommand("capture-pane", Ok("\x1b[31mhello 🌍\x1b[0m\n".to_string()));

    let mut srv = AgentMuxMcp::new(mock.clone(), McpPolicy::default());

    // 1. Handshake & notification
    let init = mcp_call(&mut srv, 1, "initialize", json!({}));
    assert_eq!(init["result"]["serverInfo"]["name"], "agentmux");
    assert!(
        handle_jsonrpc_line(
            &mut srv,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none()
    );

    // 2. Default tools/list exposes ONLY the 3 read-only tools
    let list = mcp_call(&mut srv, 2, "tools/list", json!({}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["mux_list", "mux_status", "mux_capture"]);

    // 3. Read-only calls work cleanly
    let r_list = mcp_call(
        &mut srv,
        3,
        "tools/call",
        json!({"name": "mux_list", "arguments": {}}),
    );
    assert_eq!(r_list["result"]["isError"], false);
    assert_eq!(tool_json(&r_list)["count"], 1);

    let r_status = mcp_call(
        &mut srv,
        4,
        "tools/call",
        json!({"name": "mux_status", "arguments": {"session": "swarm", "lines": 20}}),
    );
    assert_eq!(r_status["result"]["isError"], false);
    assert_eq!(tool_json(&r_status)["total_panes"], 5);

    let r_cap_clean = mcp_call(
        &mut srv,
        5,
        "tools/call",
        json!({"name": "mux_capture", "arguments": {"session": "swarm", "pane": "0.0"}}),
    );
    assert_eq!(r_cap_clean["result"]["isError"], false);
    assert_eq!(tool_json(&r_cap_clean)["content"], "hello 🌍\n");

    let r_cap_raw = mcp_call(
        &mut srv,
        6,
        "tools/call",
        json!({
            "name": "mux_capture",
            "arguments": {"session": "swarm", "pane": "0.0", "strip_ansi": false}
        }),
    );
    assert_eq!(r_cap_raw["result"]["isError"], false);
    assert!(
        tool_json(&r_cap_raw)["content"]
            .as_str()
            .unwrap()
            .contains("\x1b[31m")
    );

    // 4. Direct invocation of mutating tools MUST be denied without touching runner!
    mock.clear_calls();
    let deny_send = mcp_call(
        &mut srv,
        7,
        "tools/call",
        json!({
            "name": "mux_send",
            "arguments": {"session": "swarm", "pane": "0.0", "text": "echo pwn"}
        }),
    );
    assert_eq!(deny_send["result"]["isError"], true);
    assert!(
        deny_send["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("--allow-send")
    );

    // Even dry_run: true on mux_spawn is unconditionally blocked without --allow-spawn
    let deny_spawn = mcp_call(
        &mut srv,
        8,
        "tools/call",
        json!({
            "name": "mux_spawn",
            "arguments": {"session": "swarm2", "agents": "claude:1", "dry_run": true}
        }),
    );
    assert_eq!(deny_spawn["result"]["isError"], true);
    assert!(
        deny_spawn["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("--allow-spawn")
    );

    // Non-existent mux_kill is rejected
    let deny_kill = mcp_call(
        &mut srv,
        9,
        "tools/call",
        json!({"name": "mux_kill", "arguments": {"session": "swarm"}}),
    );
    assert_eq!(deny_kill["result"]["isError"], true);
    assert!(
        deny_kill["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown tool")
    );

    assert!(
        mock.recorded_calls().is_empty(),
        "denied MCP mutations must never invoke tmux"
    );
}

#[test]
fn mcp_selective_and_full_opt_in_enables_mutating_tools_safely() {
    // Allow send ONLY: mux_send enabled, mux_spawn still hidden and denied
    let mock_send = MockTmuxRunner::new();
    let mut srv_send = AgentMuxMcp::new(
        mock_send.clone(),
        McpPolicy {
            allow_send: true,
            allow_spawn: false,
        },
    );
    let list_send = mcp_call(&mut srv_send, 1, "tools/list", json!({}));
    let names_send: Vec<&str> = list_send["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names_send,
        vec!["mux_list", "mux_status", "mux_capture", "mux_send"]
    );

    let ok_send = mcp_call(
        &mut srv_send,
        2,
        "tools/call",
        json!({
            "name": "mux_send",
            "arguments": {
                "session": "dev",
                "pane": "0.0",
                "text": "-l status",
                "enter": true
            }
        }),
    );
    assert_eq!(ok_send["result"]["isError"], false);
    assert_eq!(tool_json(&ok_send)["literal"], true);
    assert_eq!(
        mock_send.recorded_calls(),
        vec![
            vec!["send-keys", "-t", "=dev:0.0", "-l", "--", "-l status"],
            vec!["send-keys", "-t", "=dev:0.0", "--", "Enter"],
        ]
    );

    // Conflicting selectors in mux_send rejected
    let bad_send = mcp_call(
        &mut srv_send,
        3,
        "tools/call",
        json!({
            "name": "mux_send",
            "arguments": {"session": "dev", "pane": "0.0", "all": true, "text": "hi"}
        }),
    );
    assert_eq!(bad_send["result"]["isError"], true);

    // mux_spawn still blocked
    let still_denied = mcp_call(
        &mut srv_send,
        4,
        "tools/call",
        json!({
            "name": "mux_spawn",
            "arguments": {"session": "dev2", "agents": "claude:1"}
        }),
    );
    assert_eq!(still_denied["result"]["isError"], true);

    // Allow spawn + send: all 5 tools listed and mux_spawn executes cleanly
    let mock_all = MockTmuxRunner::new();
    let mut srv_all = AgentMuxMcp::new(
        mock_all.clone(),
        McpPolicy {
            allow_send: true,
            allow_spawn: true,
        },
    );
    let list_all = mcp_call(&mut srv_all, 5, "tools/list", json!({}));
    let names_all: Vec<&str> = list_all["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names_all,
        vec![
            "mux_list",
            "mux_status",
            "mux_capture",
            "mux_send",
            "mux_spawn"
        ]
    );

    let ok_spawn = mcp_call(
        &mut srv_all,
        6,
        "tools/call",
        json!({
            "name": "mux_spawn",
            "arguments": {
                "session": "team1",
                "agents": "claude:1,codex:1",
                "layout": "even-vertical",
                "dry_run": false
            }
        }),
    );
    assert_eq!(ok_spawn["result"]["isError"], false);
    assert_eq!(tool_json(&ok_spawn)["pane_count"], 2);
    assert_eq!(mock_all.recorded_calls().len(), 5);

    // Unknown parameter rejected (additionalProperties: false)
    let extra_param = mcp_call(
        &mut srv_all,
        7,
        "tools/call",
        json!({"name": "mux_list", "arguments": {"injected": true}}),
    );
    assert_eq!(extra_param["result"]["isError"], true);
    assert!(
        extra_param["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unexpected parameter")
    );
}

#[test]
fn cli_binary_spawn_dry_run_json_and_flag_injection_rejection() {
    let bin = env!("CARGO_BIN_EXE_agentmux");

    let out = Command::new(bin)
        .args([
            "spawn",
            "demo-1",
            "--agents",
            "claude:2,codex:1,agy:1",
            "--cwd",
            "/tmp/workspace",
            "--layout",
            "tiled",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run agentmux spawn --dry-run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).expect("valid JSON output");
    assert_eq!(payload["session"], "demo-1");
    assert_eq!(payload["dry_run"], true);
    assert_eq!(payload["pane_count"], 4);

    // Flag-like session name passed after `--` must still be rejected by validator
    let bad = Command::new(bin)
        .args([
            "spawn",
            "--agents",
            "claude:1",
            "--dry-run",
            "--",
            "-evil-session",
        ])
        .output()
        .expect("run agentmux spawn with bad session");
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(stderr.contains("cannot start with '-'"));
}

#[test]
fn cli_binary_mcp_stdio_e2e_enforces_default_read_only_and_opt_in_flags() {
    let bin = env!("CARGO_BIN_EXE_agentmux");

    // 1. Default `agentmux mcp` (no flags): only 3 read-only tools, mutating calls rejected
    let mut child = Command::new(bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentmux mcp");
    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"mux_send","arguments":{{"session":"demo","pane":"0.0","text":"hi"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"mux_spawn","arguments":{{"session":"demo","agents":"claude:1","dry_run":true}}}}}}"#
        )
        .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let lines: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "agentmux");
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 3);
    assert_eq!(lines[2]["result"]["isError"], true);
    assert_eq!(lines[3]["result"]["isError"], true);

    // 2. Opt-in `agentmux mcp --allow-send --allow-spawn`: 5 tools, dry-run spawn succeeds
    let mut child2 = Command::new(bin)
        .args(["mcp", "--allow-send", "--allow-spawn"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agentmux mcp with opt-in flags");
    {
        let mut stdin = child2.stdin.take().unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"mux_spawn","arguments":{{"session":"demo","agents":"claude:2,agy:1","dry_run":true}}}}}}"#
        )
        .unwrap();
    }
    let output2 = child2.wait_with_output().unwrap();
    assert!(output2.status.success());
    let lines2: Vec<Value> = String::from_utf8(output2.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines2.len(), 2);
    assert_eq!(lines2[0]["result"]["tools"].as_array().unwrap().len(), 5);
    assert_eq!(lines2[1]["result"]["isError"], false);
    let spawned: Value =
        serde_json::from_str(lines2[1]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(spawned["pane_count"], 3);
    assert_eq!(spawned["dry_run"], true);
}
