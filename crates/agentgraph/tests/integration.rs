//! Subprocess CLI integration tests for `agentgraph`.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempWorkspace {
    dir: PathBuf,
    store: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentgraph-itest-{tag}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        let store = dir.join(".agentgraph").join("tasks.jsonl");
        Self { dir, store }
    }

    fn store_arg(&self) -> String {
        self.store.to_string_lossy().into_owned()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_agentgraph"))
            .arg("--store")
            .arg(self.store_arg())
            .args(args)
            .output()
            .expect("failed to execute agentgraph binary")
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "expected success for {:?}\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("stdout must be UTF-8")
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn read_jsonl_ids(path: &Path) -> Vec<String> {
    let text = fs::read_to_string(path).expect("read store jsonl");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let v: Value = serde_json::from_str(l).expect("valid JSON line");
            v["id"].as_str().expect("task id").to_string()
        })
        .collect()
}

#[test]
fn cli_empty_graph_workflow() {
    let ws = TempWorkspace::new("empty");

    let init1 = ws.run_ok(&["init"]);
    assert!(init1.contains("Initialized"));
    let init2 = ws.run_ok(&["init"]);
    assert!(init2.contains("already initialized"));

    let list_json: Value = serde_json::from_str(&ws.run_ok(&["list", "--json"])).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 0);

    let ready_json: Value = serde_json::from_str(&ws.run_ok(&["ready", "--json"])).unwrap();
    assert_eq!(ready_json.as_array().unwrap().len(), 0);

    let next_json: Value = serde_json::from_str(&ws.run_ok(&["next", "--json"])).unwrap();
    assert!(next_json.is_null());

    let board = ws.run_ok(&["board"]);
    assert!(board.contains("OPEN (0)"));
    assert!(board.contains("IN_PROGRESS (0)"));
    assert!(board.contains("BLOCKED (0)"));
    assert!(board.contains("DONE (0)"));

    let tree = ws.run_ok(&["tree"]);
    assert!(tree.contains("No tasks"));

    let mmd = ws.run_ok(&["export", "--format", "mermaid"]);
    assert!(mmd.starts_with("flowchart LR\n"));

    let dot = ws.run_ok(&["export", "--format", "dot"]);
    assert!(dot.starts_with("digraph agentgraph {\n"));
    assert!(dot.trim_end().ends_with('}'));

    let exp_json: Value =
        serde_json::from_str(&ws.run_ok(&["export", "--format", "json"])).unwrap();
    assert_eq!(exp_json["validation"]["valid"], true);
    assert_eq!(exp_json["analysis"]["critical_path"]["total_effort"], 0);

    let doc = ws.run_ok(&["doctor"]);
    assert!(doc.contains("OK:"));
}

#[test]
fn cli_diamond_dag_critical_path_unlock_and_views() {
    let ws = TempWorkspace::new("diamond");
    ws.run_ok(&["init"]);

    // Add tasks intentionally out of alphabetical ID order to verify deterministic JSONL sorting.
    ws.run_ok(&[
        "add",
        "Bootstrap workspace",
        "--id",
        "t-root",
        "--priority",
        "1",
        "--effort",
        "2",
        "--labels",
        "core,setup",
    ]);
    ws.run_ok(&[
        "add",
        "Light docs branch",
        "--id",
        "t-light",
        "--priority",
        "1",
        "--effort",
        "1",
        "--depends-on",
        "t-root",
    ]);
    ws.run_ok(&[
        "add",
        "Heavy engine branch",
        "--id",
        "t-heavy",
        "--priority",
        "1",
        "--effort",
        "5",
        "--depends-on",
        "t-root",
    ]);
    ws.run_ok(&[
        "add",
        "Final integration",
        "--id",
        "t-finish",
        "--priority",
        "0",
        "--effort",
        "3",
        "--depends-on",
        "t-heavy,t-light",
    ]);

    // Verify JSONL lines on disk are sorted deterministically by ID.
    let ids = read_jsonl_ids(&ws.store);
    assert_eq!(ids, vec!["t-finish", "t-heavy", "t-light", "t-root"]);

    // Next recommendation must be t-root (only ready task, on critical path, unblocks 2 direct).
    let next1: Value = serde_json::from_str(&ws.run_ok(&["next", "--json"])).unwrap();
    assert_eq!(next1["task"]["id"], "t-root");
    assert_eq!(next1["on_critical_path"], true);
    assert_eq!(next1["downstream_unblock_count"], 2);
    assert_eq!(next1["transitive_unblock_count"], 3);
    assert_eq!(next1["critical_path_length"], 10);

    let next1_human = ws.run_ok(&["next"]);
    assert!(next1_human.contains("NEXT: t-root [*]"));
    assert!(next1_human.contains("critical path"));

    // Claim t-root -> disappears from ready queue, appears in IN_PROGRESS column on board.
    ws.run_ok(&["claim", "t-root", "--owner", "agent-alpha"]);
    let ready_during: Value = serde_json::from_str(&ws.run_ok(&["ready", "--json"])).unwrap();
    assert_eq!(ready_during.as_array().unwrap().len(), 0);

    let board1 = ws.run_ok(&["board"]);
    assert!(board1.contains("IN_PROGRESS (1)"));
    assert!(board1.contains("@agent-alpha"));

    // Complete t-root -> unlocks t-heavy and t-light; t-heavy ranks #1 because it is on critical path!
    let done_out = ws.run_ok(&["done", "t-root"]);
    assert!(done_out.contains("t-heavy"));
    assert!(done_out.contains("t-light"));

    let ready_after: Value = serde_json::from_str(&ws.run_ok(&["ready", "--json"])).unwrap();
    let ready_arr = ready_after.as_array().unwrap();
    assert_eq!(ready_arr.len(), 2);
    assert_eq!(ready_arr[0]["task"]["id"], "t-heavy");
    assert_eq!(ready_arr[0]["on_critical_path"], true);
    assert_eq!(ready_arr[1]["task"]["id"], "t-light");
    assert_eq!(ready_arr[1]["on_critical_path"], false);

    let next2: Value = serde_json::from_str(&ws.run_ok(&["next", "--json"])).unwrap();
    assert_eq!(next2["task"]["id"], "t-heavy");
    assert_eq!(next2["critical_path_length"], 8);

    // Block t-light with a reason and verify board + filtered list.
    ws.run_ok(&["block", "t-light", "--reason", "waiting on review"]);
    let blocked_list: Value =
        serde_json::from_str(&ws.run_ok(&["list", "--status", "blocked", "--json"])).unwrap();
    assert_eq!(blocked_list.as_array().unwrap().len(), 1);
    assert_eq!(blocked_list[0]["id"], "t-light");
    assert_eq!(blocked_list[0]["blocked_reason"], "waiting on review");

    let board2 = ws.run_ok(&["board"]);
    assert!(board2.contains("OPEN (2)"));
    assert!(board2.contains("BLOCKED (1)"));
    assert!(board2.contains("DONE (1)"));
    assert!(board2.contains("! waiting on review"));

    // Tree shows critical path marker, status badges, and shared diamond merge node.
    let tree = ws.run_ok(&["tree"]);
    assert!(tree.contains("[DONE]"));
    assert!(tree.contains("[BLOCKED]"));
    assert!(tree.contains("[*] t-heavy"));
    assert!(tree.contains("[*] t-finish"));
    assert!(tree.contains("(shared)"));

    // Mermaid and DOT exports contain valid headers, quoted labels, and expected edges.
    let mmd = ws.run_ok(&["export", "--format", "mermaid"]);
    assert!(mmd.starts_with("flowchart LR\n"));
    assert!(mmd.contains("t_root --> t_heavy"));
    assert!(mmd.contains("t_heavy ==> t_finish"));
    assert!(mmd.contains("classDef critical"));

    let dot = ws.run_ok(&["export", "--format", "dot"]);
    assert!(dot.starts_with("digraph agentgraph {\n"));
    assert!(dot.contains("\"t-root\" -> \"t-heavy\""));
    assert!(dot.contains("\"t-heavy\" -> \"t-finish\""));
    assert!(dot.trim_end().ends_with('}'));

    let exp: Value = serde_json::from_str(&ws.run_ok(&["export", "--format", "json"])).unwrap();
    let cp_path: Vec<&str> = exp["analysis"]["critical_path"]["path"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(cp_path, vec!["t-heavy", "t-finish"]);
    assert_eq!(exp["analysis"]["critical_path"]["total_effort"], 8);

    ws.run_ok(&["doctor"]);
}

#[test]
fn cli_cycle_rejection_self_loop_three_hop_and_undep() {
    let ws = TempWorkspace::new("cycles");
    ws.run_ok(&["init"]);

    ws.run_ok(&["add", "Task A", "--id", "a"]);
    ws.run_ok(&["add", "Task B", "--id", "b"]);
    ws.run_ok(&["add", "Task C", "--id", "c"]);

    // Self-loop must be rejected.
    let self_out = ws.run(&["dep", "a", "a"]);
    assert!(!self_out.status.success());
    let self_err = String::from_utf8_lossy(&self_out.stderr);
    assert!(self_err.contains("cycle"), "stderr was: {self_err}");

    // Build b -> a and c -> b, then attempt 3-hop cycle a -> c.
    ws.run_ok(&["dep", "b", "a"]);
    ws.run_ok(&["dep", "c", "b"]);

    let cyc_out = ws.run(&["dep", "a", "c"]);
    assert!(!cyc_out.status.success());
    let cyc_err = String::from_utf8_lossy(&cyc_out.stderr);
    assert!(cyc_err.contains("cycle"), "stderr was: {cyc_err}");

    // Break chain with undep c b, then a -> c becomes acyclic and succeeds.
    ws.run_ok(&["undep", "c", "b"]);
    ws.run_ok(&["dep", "a", "c"]);

    let doc = ws.run_ok(&["doctor"]);
    assert!(doc.contains("OK:"));
}

#[test]
fn cli_pagerank_hub_ranks_above_leaf_in_disconnected_graph() {
    let ws = TempWorkspace::new("pagerank");
    ws.run_ok(&["init"]);

    // Component 1: hub blocking 4 leaves (same effort 1, same priority 1).
    ws.run_ok(&[
        "add",
        "Core Hub",
        "--id",
        "hub",
        "--priority",
        "1",
        "--effort",
        "1",
    ]);
    for i in 1..=4 {
        ws.run_ok(&[
            "add",
            &format!("Leaf {i}"),
            "--id",
            &format!("leaf-{i}"),
            "--priority",
            "1",
            "--effort",
            "1",
            "--depends-on",
            "hub",
        ]);
    }
    // Component 2: disconnected two-node chain of equal total effort 2 so both hub and side-root
    // are on tied critical paths (effort 2), forcing PageRank to break the tie!
    ws.run_ok(&[
        "add",
        "Side Root",
        "--id",
        "side-root",
        "--priority",
        "1",
        "--effort",
        "1",
    ]);
    ws.run_ok(&[
        "add",
        "Side Leaf",
        "--id",
        "side-leaf",
        "--priority",
        "1",
        "--effort",
        "1",
        "--depends-on",
        "side-root",
    ]);

    let exp: Value = serde_json::from_str(&ws.run_ok(&["export", "--format", "json"])).unwrap();
    let pr = exp["analysis"]["pagerank"].as_object().unwrap();
    for (id, score) in pr {
        let v = score.as_f64().expect("finite f64 pagerank");
        assert!(v.is_finite() && v > 0.0, "bad pagerank for {id}: {v}");
    }
    let hub_pr = pr["hub"].as_f64().unwrap();
    let leaf1_pr = pr["leaf-1"].as_f64().unwrap();
    let side_pr = pr["side-root"].as_f64().unwrap();
    assert!(
        hub_pr > leaf1_pr,
        "expected hub ({hub_pr}) > leaf-1 ({leaf1_pr})"
    );
    assert!(
        hub_pr > side_pr,
        "expected 4-fanout hub ({hub_pr}) > 1-fanout side-root ({side_pr})"
    );

    // Ready queue must rank `hub` #1 over `side-root` via higher PageRank centrality!
    let ready: Value = serde_json::from_str(&ws.run_ok(&["ready", "--json"])).unwrap();
    let arr = ready.as_array().unwrap();
    assert_eq!(arr[0]["task"]["id"], "hub");
    assert_eq!(arr[0]["downstream_unblock_count"], 4);
    assert_eq!(arr[1]["task"]["id"], "side-root");
    assert_eq!(arr[1]["downstream_unblock_count"], 1);
}

#[test]
fn cli_doctor_detects_tampered_orphans_and_cycles() {
    let ws = TempWorkspace::new("tampered");
    fs::create_dir_all(ws.store.parent().unwrap()).unwrap();

    let tampered = concat!(
        r#"{"id":"x","title":"X","description":"","status":"open","priority":1,"effort":1,"owner":null,"labels":[],"depends_on":["z","missing-id"],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#,
        "\n",
        r#"{"id":"y","title":"Y","description":"","status":"open","priority":1,"effort":1,"owner":null,"labels":[],"depends_on":["x"],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#,
        "\n",
        r#"{"id":"z","title":"Z","description":"","status":"open","priority":1,"effort":1,"owner":null,"labels":[],"depends_on":["y"],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#,
        "\n"
    );
    fs::write(&ws.store, tampered).unwrap();

    let out = ws.run(&["doctor"]);
    assert!(!out.status.success(), "doctor must fail on tampered JSONL");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("orphan dependency"), "stdout: {stdout}");
    assert!(stdout.contains("missing-id"), "stdout: {stdout}");
    assert!(stdout.contains("dependency cycle"), "stdout: {stdout}");

    let out_json = ws.run(&["doctor", "--json"]);
    assert!(!out_json.status.success());
    let report: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(report["valid"], false);
    assert!(report["issues"].as_array().unwrap().len() >= 2);
}

#[test]
fn cli_deterministic_short_ids_and_validation_errors() {
    let ws1 = TempWorkspace::new("det1");
    let ws2 = TempWorkspace::new("det2");

    let t1: Value = serde_json::from_str(&ws1.run_ok(&[
        "add",
        "Implement DAG engine",
        "--desc",
        "Pure Rust graph algorithms",
        "--labels",
        "graph,rust",
        "--json",
    ]))
    .unwrap();
    let t2: Value = serde_json::from_str(&ws2.run_ok(&[
        "add",
        "Implement DAG engine",
        "--desc",
        "Pure Rust graph algorithms",
        "--labels",
        "rust,graph",
        "--json",
    ]))
    .unwrap();

    let id1 = t1["id"].as_str().unwrap();
    let id2 = t2["id"].as_str().unwrap();
    assert!(id1.starts_with("t-"));
    assert_eq!(id1.len(), 8);
    assert_eq!(id1, id2);
    assert_eq!(t1["labels"], serde_json::json!(["graph", "rust"]));

    // Out-of-range priority and zero effort must fail cleanly.
    let bad_prio = ws1.run(&["add", "Bad priority", "--priority", "9"]);
    assert!(!bad_prio.status.success());

    let bad_effort = ws1.run(&["add", "Bad effort", "--effort", "0"]);
    assert!(!bad_effort.status.success());
}

#[test]
fn cli_concurrent_adds_preserve_all_updates_via_store_lock() {
    let ws = TempWorkspace::new("concurrent");
    ws.run_ok(&["init"]);

    let store_arg = ws.store_arg();
    let mut children = Vec::new();
    for i in 0..8 {
        let child = Command::new(env!("CARGO_BIN_EXE_agentgraph"))
            .arg("--store")
            .arg(&store_arg)
            .args([
                "add",
                &format!("Concurrent Task {i}"),
                "--id",
                &format!("c-{i:02}"),
            ])
            .spawn()
            .expect("spawn concurrent agentgraph add");
        children.push(child);
    }

    for (i, mut child) in children.into_iter().enumerate() {
        let status = child.wait().expect("wait for child");
        assert!(status.success(), "concurrent child {i} failed: {status}");
    }

    let ids = read_jsonl_ids(&ws.store);
    assert_eq!(
        ids,
        vec![
            "c-00", "c-01", "c-02", "c-03", "c-04", "c-05", "c-06", "c-07"
        ]
    );
    let lock_file = ws.store.with_file_name("tasks.jsonl.lock");
    assert!(
        std::fs::symlink_metadata(&lock_file).is_err(),
        "lock file should be removed after all writers exit"
    );
}
