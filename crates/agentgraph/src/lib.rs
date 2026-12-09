//! `agentgraph` — pure-Rust, `#![forbid(unsafe_code)]`, git-friendly JSONL task dependency DAG
//! with cycle detection, Kahn's topological sort, Critical Path Method (CPM), iterative PageRank
//! blocking centrality, ASCII Kanban/tree views, and Mermaid/DOT/JSON export.

#![forbid(unsafe_code)]

pub mod graph;
pub mod model;
pub mod render;

pub use graph::{
    CpmSchedule, CriticalPath, GraphAnalysis, PAGERANK_DAMPING, PAGERANK_ITERATIONS, ReadyTask,
    Recommendation, ValidationIssue, ValidationReport, analyze, analyze_lenient, blocking_pagerank,
    critical_path, downstream_unblock_counts, find_any_cycle, next_recommendation, ready_tasks,
    topological_sort, transitive_downstream_unblock_counts, validate, would_create_cycle,
};
pub use model::{
    DEFAULT_EFFORT, DEFAULT_LOCK_STALE_AFTER, DEFAULT_LOCK_TIMEOUT, DEFAULT_PRIORITY,
    DEFAULT_STORE_PATH, GraphError, MAX_PRIORITY, NewTaskParams, StoreLock, Task, TaskStatus,
    TaskStore, generate_deterministic_id, lock_path_for, priority_label,
};
pub use render::{
    ExportFormat, GraphExport, export_dot, export_json, export_mermaid, render_board,
    render_doctor, render_list, render_next, render_ready, render_tree,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn add_custom(
        store: &mut TaskStore,
        id: &str,
        title: &str,
        priority: u8,
        effort: u32,
        deps: &[&str],
    ) {
        let mut params = NewTaskParams::new(title);
        params.id = Some(id.to_string());
        params.priority = priority;
        params.effort = effort;
        params.depends_on = deps.iter().map(|s| (*s).to_string()).collect();
        store.add_task(params).expect("add_custom should succeed");
    }

    #[test]
    fn empty_graph_algorithms_are_clean_and_nan_free() {
        let store = TaskStore::new();
        let report = validate(&store.tasks_vec());
        assert!(report.valid);
        assert_eq!(report.task_count, 0);
        assert_eq!(report.edge_count, 0);

        let topo = topological_sort(store.task_map()).unwrap();
        assert!(topo.is_empty());

        let cpm = critical_path(store.task_map()).unwrap();
        assert!(cpm.path.is_empty());
        assert!(cpm.critical_nodes.is_empty());
        assert_eq!(cpm.total_effort, 0);

        let pr = blocking_pagerank(store.task_map());
        assert!(pr.is_empty());

        let ready = ready_tasks(store.task_map()).unwrap();
        assert!(ready.is_empty());

        let next = next_recommendation(store.task_map()).unwrap();
        assert!(next.is_none());

        let analysis = analyze(store.task_map()).unwrap();
        let board = render_board(store.task_map(), &analysis);
        assert!(board.contains("OPEN (0)"));
        assert!(board.contains("IN_PROGRESS (0)"));
        assert!(board.contains("BLOCKED (0)"));
        assert!(board.contains("DONE (0)"));

        let tree = render_tree(store.task_map(), &analysis);
        assert!(tree.contains("No tasks"));

        let mmd = export_mermaid(store.task_map(), &analysis);
        assert!(mmd.starts_with("flowchart LR\n"));

        let dot = export_dot(store.task_map(), &analysis);
        assert!(dot.starts_with("digraph agentgraph {"));
        assert!(dot.trim_end().ends_with('}'));

        let json_str = export_json(store.task_map(), &analysis, &report).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["tasks"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn deterministic_ids_and_sorted_jsonl_roundtrip() {
        let mut s1 = TaskStore::new();
        let mut p1 = NewTaskParams::new("Build storage layer");
        p1.labels = vec!["zeta".into(), "alpha".into(), "alpha".into()];
        let t1 = s1.add_task(p1).unwrap();
        assert!(t1.id.starts_with("t-"));
        assert_eq!(t1.id.len(), 8);
        assert_eq!(t1.labels, vec!["alpha", "zeta"]);

        // Adding the exact same title again produces a deterministic distinct ID.
        let t1_dup = s1
            .add_task(NewTaskParams::new("Build storage layer"))
            .unwrap();
        assert_ne!(t1.id, t1_dup.id);
        assert!(t1_dup.id.starts_with("t-"));
        assert_eq!(t1_dup.id.len(), 8);

        // Fresh store with the same sequence gets the exact same IDs.
        let mut s2 = TaskStore::new();
        let t2 = s2
            .add_task(NewTaskParams::new("Build storage layer"))
            .unwrap();
        let t2_dup = s2
            .add_task(NewTaskParams::new("Build storage layer"))
            .unwrap();
        assert_eq!(t1.id, t2.id);
        assert_eq!(t1_dup.id, t2_dup.id);

        // Add custom IDs out of order and confirm JSONL output is sorted by ID.
        add_custom(&mut s1, "z-last", "Last alphabetically", 2, 1, &[]);
        add_custom(&mut s1, "a-first", "First alphabetically", 2, 1, &[]);

        let jsonl = s1.serialize_jsonl().unwrap();
        let ids: Vec<String> = jsonl
            .lines()
            .map(|l| serde_json::from_str::<Task>(l).unwrap().id)
            .collect();
        let mut sorted_ids = ids.clone();
        sorted_ids.sort();
        assert_eq!(ids, sorted_ids);
        assert_eq!(ids[0], "a-first");
        assert_eq!(ids.last().unwrap(), "z-last");

        // Parse back and verify equality.
        let parsed_raw = TaskStore::parse_jsonl_raw(&jsonl).unwrap();
        let reloaded = TaskStore::from_tasks(parsed_raw).unwrap();
        assert_eq!(reloaded, s1);
    }

    #[test]
    fn rejects_self_loop_and_three_hop_cycle() {
        let mut store = TaskStore::new();
        add_custom(&mut store, "a", "Step A", 1, 1, &[]);
        add_custom(&mut store, "b", "Step B", 1, 1, &["a"]);
        add_custom(&mut store, "c", "Step C", 1, 1, &["b"]);

        // Self-loop rejection on dep.
        let self_err = store.add_dependency("a", "a").unwrap_err();
        assert!(matches!(self_err, GraphError::CycleDetected { .. }));

        // 3-hop cycle: a depends_on c (since c -> b -> a already exists).
        let cycle_err = store.add_dependency("a", "c").unwrap_err();
        match cycle_err {
            GraphError::CycleDetected { path } => {
                assert_eq!(path.first().map(String::as_str), Some("a"));
                assert_eq!(path.last().map(String::as_str), Some("a"));
                assert!(path.contains(&"b".to_string()));
                assert!(path.contains(&"c".to_string()));
            }
            other => panic!("expected CycleDetected, got {other:?}"),
        }

        // Self-loop rejection on add_task with custom ID.
        let mut bad = NewTaskParams::new("Self dep");
        bad.id = Some("x".into());
        bad.depends_on = vec!["x".into()];
        let err = store.add_task(bad).unwrap_err();
        assert!(matches!(err, GraphError::CycleDetected { .. }));
    }

    #[test]
    fn validate_detects_tampered_orphans_cycles_duplicates_and_bad_fields() {
        let tampered_jsonl = concat!(
            r#"{"id":"a","title":"A","description":"","status":"open","priority":1,"effort":2,"owner":null,"labels":[],"depends_on":["c","ghost"],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"id":"b","title":"B","description":"","status":"open","priority":9,"effort":0,"owner":null,"labels":[],"depends_on":["a","b"],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"id":"c","title":"C","description":"","status":"open","priority":2,"effort":1,"owner":null,"labels":[],"depends_on":["b"],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#,
            "\n",
            r#"{"id":"c","title":"C dup","description":"","status":"open","priority":2,"effort":1,"owner":null,"labels":[],"depends_on":[],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"#,
            "\n"
        );

        let raw = TaskStore::parse_jsonl_raw(tampered_jsonl).unwrap();
        let report = validate(&raw);
        assert!(!report.valid);
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, ValidationIssue::DuplicateId { id, count: 2 } if id == "c"))
        );
        assert!(report.issues.iter().any(|i| matches!(
            i,
            ValidationIssue::OrphanDependency { task_id, missing_dep }
                if task_id == "a" && missing_dep == "ghost"
        )));
        assert!(
            report.issues.iter().any(
                |i| matches!(i, ValidationIssue::SelfDependency { task_id } if task_id == "b")
            )
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, ValidationIssue::Cycle { .. }))
        );
        assert!(report.issues.iter().any(|i| matches!(
            i,
            ValidationIssue::InvalidPriority { task_id, priority: 9 } if task_id == "b"
        )));
        assert!(
            report
                .issues
                .iter()
                .any(|i| matches!(i, ValidationIssue::ZeroEffort { task_id } if task_id == "b"))
        );
    }

    #[test]
    fn topological_sort_respects_deps_and_priority_id_tiebreak() {
        let mut store = TaskStore::new();
        add_custom(&mut store, "t-root-slow", "Low prio root", 2, 1, &[]);
        add_custom(&mut store, "t-root-fast", "High prio root", 0, 1, &[]);
        add_custom(&mut store, "t-root-a", "Tie prio A", 1, 1, &[]);
        add_custom(&mut store, "t-root-b", "Tie prio B", 1, 1, &[]);
        add_custom(
            &mut store,
            "t-child",
            "P0 child of slow",
            0,
            1,
            &["t-root-slow"],
        );

        let order = topological_sort(store.task_map()).unwrap();
        assert_eq!(
            order,
            vec![
                "t-root-fast",
                "t-root-a",
                "t-root-b",
                "t-root-slow",
                "t-child"
            ]
        );
    }

    #[test]
    fn diamond_dag_exact_critical_path_and_slack() {
        let mut store = TaskStore::new();
        add_custom(&mut store, "a", "Start", 1, 2, &[]);
        add_custom(&mut store, "b", "Heavy branch", 1, 5, &["a"]);
        add_custom(&mut store, "c", "Light branch", 1, 1, &["a"]);
        add_custom(&mut store, "d", "Finish", 1, 3, &["b", "c"]);

        let cpm = critical_path(store.task_map()).unwrap();
        assert_eq!(cpm.path, vec!["a", "b", "d"]);
        assert_eq!(cpm.total_effort, 10);
        assert!(cpm.critical_nodes.contains("a"));
        assert!(cpm.critical_nodes.contains("b"));
        assert!(cpm.critical_nodes.contains("d"));
        assert!(!cpm.critical_nodes.contains("c"));
        assert_eq!(cpm.schedule["c"].slack, 4);
        assert_eq!(cpm.schedule["b"].slack, 0);

        // Complete "a" -> remaining critical path shrinks to ["b", "d"] with effort 8.
        store.complete_task("a").unwrap();
        let cpm2 = critical_path(store.task_map()).unwrap();
        assert_eq!(cpm2.path, vec!["b", "d"]);
        assert_eq!(cpm2.total_effort, 8);

        // Complete all remaining tasks -> critical path becomes empty, total effort 0.
        store.complete_task("b").unwrap();
        store.complete_task("c").unwrap();
        store.complete_task("d").unwrap();
        let cpm3 = critical_path(store.task_map()).unwrap();
        assert!(cpm3.path.is_empty());
        assert_eq!(cpm3.total_effort, 0);
    }

    #[test]
    fn disconnected_graph_cpm_and_pagerank_finite_no_nan() {
        let mut store = TaskStore::new();
        // Component 1: hub -> leaf1, leaf2 (effort 1 + 2 = 3)
        add_custom(&mut store, "hub", "Component 1 Hub", 2, 1, &[]);
        add_custom(&mut store, "leaf1", "Leaf 1", 2, 2, &["hub"]);
        add_custom(&mut store, "leaf2", "Leaf 2", 2, 2, &["hub"]);
        // Component 2: isolated heavy node (effort 9)
        add_custom(&mut store, "solo", "Standalone Heavy", 2, 9, &[]);

        let cpm = critical_path(store.task_map()).unwrap();
        assert_eq!(cpm.path, vec!["solo"]);
        assert_eq!(cpm.total_effort, 9);

        let pr = blocking_pagerank(store.task_map());
        assert_eq!(pr.len(), 4);
        assert!(pr.values().all(|v| v.is_finite() && *v > 0.0));
        let sum: f64 = pr.values().sum();
        assert!((sum - 1.0).abs() < 1e-6, "PageRank sum was {sum}");
        assert!(pr["hub"] > pr["leaf1"]);
        assert!(pr["hub"] > pr["solo"]);
    }

    #[test]
    fn pagerank_hub_ranks_higher_than_leaves_and_deep_chain_outranks_shallow() {
        let mut store = TaskStore::new();
        // Deep bottleneck: root -> mid -> {l1, l2, l3}
        add_custom(&mut store, "root", "Core foundation", 2, 1, &[]);
        add_custom(&mut store, "mid", "Middleware", 2, 1, &["root"]);
        add_custom(&mut store, "l1", "Feature 1", 2, 1, &["mid"]);
        add_custom(&mut store, "l2", "Feature 2", 2, 1, &["mid"]);
        add_custom(&mut store, "l3", "Feature 3", 2, 1, &["mid"]);
        // Shallow bottleneck: shallow -> l4
        add_custom(&mut store, "shallow", "Side task", 2, 1, &[]);
        add_custom(&mut store, "l4", "Side leaf", 2, 1, &["shallow"]);

        let pr = blocking_pagerank(store.task_map());
        assert!(pr.values().all(|v| v.is_finite()));
        assert!(pr["root"] > pr["l1"]);
        assert!(pr["mid"] > pr["l1"]);
        assert!(
            pr["root"] > pr["shallow"],
            "expected deep bottleneck root ({}) > shallow ({})",
            pr["root"],
            pr["shallow"]
        );

        let direct = downstream_unblock_counts(store.task_map());
        let transitive = transitive_downstream_unblock_counts(store.task_map());
        assert_eq!(direct["mid"], 3);
        assert_eq!(direct["root"], 1);
        assert_eq!(transitive["root"], 4);
        assert_eq!(direct["l1"], 0);
    }

    #[test]
    fn ready_queue_ranking_and_unlocking_after_done() {
        let mut store = TaskStore::new();
        // Critical path: cp1 (effort 5) -> cp2 (effort 5), total = 10.
        add_custom(&mut store, "cp1", "Critical root", 2, 5, &[]);
        add_custom(&mut store, "cp2", "Critical follow-up", 0, 5, &["cp1"]);
        // Non-critical P0 hub blocking 2 leaves: total effort 1 + 1 = 2.
        add_custom(&mut store, "p0-hub", "P0 hub", 0, 1, &[]);
        add_custom(&mut store, "p0-leaf1", "P0 leaf 1", 2, 1, &["p0-hub"]);
        add_custom(&mut store, "p0-leaf2", "P0 leaf 2", 2, 1, &["p0-hub"]);
        // Non-critical P0 solo leaf (same priority as p0-hub, lower PageRank).
        add_custom(&mut store, "p0-solo", "P0 solo", 0, 1, &[]);

        let ready = ready_tasks(store.task_map()).unwrap();
        let ready_ids: Vec<&str> = ready.iter().map(|r| r.task.id.as_str()).collect();
        // Ranking: (on_critical_path DESC, priority ASC, pagerank DESC, id ASC)
        // cp1 is on critical path -> #1 even though priority is P2!
        // Between non-critical P0 tasks, p0-hub has higher PageRank than p0-solo -> #2 then #3.
        assert_eq!(ready_ids, vec!["cp1", "p0-hub", "p0-solo"]);

        let rec = next_recommendation(store.task_map()).unwrap().unwrap();
        assert_eq!(rec.task.id, "cp1");
        assert!(rec.on_critical_path);
        assert_eq!(rec.downstream_unblock_count, 1);
        assert!(rec.explanation.contains("critical path"));
        assert!(rec.explanation.contains("unblocks 1 downstream task"));

        // Completing cp1 unlocks cp2, which becomes the new #1 recommendation!
        store.complete_task("cp1").unwrap();
        let rec2 = next_recommendation(store.task_map()).unwrap().unwrap();
        assert_eq!(rec2.task.id, "cp2");
        assert!(rec2.on_critical_path);
    }

    #[test]
    fn mermaid_and_dot_exports_handle_reserved_ids_and_quotes() {
        let mut store = TaskStore::new();
        add_custom(&mut store, "end", "Parse \"quoted\" spec", 0, 3, &[]);
        add_custom(&mut store, "t-next", "Deploy [v1]", 1, 2, &["end"]);

        let analysis = analyze(store.task_map()).unwrap();
        let mmd = export_mermaid(store.task_map(), &analysis);
        assert!(mmd.starts_with("flowchart LR\n"));
        // Reserved keyword "end" is safely prefixed to n_end.
        assert!(mmd.contains("n_end[\"[*] end: Parse &quot;quoted&quot; spec"));
        assert!(mmd.contains("n_end ==> t_next"));
        assert!(mmd.contains("classDef critical"));

        let dot = export_dot(store.task_map(), &analysis);
        assert!(dot.starts_with("digraph agentgraph {\n"));
        assert!(dot.contains("Parse \\\"quoted\\\" spec"));
        assert!(dot.contains("\"end\" -> \"t-next\""));
        assert!(dot.trim_end().ends_with('}'));

        // Non-tight shortcut edge between two critical nodes should not be highlighted as critical.
        let mut s2 = TaskStore::new();
        add_custom(&mut s2, "a", "A", 1, 2, &[]);
        add_custom(&mut s2, "b", "B", 1, 4, &["a"]);
        add_custom(&mut s2, "c", "C", 1, 2, &["a", "b"]);
        let a2 = analyze(s2.task_map()).unwrap();
        let mmd2 = export_mermaid(s2.task_map(), &a2);
        assert!(mmd2.contains("a ==> b"));
        assert!(mmd2.contains("b ==> c"));
        assert!(mmd2.contains("a --> c"));
    }

    #[test]
    fn board_and_tree_handle_unicode_diamonds_and_tampered_cycles() {
        let mut store = TaskStore::new();
        add_custom(
            &mut store,
            "r",
            "Root — café 🚀 very long title exceeding cell width",
            0,
            2,
            &[],
        );
        add_custom(&mut store, "b1", "Branch 1", 1, 3, &["r"]);
        add_custom(&mut store, "b2", "Branch 2", 2, 1, &["r"]);
        add_custom(&mut store, "m", "Merge", 1, 2, &["b1", "b2"]);
        store.claim_task("b1", "worker-1").unwrap();
        store
            .block_task("b2", Some("waiting on spec".into()))
            .unwrap();

        let analysis = analyze(store.task_map()).unwrap();
        let board = render_board(store.task_map(), &analysis);
        assert!(board.contains("OPEN (2)"));
        assert!(board.contains("IN_PROGRESS (1)"));
        assert!(board.contains("BLOCKED (1)"));
        assert!(board.contains("DONE (0)"));
        assert!(board.contains("@worker-1"));
        assert!(board.contains("! waiting on spec"));

        let tree = render_tree(store.task_map(), &analysis);
        assert!(tree.contains("[*] r [OPEN]"));
        assert!(tree.contains("[IN_PROGRESS]"));
        assert!(tree.contains("[BLOCKED]"));
        assert!(tree.contains("(shared)"));

        // Tampered cyclic graph renders safely without infinite recursion.
        let mut cyclic: BTreeMap<String, Task> = BTreeMap::new();
        cyclic.insert(
            "x".into(),
            Task {
                id: "x".into(),
                title: "X".into(),
                description: String::new(),
                status: TaskStatus::Open,
                priority: 1,
                effort: 1,
                owner: None,
                labels: vec![],
                depends_on: vec!["y".into()],
                blocked_reason: None,
                created_at: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
            },
        );
        cyclic.insert(
            "y".into(),
            Task {
                id: "y".into(),
                title: "Y".into(),
                description: String::new(),
                status: TaskStatus::Open,
                priority: 1,
                effort: 1,
                owner: None,
                labels: vec![],
                depends_on: vec!["x".into()],
                blocked_reason: None,
                created_at: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
            },
        );
        let lenient = analyze_lenient(&cyclic);
        assert!(lenient.topological_order.is_none());
        let cyc_tree = render_tree(&cyclic, &lenient);
        assert!(cyc_tree.contains("(cycle!)"));
    }

    #[test]
    fn deep_linear_chain_5000_nodes_validates_and_renders_without_stack_overflow() {
        // Run on a deliberately tiny 256 KiB stack to prove zero recursive stack growth.
        let handle = std::thread::Builder::new()
            .name("deep-dag-test".to_string())
            .stack_size(256 * 1024)
            .spawn(|| {
                const N: usize = 5_000;
                let mut tasks = BTreeMap::new();
                for i in 0..N {
                    let id = format!("n{i:05}");
                    let depends_on = if i == 0 {
                        Vec::new()
                    } else {
                        vec![format!("n{:05}", i - 1)]
                    };
                    tasks.insert(
                        id.clone(),
                        Task {
                            id,
                            title: format!("Step {i}"),
                            description: String::new(),
                            status: TaskStatus::Open,
                            priority: 2,
                            effort: 1,
                            owner: None,
                            labels: Vec::new(),
                            depends_on,
                            blocked_reason: None,
                            created_at: "2026-01-01T00:00:00Z".to_string(),
                            updated_at: "2026-01-01T00:00:00Z".to_string(),
                        },
                    );
                }

                let raw: Vec<Task> = tasks.values().cloned().collect();
                let report = validate(&raw);
                assert!(report.valid);
                assert_eq!(report.task_count, N);
                assert_eq!(report.edge_count, N - 1);

                let cpm = critical_path(&tasks).unwrap();
                assert_eq!(cpm.total_effort, N as u64);
                assert_eq!(cpm.path.len(), N);

                let analysis = GraphAnalysis {
                    topological_order: None,
                    critical_path: cpm,
                    pagerank: BTreeMap::new(),
                    downstream_unblock_counts: BTreeMap::new(),
                    transitive_unblock_counts: BTreeMap::new(),
                    ready: Vec::new(),
                    next: None,
                };
                let tree = render_tree(&tasks, &analysis);
                assert!(tree.contains("[*] n00000 [OPEN]"));
                assert!(tree.contains("[*] n04999 [OPEN]"));
                assert_eq!(tree.lines().count(), N + 1);

                // Introduce a 5,000-node cycle and ensure iterative detect_cycles finds it safely.
                let mut cyclic_raw = raw;
                cyclic_raw[0].depends_on.push(format!("n{:05}", N - 1));
                let cyc_report = validate(&cyclic_raw);
                assert!(!cyc_report.valid);
                assert!(cyc_report.issues.iter().any(|issue| matches!(
                    issue,
                    ValidationIssue::Cycle { path } if path.len() == N + 1
                )));
            })
            .expect("spawn deep-dag-test thread");
        handle.join().expect("deep-dag-test thread panicked");
    }

    #[test]
    fn mermaid_escapes_html_xss_and_prefixes_all_reserved_keywords() {
        let mut store = TaskStore::new();
        let reserved = ["default", "o", "x", "call", "href", "end"];
        for id in reserved {
            add_custom(
                &mut store,
                id,
                "A & B <script>alert(\"xss\")</script> #42",
                1,
                1,
                &[],
            );
        }

        let analysis = analyze(store.task_map()).unwrap();
        let mmd = export_mermaid(store.task_map(), &analysis);

        // Every reserved keyword must be safely prefixed with `n_`.
        for id in reserved {
            let expected_decl = format!("  n_{id}[\"");
            assert!(
                mmd.contains(&expected_decl),
                "expected prefixed node '{expected_decl}' in:\n{mmd}"
            );
        }

        // Every HTML/XSS control character in labels must be escaped properly.
        assert!(
            mmd.contains("A &amp; B &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt; &#35;42"),
            "unexpected Mermaid label escaping:\n{mmd}"
        );
        assert!(!mmd.contains("<script>"));
        assert!(!mmd.contains("</script>"));
    }

    #[test]
    fn store_lock_ownership_verified_drop_and_stale_recovery() {
        use std::time::Duration;

        let dir =
            std::env::temp_dir().join(format!("agentgraph-lock-utest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("tasks.jsonl");
        let lock_path = lock_path_for(&store_path);

        // 1. Exclusive acquire + contention timeout while fresh.
        let lock_a = StoreLock::acquire_with_options(
            &store_path,
            Duration::from_millis(200),
            Duration::from_secs(60),
        )
        .unwrap();
        assert!(lock_path.exists());
        assert_eq!(std::fs::read_to_string(&lock_path).unwrap(), lock_a.token());

        let err = StoreLock::acquire_with_options(
            &store_path,
            Duration::from_millis(40),
            Duration::from_secs(60),
        )
        .unwrap_err();
        assert!(matches!(err, GraphError::Io(msg) if msg.contains("timed out")));

        // 2. Stale-lock atomic rename recovery + verified Drop does not remove new holder's lock.
        std::thread::sleep(Duration::from_millis(45));
        let lock_b = StoreLock::acquire_with_options(
            &store_path,
            Duration::from_millis(200),
            Duration::from_millis(20),
        )
        .unwrap();
        assert_ne!(lock_a.token(), lock_b.token());
        assert_eq!(std::fs::read_to_string(&lock_path).unwrap(), lock_b.token());

        // Dropping stale lock_a MUST NOT remove lock_b's lock file.
        drop(lock_a);
        assert!(lock_path.exists());
        assert_eq!(std::fs::read_to_string(&lock_path).unwrap(), lock_b.token());

        // Dropping lock_b cleanly removes the lock file.
        drop(lock_b);
        assert!(!lock_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn broken_symlink_store_and_lock_are_rejected_cleanly() {
        use std::os::unix::fs::symlink;
        use std::time::Duration;

        let dir =
            std::env::temp_dir().join(format!("agentgraph-symlink-utest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let store_path = dir.join("tasks.jsonl");
        let missing_target = dir.join("does-not-exist.jsonl");
        symlink(&missing_target, &store_path).unwrap();

        let init_err = TaskStore::init_file(&store_path).unwrap_err();
        assert!(
            matches!(init_err, GraphError::Io(ref m) if m.contains("non-regular")),
            "init_file error was: {init_err:?}"
        );

        let load_raw_err = TaskStore::load_raw_file(&store_path).unwrap_err();
        assert!(
            matches!(load_raw_err, GraphError::Io(ref m) if m.contains("non-regular")),
            "load_raw_file error was: {load_raw_err:?}"
        );

        let load_or_new_err = TaskStore::load_or_new_file(&store_path).unwrap_err();
        assert!(
            matches!(load_or_new_err, GraphError::Io(ref m) if m.contains("non-regular")),
            "load_or_new_file error was: {load_or_new_err:?}"
        );

        let save_err = TaskStore::new().save_file(&store_path).unwrap_err();
        assert!(
            matches!(save_err, GraphError::Io(ref m) if m.contains("non-regular")),
            "save_file error was: {save_err:?}"
        );

        // Broken symlink at lock path must also be refused.
        let lock_path = lock_path_for(&store_path);
        symlink(&missing_target, &lock_path).unwrap();
        let lock_err = StoreLock::acquire_with_options(
            &store_path,
            Duration::from_millis(50),
            Duration::from_secs(60),
        )
        .unwrap_err();
        assert!(
            matches!(lock_err, GraphError::Io(ref m) if m.contains("non-regular")),
            "lock error was: {lock_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
