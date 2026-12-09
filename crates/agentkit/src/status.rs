//! `agentkit status` — Sleek box-drawing Control Room summary for any project directory.

use crate::doctor::AgentHookCheck;
use crate::{MAX_INSPECT_CONFIG_BYTES, pad_display, safe_check_agent_status};
use agentgraph::{TaskStatus, TaskStore, analyze_lenient};
use agentmem::memory::{DEFAULT_STORE_PATH as MEM_DEFAULT_PATH, MemoryStore};
use agentpost::{DEFAULT_STORE_DIR as POST_DEFAULT_DIR, Store as PostStore};
use agentshield::install::AgentTarget;
use agentshield::policy::{EnforcementMode, Policy, read_regular_file_bounded};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Project-level AgentShield policy summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldStatus {
    pub project_config_present: bool,
    pub project_config_path: String,
    pub effective_mode: String,
    pub fail_closed: bool,
    pub custom_rules: usize,
    pub protected_paths: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Project-level AgentGraph task DAG summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphStatus {
    pub present: bool,
    pub path: String,
    pub total: usize,
    pub done: usize,
    pub ready: usize,
    pub open: usize,
    pub in_progress: usize,
    pub blocked: usize,
    pub critical_path_len: usize,
    pub critical_path_effort: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Project-level AgentPost messaging and lease summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostStatus {
    pub present: bool,
    pub path: String,
    pub active_leases: usize,
    pub expired_leases: usize,
    pub total_messages: usize,
    pub threads: usize,
    pub agents: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Project-level AgentMem procedural memory summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemStatus {
    pub present: bool,
    pub path: String,
    pub total: usize,
    pub active: usize,
    pub archived: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Host coding agent hook coverage summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAgentsStatus {
    pub detected: usize,
    pub protected: usize,
    pub agents: Vec<AgentHookCheck>,
}

/// Complete Control Room status snapshot for a project directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub version: String,
    pub dir: String,
    pub shield: ShieldStatus,
    pub graph: GraphStatus,
    pub post: PostStatus,
    pub mem: MemStatus,
    pub host_agents: HostAgentsStatus,
}

/// Inspect a project directory using the current user's `$HOME`.
#[must_use]
pub fn collect_status(dir: &Path) -> StatusReport {
    let home = agentkit_core::fs::home_dir();
    collect_status_with(dir, &home)
}

/// Inspect a project directory with an explicit `home` path (deterministic for tests).
#[must_use]
pub fn collect_status_with(dir: &Path, home: &Path) -> StatusReport {
    let shield = inspect_shield(dir, home);
    let graph = inspect_graph(dir);
    let post = inspect_post(dir);
    let mem = inspect_mem(dir);
    let host_agents = inspect_host_agents(home);

    StatusReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        dir: dir.display().to_string(),
        shield,
        graph,
        post,
        mem,
        host_agents,
    }
}

fn inspect_shield(dir: &Path, home: &Path) -> ShieldStatus {
    let proj_cfg = dir.join(".agentshield.toml");
    let proj_present = fs::symlink_metadata(&proj_cfg).is_ok();

    let mut error = None;
    let mut proj_custom_rules = 0usize;
    let mut proj_protected_paths = 0usize;

    if proj_present {
        match read_regular_file_bounded(&proj_cfg, MAX_INSPECT_CONFIG_BYTES) {
            Ok(raw) => {
                let mut probe = Policy::default();
                match probe.merge_untrusted_project_toml(&raw) {
                    Ok(()) => {
                        proj_custom_rules = probe.custom_rules.len();
                        proj_protected_paths = probe.protected_paths.len();
                    }
                    Err(e) => {
                        error = Some(e);
                    }
                }
            }
            Err(e) => {
                error = Some(e);
            }
        }
    }

    let effective = Policy::load(dir, home);
    if error.is_none() {
        error = effective.load_error.clone();
    }

    let effective_mode = if error.is_some() {
        "error (fail-closed)".to_string()
    } else {
        match effective.mode {
            EnforcementMode::Enforce => "enforce".to_string(),
            EnforcementMode::Audit => "audit".to_string(),
        }
    };

    ShieldStatus {
        project_config_present: proj_present,
        project_config_path: proj_cfg.display().to_string(),
        effective_mode,
        fail_closed: effective.fail_closed,
        custom_rules: proj_custom_rules.max(effective.custom_rules.len()),
        protected_paths: proj_protected_paths.max(effective.protected_paths.len()),
        error,
    }
}

fn inspect_graph(dir: &Path) -> GraphStatus {
    let graph_dir = dir.join(".agentgraph");
    let graph_path = dir.join(agentgraph::DEFAULT_STORE_PATH);
    let path_str = graph_path.display().to_string();

    let empty = |present: bool, error: Option<String>| GraphStatus {
        present,
        path: path_str.clone(),
        total: 0,
        done: 0,
        ready: 0,
        open: 0,
        in_progress: 0,
        blocked: 0,
        critical_path_len: 0,
        critical_path_effort: 0,
        next_task_id: None,
        error,
    };

    match fs::symlink_metadata(&graph_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return empty(false, None),
        Err(e) => return empty(true, Some(format!("cannot stat .agentgraph: {e}"))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return empty(
                    true,
                    Some("refusing non-directory or symlink .agentgraph path".to_string()),
                );
            }
        }
    }

    if fs::symlink_metadata(&graph_path).is_err() {
        return empty(false, None);
    }

    match TaskStore::load_file(&graph_path) {
        Ok(store) => {
            let mut done = 0usize;
            let mut open = 0usize;
            let mut in_progress = 0usize;
            let mut blocked = 0usize;
            for task in store.tasks() {
                match task.status {
                    TaskStatus::Done => done += 1,
                    TaskStatus::Open => open += 1,
                    TaskStatus::InProgress => in_progress += 1,
                    TaskStatus::Blocked => blocked += 1,
                }
            }
            let analysis = analyze_lenient(store.task_map());
            GraphStatus {
                present: true,
                path: path_str,
                total: store.len(),
                done,
                ready: analysis.ready.len(),
                open,
                in_progress,
                blocked,
                critical_path_len: analysis.critical_path.path.len(),
                critical_path_effort: analysis.critical_path.total_effort,
                next_task_id: analysis.next.map(|n| n.task.id),
                error: None,
            }
        }
        Err(e) => empty(true, Some(e.to_string())),
    }
}

fn inspect_post(dir: &Path) -> PostStatus {
    let post_dir = dir.join(POST_DEFAULT_DIR);
    let path_str = post_dir.display().to_string();

    let meta = match fs::symlink_metadata(&post_dir) {
        Ok(m) => m,
        Err(_) => {
            return PostStatus {
                present: false,
                path: path_str,
                active_leases: 0,
                expired_leases: 0,
                total_messages: 0,
                threads: 0,
                agents: 0,
                error: None,
            };
        }
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return PostStatus {
            present: true,
            path: path_str,
            active_leases: 0,
            expired_leases: 0,
            total_messages: 0,
            threads: 0,
            agents: 0,
            error: Some("refusing non-directory or symlink .agentpost path".to_string()),
        };
    }

    let doc = PostStore::new(&post_dir).doctor();
    let error = if doc.issues.is_empty() {
        None
    } else {
        Some(doc.issues.join("; "))
    };

    PostStatus {
        present: true,
        path: path_str,
        active_leases: doc.active_leases,
        expired_leases: doc.expired_leases,
        total_messages: doc.message_count,
        threads: doc.thread_count,
        agents: doc.agent_count,
        error,
    }
}

fn inspect_mem(dir: &Path) -> MemStatus {
    let mem_dir = dir.join(".agentmem");
    let mem_file = dir.join(MEM_DEFAULT_PATH);
    let path_str = mem_file.display().to_string();

    let empty = |present: bool, error: Option<String>| MemStatus {
        present,
        path: path_str.clone(),
        total: 0,
        active: 0,
        archived: 0,
        error,
    };

    // Always validate `.agentmem` directory itself first so a symlinked directory
    // (`.agentmem -> /outside`) can never bypass symlink checks on `memories.jsonl`.
    match fs::symlink_metadata(&mem_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return empty(false, None),
        Err(e) => return empty(true, Some(format!("cannot stat .agentmem: {e}"))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return empty(
                    true,
                    Some("refusing non-directory or symlink .agentmem path".to_string()),
                );
            }
        }
    }

    if fs::symlink_metadata(&mem_file).is_err() {
        return empty(true, None);
    }

    match MemoryStore::load(&mem_file) {
        Ok(store) => {
            let stats = store.stats();
            MemStatus {
                present: true,
                path: path_str,
                total: stats.total,
                active: stats.active,
                archived: stats.archived,
                error: None,
            }
        }
        Err(e) => empty(true, Some(e)),
    }
}

fn inspect_host_agents(home: &Path) -> HostAgentsStatus {
    let mut detected = 0usize;
    let mut protected = 0usize;
    let mut agents = Vec::new();

    for &target in AgentTarget::all() {
        let (is_det, is_prot, cfg_path, warning) = safe_check_agent_status(target, home);
        if is_det {
            detected += 1;
            if is_prot {
                protected += 1;
            }
        }
        agents.push(AgentHookCheck {
            agent: target.name().to_string(),
            detected: is_det,
            protected: is_prot,
            config_path: cfg_path.display().to_string(),
            warning,
        });
    }

    HostAgentsStatus {
        detected,
        protected,
        agents,
    }
}

/// Render `StatusReport` as a sleek Unicode box-drawing Control Room summary card.
#[must_use]
pub fn render_status_box(report: &StatusReport) -> String {
    const INNER: usize = 74;
    let mut out = String::new();

    let push_row = |buf: &mut String, label: &str, value: &str| {
        let line = format!("{:<16} {value}", label);
        let _ = writeln!(buf, "│ {} │", pad_display(&line, INNER));
    };

    out.push_str(&format!("╭{}╮\n", "─".repeat(INNER + 2)));
    let header = format!("AGENTKIT CONTROL ROOM  v{}", report.version);
    let _ = writeln!(out, "│ {} │", pad_display(&header, INNER));
    let _ = writeln!(
        out,
        "│ {} │",
        pad_display(&format!("Project: {}", report.dir), INNER)
    );
    out.push_str(&format!("├{}┤\n", "─".repeat(INNER + 2)));

    // Shield row
    let shield_val = if let Some(ref err) = report.shield.error {
        format!("⚠ error: {err}")
    } else if report.shield.project_config_present {
        format!(
            "✓ .agentshield.toml · mode={} · fail_closed={}",
            report.shield.effective_mode, report.shield.fail_closed
        )
    } else {
        format!(
            "· no .agentshield.toml · effective mode={} (fail_closed={})",
            report.shield.effective_mode, report.shield.fail_closed
        )
    };
    push_row(&mut out, "AgentShield", &shield_val);

    // Graph row
    let graph_val = if let Some(ref err) = report.graph.error {
        format!("⚠ error: {err}")
    } else if report.graph.present {
        let next = report.graph.next_task_id.as_deref().unwrap_or("none");
        format!(
            "total={} · done={} · ready={} · crit_path={} (effort={}, next={})",
            report.graph.total,
            report.graph.done,
            report.graph.ready,
            report.graph.critical_path_len,
            report.graph.critical_path_effort,
            next
        )
    } else {
        "· not initialized (.agentgraph/tasks.jsonl absent)".to_string()
    };
    push_row(&mut out, "AgentGraph", &graph_val);

    // Post row
    let post_val = if let Some(ref err) = report.post.error {
        format!("⚠ error: {err}")
    } else if report.post.present {
        format!(
            "active_leases={} · messages={} · threads={} · agents={}",
            report.post.active_leases,
            report.post.total_messages,
            report.post.threads,
            report.post.agents
        )
    } else {
        "· not initialized (.agentpost/ absent)".to_string()
    };
    push_row(&mut out, "AgentPost", &post_val);

    // Mem row
    let mem_val = if let Some(ref err) = report.mem.error {
        format!("⚠ error: {err}")
    } else if report.mem.present {
        format!(
            "memories={} (active={}, archived={})",
            report.mem.total, report.mem.active, report.mem.archived
        )
    } else {
        "· not initialized (.agentmem/ absent)".to_string()
    };
    push_row(&mut out, "AgentMem", &mem_val);

    out.push_str(&format!("├{}┤\n", "─".repeat(INNER + 2)));

    // Host agents coverage
    let coverage = format!(
        "{} of {} detected agents protected by AgentShield hooks",
        report.host_agents.protected, report.host_agents.detected
    );
    push_row(&mut out, "Host Agents", &coverage);

    let agent_pills: Vec<String> = report
        .host_agents
        .agents
        .iter()
        .map(|a| {
            let mark = if a.warning.is_some() {
                "⚠"
            } else if a.protected {
                "✓"
            } else if a.detected {
                "✗"
            } else {
                "·"
            };
            format!("{mark} {}", a.agent)
        })
        .collect();
    push_row(&mut out, "Coverage", &agent_pills.join("   "));

    out.push_str(&format!("╰{}╯\n", "─".repeat(INNER + 2)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDirGuard;
    use agentgraph::NewTaskParams;
    use agentmem::memory::{MemoryKind, RememberInput};
    use agentpost::{DEFAULT_LEASE_TTL_SECS, Importance};

    #[test]
    fn status_collects_all_project_stores_and_host_agents() {
        let temp = TempDirGuard::create("agentkit-status-utest").expect("temp dir");
        let proj = temp.path().join("project");
        let fake_home = temp.path().join("home");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(fake_home.join(".claude")).unwrap();
        fs::create_dir_all(fake_home.join(".cursor")).unwrap();
        fs::write(
            fake_home.join(".claude/settings.json"),
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agentshield hook"}]}]}}"#,
        )
        .unwrap();

        // 1. Project .agentshield.toml
        fs::write(
            proj.join(".agentshield.toml"),
            "fail_closed = true\nprotected_paths = [\"secrets/\"]\n",
        )
        .unwrap();

        // 2. Populated .agentgraph/tasks.jsonl
        let mut g = TaskStore::new();
        let mut t1 = NewTaskParams::new("Root task");
        t1.id = Some("t-1".into());
        t1.effort = 2;
        g.add_task(t1).unwrap();
        let mut t2 = NewTaskParams::new("Child task");
        t2.id = Some("t-2".into());
        t2.effort = 3;
        t2.depends_on = vec!["t-1".into()];
        g.add_task(t2).unwrap();
        let mut t3 = NewTaskParams::new("Finished task");
        t3.id = Some("t-3".into());
        g.add_task(t3).unwrap();
        g.complete_task("t-3").unwrap();
        g.save_file(&proj.join(agentgraph::DEFAULT_STORE_PATH))
            .unwrap();

        // 3. Populated .agentpost/
        let post = PostStore::new(proj.join(POST_DEFAULT_DIR));
        post.send_message("a", "b", "Hi", "Body", None, Importance::Normal)
            .unwrap();
        post.reserve_paths(
            "a",
            &["src/lib.rs".into()],
            DEFAULT_LEASE_TTL_SECS,
            true,
            "edit",
        )
        .unwrap();

        // 4. Populated .agentmem/memories.jsonl
        let mut mem = MemoryStore::load(proj.join(MEM_DEFAULT_PATH)).unwrap();
        mem.remember(RememberInput {
            kind: MemoryKind::Decision,
            content: "Always use bounded reads for untrusted config files".into(),
            ..RememberInput::default()
        })
        .unwrap();

        let report = collect_status_with(&proj, &fake_home);
        assert!(report.shield.project_config_present);
        assert_eq!(report.shield.effective_mode, "enforce");
        assert!(report.shield.error.is_none());

        assert!(report.graph.present);
        assert_eq!(report.graph.total, 3);
        assert_eq!(report.graph.done, 1);
        assert_eq!(report.graph.ready, 1);
        assert_eq!(report.graph.critical_path_len, 2);
        assert_eq!(report.graph.critical_path_effort, 5);

        assert!(report.post.present);
        assert_eq!(report.post.active_leases, 1);
        assert_eq!(report.post.total_messages, 1);

        assert!(report.mem.present);
        assert_eq!(report.mem.total, 1);
        assert_eq!(report.mem.active, 1);

        assert_eq!(report.host_agents.detected, 2);
        assert_eq!(report.host_agents.protected, 1);

        let rendered = render_status_box(&report);
        assert!(rendered.contains("AGENTKIT CONTROL ROOM"));
        assert!(rendered.contains("1 of 2 detected agents protected"));
        assert!(rendered.contains("active_leases=1"));
        assert!(rendered.contains("memories=1"));
    }

    #[test]
    fn status_handles_empty_project_cleanly() {
        let temp = TempDirGuard::create("agentkit-status-empty").expect("temp dir");
        let proj = temp.path().join("empty-proj");
        let home = temp.path().join("empty-home");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&home).unwrap();

        let report = collect_status_with(&proj, &home);
        assert!(!report.shield.project_config_present);
        assert!(!report.graph.present);
        assert!(!report.post.present);
        assert!(!report.mem.present);
        assert_eq!(report.host_agents.detected, 0);
        assert_eq!(report.host_agents.protected, 0);
    }

    #[cfg(unix)]
    #[test]
    fn status_refuses_symlinked_agentgraph_and_agentmem_parent_dirs() {
        use std::os::unix::fs::symlink;

        let temp = TempDirGuard::create("agentkit-status-symdir").expect("temp dir");
        let proj = temp.path().join("proj");
        let home = temp.path().join("home");
        let outside_graph = temp.path().join("outside-graph");
        let outside_mem = temp.path().join("outside-mem");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&outside_graph).unwrap();
        fs::create_dir_all(&outside_mem).unwrap();

        // Populate real valid stores outside the project, then symlink .agentgraph & .agentmem to them.
        let mut g = TaskStore::new();
        g.add_task(NewTaskParams::new("External secret task"))
            .unwrap();
        g.save_file(&outside_graph.join("tasks.jsonl")).unwrap();

        let mut m = MemoryStore::load(outside_mem.join("memories.jsonl")).unwrap();
        m.remember(RememberInput {
            kind: MemoryKind::Learning,
            content: "External secret memory".into(),
            ..RememberInput::default()
        })
        .unwrap();

        symlink(&outside_graph, proj.join(".agentgraph")).unwrap();
        symlink(&outside_mem, proj.join(".agentmem")).unwrap();

        let report = collect_status_with(&proj, &home);
        assert!(report.graph.present);
        assert_eq!(report.graph.total, 0);
        assert!(
            report
                .graph
                .error
                .as_deref()
                .unwrap_or("")
                .contains("symlink")
        );

        assert!(report.mem.present);
        assert_eq!(report.mem.total, 0);
        assert!(
            report
                .mem
                .error
                .as_deref()
                .unwrap_or("")
                .contains("symlink")
        );
    }
}
