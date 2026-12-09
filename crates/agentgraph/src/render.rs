//! Renderers and exporters for `agentgraph`:
//! ASCII Kanban board, ASCII dependency tree, Mermaid `flowchart LR`, Graphviz DOT,
//! structured JSON export, and human-friendly CLI views.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::str::FromStr;

use serde::Serialize;

use crate::graph::{GraphAnalysis, ReadyTask, Recommendation, ValidationReport};
use crate::model::{GraphError, Task, TaskStatus, priority_label};

/// Supported graph export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Mermaid,
    Dot,
    Json,
}

impl FromStr for ExportFormat {
    type Err = GraphError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mermaid" | "mmd" => Ok(Self::Mermaid),
            "dot" | "graphviz" => Ok(Self::Dot),
            "json" => Ok(Self::Json),
            other => Err(GraphError::InvalidInput(format!(
                "unknown export format '{other}'; expected one of: mermaid, dot, json"
            ))),
        }
    }
}

/// Full structured JSON export payload.
#[derive(Debug, Serialize)]
pub struct GraphExport<'a> {
    pub tasks: Vec<&'a Task>,
    pub analysis: &'a GraphAnalysis,
    pub validation: &'a ValidationReport,
}

/// Truncate a string to at most `max_chars` Unicode scalar values, adding `...` if shortened.
fn truncate_chars(s: &str, max_chars: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let count = clean.chars().count();
    if count <= max_chars {
        return clean;
    }
    if max_chars <= 3 {
        return clean.chars().take(max_chars).collect();
    }
    let mut out: String = clean.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Pad a string on the right with ASCII spaces to `width` characters (truncating first if needed).
fn fit_cell(s: &str, width: usize) -> String {
    let trunc = truncate_chars(s, width);
    let len = trunc.chars().count();
    if len >= width {
        trunc
    } else {
        format!("{trunc}{}", " ".repeat(width - len))
    }
}

/// Render a crisp pure-ASCII 4-column Kanban board grouped by `OPEN / IN_PROGRESS / BLOCKED / DONE`.
#[must_use]
pub fn render_board(tasks: &BTreeMap<String, Task>, analysis: &GraphAnalysis) -> String {
    const COL_WIDTH: usize = 26;
    const STATUSES: [TaskStatus; 4] = [
        TaskStatus::Open,
        TaskStatus::InProgress,
        TaskStatus::Blocked,
        TaskStatus::Done,
    ];

    let mut columns: [Vec<&Task>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for task in tasks.values() {
        let idx = match task.status {
            TaskStatus::Open => 0,
            TaskStatus::InProgress => 1,
            TaskStatus::Blocked => 2,
            TaskStatus::Done => 3,
        };
        columns[idx].push(task);
    }

    for col in &mut columns {
        col.sort_by(|a, b| {
            let a_crit = analysis.critical_path.critical_nodes.contains(&a.id);
            let b_crit = analysis.critical_path.critical_nodes.contains(&b.id);
            b_crit
                .cmp(&a_crit)
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    let mut cell_lines: [Vec<String>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for (idx, col) in columns.iter().enumerate() {
        if col.is_empty() {
            cell_lines[idx].push("(empty)".to_string());
            continue;
        }
        for (card_idx, task) in col.iter().enumerate() {
            if card_idx > 0 {
                cell_lines[idx].push(String::new());
            }
            let crit = if analysis.critical_path.critical_nodes.contains(&task.id) {
                "[*] "
            } else {
                ""
            };
            cell_lines[idx].push(format!(
                "{crit}{} [P{}] e={}",
                task.id, task.priority, task.effort
            ));
            cell_lines[idx].push(format!("  {}", task.title));
            if let Some(owner) = &task.owner {
                cell_lines[idx].push(format!("  @{owner}"));
            }
            if let Some(reason) = &task.blocked_reason {
                cell_lines[idx].push(format!("  ! {reason}"));
            }
        }
    }

    let max_rows = cell_lines.iter().map(Vec::len).max().unwrap_or(1);
    let border_seg = "-".repeat(COL_WIDTH + 2);
    let border = format!("+{border_seg}+{border_seg}+{border_seg}+{border_seg}+\n");

    let mut out = String::new();
    out.push_str(&border);
    out.push('|');
    for (idx, status) in STATUSES.iter().enumerate() {
        let header = format!("{} ({})", status.badge(), columns[idx].len());
        let _ = write!(&mut out, " {} |", fit_cell(&header, COL_WIDTH));
    }
    out.push('\n');
    out.push_str(&border);

    for row in 0..max_rows {
        out.push('|');
        for col in &cell_lines {
            let text = col.get(row).map_or("", String::as_str);
            let _ = write!(&mut out, " {} |", fit_cell(text, COL_WIDTH));
        }
        out.push('\n');
    }
    out.push_str(&border);
    out
}

/// Render a crisp pure-ASCII dependency tree with status badges and critical-path marker `[*]`.
#[must_use]
pub fn render_tree(tasks: &BTreeMap<String, Task>, analysis: &GraphAnalysis) -> String {
    if tasks.is_empty() {
        return "No tasks in graph.\n".to_string();
    }

    // Build blocks adjacency (prerequisite -> dependent tasks).
    let mut blocks: BTreeMap<&str, Vec<&str>> =
        tasks.keys().map(|k| (k.as_str(), Vec::new())).collect();
    let mut has_existing_dep: BTreeSet<&str> = BTreeSet::new();

    for (id, task) in tasks {
        let mut seen = BTreeSet::new();
        for dep in &task.depends_on {
            if dep != id && tasks.contains_key(dep) && seen.insert(dep.as_str()) {
                has_existing_dep.insert(id.as_str());
                if let Some(children) = blocks.get_mut(dep.as_str()) {
                    children.push(id.as_str());
                }
            }
        }
    }

    let sort_ids = |ids: &mut Vec<&str>| {
        ids.sort_by(|a, b| {
            let a_crit = analysis.critical_path.critical_nodes.contains(*a);
            let b_crit = analysis.critical_path.critical_nodes.contains(*b);
            b_crit
                .cmp(&a_crit)
                .then_with(|| tasks[*a].priority.cmp(&tasks[*b].priority))
                .then_with(|| a.cmp(b))
        });
    };

    for children in blocks.values_mut() {
        sort_ids(children);
    }

    let mut roots: Vec<&str> = tasks
        .keys()
        .map(String::as_str)
        .filter(|id| !has_existing_dep.contains(id))
        .collect();
    sort_ids(&mut roots);

    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "Dependency Tree (critical path marked [*], remaining critical effort: {})",
        analysis.critical_path.total_effort
    );

    let mut expanded: BTreeSet<&str> = BTreeSet::new();

    for &root in &roots {
        walk_tree_iterative(root, tasks, &blocks, analysis, &mut expanded, &mut out);
    }

    // Ensure tasks inside a rootless cycle (from tampered JSONL) are still displayed.
    let mut unvisited: Vec<&str> = tasks
        .keys()
        .map(String::as_str)
        .filter(|id| !expanded.contains(id))
        .collect();
    sort_ids(&mut unvisited);
    for id in unvisited {
        if !expanded.contains(id) {
            walk_tree_iterative(id, tasks, &blocks, analysis, &mut expanded, &mut out);
        }
    }

    out
}

/// Iterative heap-backed tree traversal for [`render_tree`] (safe for 20,000+ node chains).
fn walk_tree_iterative<'a>(
    start: &'a str,
    tasks: &'a BTreeMap<String, Task>,
    blocks: &BTreeMap<&'a str, Vec<&'a str>>,
    analysis: &GraphAnalysis,
    expanded: &mut BTreeSet<&'a str>,
    out: &mut String,
) {
    enum WalkStep<'a> {
        Enter {
            id: &'a str,
            connector: Option<&'static str>,
            parent_indent: Option<&'static str>,
        },
        Exit {
            id: &'a str,
            prev_prefix_len: usize,
        },
    }

    let mut ancestors: BTreeSet<&'a str> = BTreeSet::new();
    let mut prefix_buf = String::new();
    let mut stack: Vec<WalkStep<'a>> = vec![WalkStep::Enter {
        id: start,
        connector: None,
        parent_indent: None,
    }];

    while let Some(step) = stack.pop() {
        match step {
            WalkStep::Exit {
                id,
                prev_prefix_len,
            } => {
                ancestors.remove(id);
                prefix_buf.truncate(prev_prefix_len);
            }
            WalkStep::Enter {
                id,
                connector,
                parent_indent,
            } => {
                let prev_prefix_len = prefix_buf.len();
                if let Some(indent) = parent_indent {
                    prefix_buf.push_str(indent);
                }

                let task = &tasks[id];
                let crit = if analysis.critical_path.critical_nodes.contains(id) {
                    "[*] "
                } else {
                    ""
                };
                let owner_suffix = task
                    .owner
                    .as_deref()
                    .map(|o| format!(" @{o}"))
                    .unwrap_or_default();
                let reason_suffix = task
                    .blocked_reason
                    .as_deref()
                    .map(|r| format!(" ! {r}"))
                    .unwrap_or_default();

                let is_cycle = ancestors.contains(id);
                let already_expanded = !is_cycle && expanded.contains(id);
                let marker = if is_cycle {
                    " (cycle!)"
                } else if already_expanded {
                    " (shared)"
                } else {
                    ""
                };

                let _ = writeln!(
                    out,
                    "{prefix_buf}{}{crit}{} [{}] (P{}, e={}) {}{owner_suffix}{reason_suffix}{marker}",
                    connector.unwrap_or(""),
                    task.id,
                    task.status.badge(),
                    task.priority,
                    task.effort,
                    task.title
                );

                if is_cycle || already_expanded {
                    prefix_buf.truncate(prev_prefix_len);
                    continue;
                }

                expanded.insert(id);
                ancestors.insert(id);
                stack.push(WalkStep::Exit {
                    id,
                    prev_prefix_len,
                });

                if let Some(children) = blocks.get(id) {
                    let child_indent = match connector {
                        None => None,
                        Some("`-- ") => Some("    "),
                        Some(_) => Some("|   "),
                    };
                    let count = children.len();
                    for (idx, &child) in children.iter().enumerate().rev() {
                        let is_last = idx + 1 == count;
                        let child_connector = if is_last { "`-- " } else { "|-- " };
                        stack.push(WalkStep::Enter {
                            id: child,
                            connector: Some(child_connector),
                            parent_indent: child_indent,
                        });
                    }
                }
            }
        }
    }
}

/// Build deterministic, collision-free Mermaid node identifiers for all task IDs.
fn mermaid_node_ids(tasks: &BTreeMap<String, Task>) -> BTreeMap<String, String> {
    const RESERVED: &[&str] = &[
        "end",
        "graph",
        "flowchart",
        "subgraph",
        "class",
        "classdef",
        "style",
        "click",
        "linkstyle",
        "direction",
        "default",
        "o",
        "x",
        "call",
        "href",
    ];

    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut map = BTreeMap::new();

    for id in tasks.keys() {
        let mut base: String = id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if base.is_empty()
            || base.as_bytes()[0].is_ascii_digit()
            || RESERVED.contains(&base.to_ascii_lowercase().as_str())
        {
            base = format!("n_{base}");
        }

        let mut candidate = base.clone();
        let mut suffix: usize = 2;
        while !used.insert(candidate.clone()) {
            candidate = format!("{base}_{suffix}");
            suffix += 1;
        }
        map.insert(id.clone(), candidate);
    }

    map
}

fn escape_mermaid_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '#' => out.push_str("&#35;"),
            '\n' | '\r' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn escape_dot_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

fn is_critical_edge(analysis: &GraphAnalysis, from: &str, to: &str) -> bool {
    let crit = &analysis.critical_path.critical_nodes;
    if !crit.contains(from) || !crit.contains(to) {
        return false;
    }
    match (
        analysis.critical_path.schedule.get(from),
        analysis.critical_path.schedule.get(to),
    ) {
        (Some(f), Some(t)) => f.earliest_finish == t.earliest_start,
        _ => false,
    }
}

/// Export the task DAG as valid Mermaid `flowchart LR` with quoted labels and status styling.
#[must_use]
pub fn export_mermaid(tasks: &BTreeMap<String, Task>, analysis: &GraphAnalysis) -> String {
    let mut out = String::from("flowchart LR\n");
    if tasks.is_empty() {
        out.push_str("  %% No tasks in graph\n");
        return out;
    }

    let node_ids = mermaid_node_ids(tasks);
    let crit_nodes = &analysis.critical_path.critical_nodes;

    for (id, task) in tasks {
        let nid = &node_ids[id];
        let crit = if crit_nodes.contains(id) { "[*] " } else { "" };
        let label = escape_mermaid_label(&format!(
            "{crit}{}: {} [{} | P{} | e={}]",
            task.id,
            task.title,
            task.status.badge(),
            task.priority,
            task.effort
        ));
        let _ = writeln!(&mut out, "  {nid}[\"{label}\"]");
    }

    // Edges in execution order: prerequisite --> dependent.
    let mut edges: Vec<(&str, &str)> = Vec::new();
    for (id, task) in tasks {
        for dep in &task.depends_on {
            if tasks.contains_key(dep) {
                edges.push((dep.as_str(), id.as_str()));
            }
        }
    }
    edges.sort_unstable();
    edges.dedup();

    for (from, to) in edges {
        let from_nid = &node_ids[from];
        let to_nid = &node_ids[to];
        let arrow = if is_critical_edge(analysis, from, to) {
            "==>"
        } else {
            "-->"
        };
        let _ = writeln!(&mut out, "  {from_nid} {arrow} {to_nid}");
    }

    out.push_str("  classDef open fill:#eef2ff,stroke:#4f46e5,color:#1e1b4b\n");
    out.push_str("  classDef in_progress fill:#fef3c7,stroke:#d97706,color:#78350f\n");
    out.push_str("  classDef blocked fill:#fee2e2,stroke:#dc2626,color:#7f1d1d\n");
    out.push_str("  classDef done fill:#dcfce7,stroke:#16a34a,color:#14532d\n");
    out.push_str("  classDef critical stroke:#e11d48,stroke-width:3px\n");

    for (id, task) in tasks {
        let nid = &node_ids[id];
        if crit_nodes.contains(id) {
            let _ = writeln!(&mut out, "  class {nid} {},critical", task.status.as_str());
        } else {
            let _ = writeln!(&mut out, "  class {nid} {}", task.status.as_str());
        }
    }

    out
}

/// Export the task DAG as valid Graphviz DOT (`digraph agentgraph`).
#[must_use]
pub fn export_dot(tasks: &BTreeMap<String, Task>, analysis: &GraphAnalysis) -> String {
    let mut out = String::from("digraph agentgraph {\n");
    out.push_str("  rankdir=LR;\n");
    out.push_str("  node [shape=box, style=\"rounded,filled\", fontname=\"Helvetica\"];\n");

    let crit_nodes = &analysis.critical_path.critical_nodes;

    for (id, task) in tasks {
        let crit = if crit_nodes.contains(id) { "[*] " } else { "" };
        let label = format!(
            "{crit}{}\\n{}\\n[{} | P{} | e={}]",
            escape_dot_str(&task.id),
            escape_dot_str(&task.title),
            task.status.badge(),
            task.priority,
            task.effort
        );
        let fill = match task.status {
            TaskStatus::Open => "#eef2ff",
            TaskStatus::InProgress => "#fef3c7",
            TaskStatus::Blocked => "#fee2e2",
            TaskStatus::Done => "#dcfce7",
        };
        let (stroke, penwidth) = if crit_nodes.contains(id) {
            ("#e11d48", "2.5")
        } else {
            let color = match task.status {
                TaskStatus::Open => "#4f46e5",
                TaskStatus::InProgress => "#d97706",
                TaskStatus::Blocked => "#dc2626",
                TaskStatus::Done => "#16a34a",
            };
            (color, "1.2")
        };
        let _ = writeln!(
            &mut out,
            "  \"{}\" [label=\"{label}\", fillcolor=\"{fill}\", color=\"{stroke}\", penwidth={penwidth}];",
            escape_dot_str(id)
        );
    }

    let mut edges: Vec<(&str, &str)> = Vec::new();
    for (id, task) in tasks {
        for dep in &task.depends_on {
            if tasks.contains_key(dep) {
                edges.push((dep.as_str(), id.as_str()));
            }
        }
    }
    edges.sort_unstable();
    edges.dedup();

    for (from, to) in edges {
        let from_esc = escape_dot_str(from);
        let to_esc = escape_dot_str(to);
        if is_critical_edge(analysis, from, to) {
            let _ = writeln!(
                &mut out,
                "  \"{from_esc}\" -> \"{to_esc}\" [color=\"#e11d48\", penwidth=2.5];"
            );
        } else {
            let _ = writeln!(&mut out, "  \"{from_esc}\" -> \"{to_esc}\";");
        }
    }

    out.push_str("}\n");
    out
}

/// Export the task DAG, graph metrics, and validation report as pretty-printed JSON.
pub fn export_json(
    tasks: &BTreeMap<String, Task>,
    analysis: &GraphAnalysis,
    validation: &ValidationReport,
) -> Result<String, GraphError> {
    let payload = GraphExport {
        tasks: tasks.values().collect(),
        analysis,
        validation,
    };
    serde_json::to_string_pretty(&payload)
        .map(|s| format!("{s}\n"))
        .map_err(|e| GraphError::Io(format!("JSON export failed: {e}")))
}

/// Format a human-readable list of tasks.
#[must_use]
pub fn render_list(tasks: &[&Task], analysis: &GraphAnalysis) -> String {
    if tasks.is_empty() {
        return "No matching tasks.\n".to_string();
    }
    let mut out = String::new();
    for task in tasks {
        let crit = if analysis.critical_path.critical_nodes.contains(&task.id) {
            "[*] "
        } else {
            "    "
        };
        let owner = task
            .owner
            .as_deref()
            .map(|o| format!(" @{o}"))
            .unwrap_or_default();
        let deps = if task.depends_on.is_empty() {
            String::new()
        } else {
            format!(" deps=[{}]", task.depends_on.join(","))
        };
        let labels = if task.labels.is_empty() {
            String::new()
        } else {
            format!(" #{}", task.labels.join(" #"))
        };
        let reason = task
            .blocked_reason
            .as_deref()
            .map(|r| format!(" ! {r}"))
            .unwrap_or_default();
        let _ = writeln!(
            &mut out,
            "{crit}{:<12} [{:<11}] P{} e={:<2} {}{owner}{deps}{labels}{reason}",
            task.id,
            task.status.badge(),
            task.priority,
            task.effort,
            task.title
        );
    }
    out
}

/// Format the ranked ready queue for human consumption.
#[must_use]
pub fn render_ready(ready: &[ReadyTask]) -> String {
    if ready.is_empty() {
        return "No ready tasks.\n".to_string();
    }
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "Ready Queue ({} actionable task{}):",
        ready.len(),
        if ready.len() == 1 { "" } else { "s" }
    );
    for (idx, item) in ready.iter().enumerate() {
        let crit = if item.on_critical_path {
            "[*] "
        } else {
            "    "
        };
        let _ = writeln!(
            &mut out,
            "  {}. {crit}{:<12} P{} e={:<2} pr={:.3} unblocks={:<2} {}",
            idx + 1,
            item.task.id,
            item.task.priority,
            item.task.effort,
            item.pagerank,
            item.downstream_unblock_count,
            item.task.title
        );
    }
    out
}

/// Format the top recommendation from `next_recommendation()`.
#[must_use]
pub fn render_next(rec: Option<&Recommendation>, tasks: &BTreeMap<String, Task>) -> String {
    match rec {
        Some(r) => {
            let mut out = String::new();
            let crit = if r.on_critical_path { " [*]" } else { "" };
            let _ = writeln!(&mut out, "NEXT: {}{crit} — {}", r.task.id, r.task.title);
            let _ = writeln!(
                &mut out,
                "  Priority: {} | Effort: {} | Unblocks: {} direct ({} transitive) | Centrality: {:.3}",
                priority_label(r.task.priority),
                r.task.effort,
                r.downstream_unblock_count,
                r.transitive_unblock_count,
                r.pagerank
            );
            if !r.task.description.is_empty() {
                let _ = writeln!(&mut out, "  Desc: {}", r.task.description);
            }
            let _ = writeln!(&mut out, "  Why: {}", r.explanation);
            out
        }
        None => {
            if tasks.is_empty() {
                "No actionable tasks: graph is empty.\n".to_string()
            } else if tasks.values().all(|t| t.status == TaskStatus::Done) {
                "No actionable tasks: all tasks are done!\n".to_string()
            } else {
                let open = tasks
                    .values()
                    .filter(|t| t.status == TaskStatus::Open)
                    .count();
                let wip = tasks
                    .values()
                    .filter(|t| t.status == TaskStatus::InProgress)
                    .count();
                let blocked = tasks
                    .values()
                    .filter(|t| t.status == TaskStatus::Blocked)
                    .count();
                format!(
                    "No ready tasks available (open-waiting={open}, in_progress={wip}, blocked={blocked}).\n"
                )
            }
        }
    }
}

/// Format `doctor` validation diagnostics.
#[must_use]
pub fn render_doctor(report: &ValidationReport, analysis: Option<&GraphAnalysis>) -> String {
    let mut out = String::new();
    if report.valid {
        let _ = writeln!(
            &mut out,
            "OK: graph is valid ({} tasks, {} dependency edges).",
            report.task_count, report.edge_count
        );
        if let Some(a) = analysis {
            let cp = if a.critical_path.path.is_empty() {
                "(none)".to_string()
            } else {
                format!(
                    "{} (effort={})",
                    a.critical_path.path.join(" -> "),
                    a.critical_path.total_effort
                )
            };
            let _ = writeln!(&mut out, "  Critical path: {cp}");
            let _ = writeln!(&mut out, "  Ready tasks:   {}", a.ready.len());
        }
    } else {
        let _ = writeln!(
            &mut out,
            "FAILED: found {} integrity issue{} across {} tasks:",
            report.issues.len(),
            if report.issues.len() == 1 { "" } else { "s" },
            report.task_count
        );
        for issue in &report.issues {
            let _ = writeln!(&mut out, "  - {issue}");
        }
    }
    out
}
