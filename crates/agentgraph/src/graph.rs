//! Real graph algorithms engine for `agentgraph`:
//! cycle detection, validation, Kahn's topological sort, Critical Path Method (CPM),
//! iterative PageRank blocking centrality, ready queue ranking, and next-task recommendation.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::model::{GraphError, MAX_PRIORITY, Task, TaskStatus, priority_label};

/// Damping factor for iterative PageRank blocking centrality.
pub const PAGERANK_DAMPING: f64 = 0.85;

/// Fixed iteration count for power-iteration PageRank.
pub const PAGERANK_ITERATIONS: usize = 30;

/// A single structural integrity issue found during graph validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValidationIssue {
    DuplicateId {
        id: String,
        count: usize,
    },
    SelfDependency {
        task_id: String,
    },
    OrphanDependency {
        task_id: String,
        missing_dep: String,
    },
    Cycle {
        path: Vec<String>,
    },
    InvalidPriority {
        task_id: String,
        priority: u8,
    },
    ZeroEffort {
        task_id: String,
    },
}

impl fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateId { id, count } => {
                write!(f, "duplicate task ID '{id}' appears {count} times")
            }
            Self::SelfDependency { task_id } => {
                write!(f, "self-dependency detected on task '{task_id}'")
            }
            Self::OrphanDependency {
                task_id,
                missing_dep,
            } => write!(
                f,
                "orphan dependency: task '{task_id}' depends on missing task '{missing_dep}'"
            ),
            Self::Cycle { path } => {
                write!(f, "dependency cycle: {}", path.join(" -> "))
            }
            Self::InvalidPriority { task_id, priority } => write!(
                f,
                "invalid priority {priority} on task '{task_id}' (expected 0..={MAX_PRIORITY})"
            ),
            Self::ZeroEffort { task_id } => {
                write!(f, "zero effort on task '{task_id}' (expected >= 1)")
            }
        }
    }
}

/// Result of validating a raw task list (such as from a potentially tampered JSONL file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub task_count: usize,
    pub edge_count: usize,
    pub issues: Vec<ValidationIssue>,
}

/// Per-task schedule computed by the Critical Path Method (CPM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpmSchedule {
    pub earliest_start: u64,
    pub earliest_finish: u64,
    pub latest_start: u64,
    pub latest_finish: u64,
    pub slack: u64,
}

/// Output of the Critical Path Method over remaining (non-`Done`) tasks.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CriticalPath {
    /// Concrete longest weighted dependency chain (in execution order).
    pub path: Vec<String>,
    /// All remaining tasks with zero slack (belonging to any longest path).
    pub critical_nodes: BTreeSet<String>,
    /// Sum of `effort` weights along the critical path.
    pub total_effort: u64,
    /// Full forward/backward CPM schedule per remaining task ID.
    pub schedule: BTreeMap<String, CpmSchedule>,
}

/// An actionable ready task enriched with graph leverage metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReadyTask {
    pub task: Task,
    pub on_critical_path: bool,
    pub pagerank: f64,
    pub downstream_unblock_count: usize,
    pub transitive_unblock_count: usize,
}

/// Top recommendation returned by [`next_recommendation`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recommendation {
    pub task: Task,
    pub on_critical_path: bool,
    pub pagerank: f64,
    pub downstream_unblock_count: usize,
    pub transitive_unblock_count: usize,
    pub critical_path_length: u64,
    pub reasons: Vec<String>,
    pub explanation: String,
}

/// Complete graph analysis snapshot combining topology, CPM, PageRank, and triage ranking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphAnalysis {
    pub topological_order: Option<Vec<String>>,
    pub critical_path: CriticalPath,
    pub pagerank: BTreeMap<String, f64>,
    pub downstream_unblock_counts: BTreeMap<String, usize>,
    pub transitive_unblock_counts: BTreeMap<String, usize>,
    pub ready: Vec<ReadyTask>,
    pub next: Option<Recommendation>,
}

/// Check whether adding edge "`task_id` depends on `depends_on_id`" would create a cycle.
///
/// Returns `Some(cycle_path)` if `task_id == depends_on_id` or if `depends_on_id` already
/// transitively reaches `task_id` along `depends_on` edges; returns `None` if acyclic.
#[must_use]
pub fn would_create_cycle(
    tasks: &BTreeMap<String, Task>,
    task_id: &str,
    depends_on_id: &str,
) -> Option<Vec<String>> {
    if task_id == depends_on_id {
        return Some(vec![task_id.to_string(), task_id.to_string()]);
    }

    // BFS from `depends_on_id` following `depends_on` edges to see if `task_id` is reachable.
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut parent: BTreeMap<String, String> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    visited.insert(depends_on_id.to_string());
    queue.push_back(depends_on_id.to_string());

    while let Some(curr) = queue.pop_front() {
        let Some(task) = tasks.get(&curr) else {
            continue;
        };
        for next in &task.depends_on {
            if next == task_id {
                // Reconstruct path: task_id -> depends_on_id -> ... -> curr -> task_id.
                let mut rev_chain = vec![task_id.to_string(), curr.clone()];
                let mut cursor = curr.as_str();
                while let Some(prev) = parent.get(cursor) {
                    rev_chain.push(prev.clone());
                    cursor = prev.as_str();
                }
                rev_chain.push(task_id.to_string());
                rev_chain.reverse();
                return Some(rev_chain);
            }
            if tasks.contains_key(next) && visited.insert(next.clone()) {
                parent.insert(next.clone(), curr.clone());
                queue.push_back(next.clone());
            }
        }
    }

    None
}

/// Validate a raw slice of tasks (e.g., directly loaded from JSONL for `doctor`).
///
/// Detects duplicate task IDs, invalid priority/effort, self-dependencies,
/// missing/orphan dependency IDs, and any dependency cycles.
#[must_use]
pub fn validate(tasks: &[Task]) -> ValidationReport {
    let mut issues = Vec::new();
    let mut id_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut edge_count: usize = 0;

    for task in tasks {
        *id_counts.entry(task.id.clone()).or_insert(0) += 1;
        edge_count += task.depends_on.len();
    }

    for (id, count) in &id_counts {
        if *count > 1 {
            issues.push(ValidationIssue::DuplicateId {
                id: id.clone(),
                count: *count,
            });
        }
    }

    // Build merged adjacency map over all present task IDs (sorted deterministically).
    let mut merged_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for task in tasks {
        if task.priority > MAX_PRIORITY {
            issues.push(ValidationIssue::InvalidPriority {
                task_id: task.id.clone(),
                priority: task.priority,
            });
        }
        if task.effort == 0 {
            issues.push(ValidationIssue::ZeroEffort {
                task_id: task.id.clone(),
            });
        }
        let entry = merged_deps.entry(task.id.clone()).or_default();
        let mut seen_deps = BTreeSet::new();
        for dep in &task.depends_on {
            if !seen_deps.insert(dep.clone()) {
                continue;
            }
            if dep == &task.id {
                issues.push(ValidationIssue::SelfDependency {
                    task_id: task.id.clone(),
                });
            } else if !id_counts.contains_key(dep) {
                issues.push(ValidationIssue::OrphanDependency {
                    task_id: task.id.clone(),
                    missing_dep: dep.clone(),
                });
            } else {
                entry.insert(dep.clone());
            }
        }
    }

    // Detect cycles across all valid internal edges using deterministic 3-color DFS.
    for cycle in detect_cycles(&merged_deps) {
        issues.push(ValidationIssue::Cycle { path: cycle });
    }

    ValidationReport {
        valid: issues.is_empty(),
        task_count: tasks.len(),
        edge_count,
        issues,
    }
}

/// Detect cycles in a directed adjacency map using an explicit heap-allocated iterative
/// 3-color DFS stack (safe for arbitrarily deep chains with zero recursion).
fn detect_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        White,
        Gray,
        Black,
    }

    struct Frame<'a> {
        node: &'a str,
        iter: std::collections::btree_set::Iter<'a, String>,
    }

    let mut color: BTreeMap<&str, Color> = adj.keys().map(|k| (k.as_str(), Color::White)).collect();
    let mut path_stack: Vec<&str> = Vec::new();
    let mut path_index: BTreeMap<&str, usize> = BTreeMap::new();
    let mut frames: Vec<Frame<'_>> = Vec::new();
    let mut found: BTreeSet<Vec<String>> = BTreeSet::new();

    for start in adj.keys() {
        let start_str = start.as_str();
        if color.get(start_str).copied() != Some(Color::White) {
            continue;
        }
        color.insert(start_str, Color::Gray);
        path_index.insert(start_str, path_stack.len());
        path_stack.push(start_str);
        if let Some(neighbors) = adj.get(start_str) {
            frames.push(Frame {
                node: start_str,
                iter: neighbors.iter(),
            });
        }

        while let Some(top) = frames.last_mut() {
            if let Some(next) = top.iter.next() {
                let next_str = next.as_str();
                match color.get(next_str).copied().unwrap_or(Color::White) {
                    Color::White => {
                        color.insert(next_str, Color::Gray);
                        path_index.insert(next_str, path_stack.len());
                        path_stack.push(next_str);
                        if let Some(neighbors) = adj.get(next_str) {
                            frames.push(Frame {
                                node: next_str,
                                iter: neighbors.iter(),
                            });
                        } else {
                            path_stack.pop();
                            path_index.remove(next_str);
                            color.insert(next_str, Color::Black);
                        }
                    }
                    Color::Gray => {
                        if let Some(&pos) = path_index.get(next_str) {
                            let slice: Vec<String> =
                                path_stack[pos..].iter().map(|s| (*s).to_string()).collect();
                            let canonical = canonicalize_cycle(&slice);
                            found.insert(canonical);
                        }
                    }
                    Color::Black => {}
                }
            } else {
                let finished = top.node;
                frames.pop();
                path_stack.pop();
                path_index.remove(finished);
                color.insert(finished, Color::Black);
            }
        }
    }

    found.into_iter().collect()
}

/// Rotate a simple cycle slice `[a, b, c]` so the lexicographically smallest ID comes first,
/// then close the loop `[min, ..., min]`.
fn canonicalize_cycle(slice: &[String]) -> Vec<String> {
    if slice.is_empty() {
        return Vec::new();
    }
    let min_idx = slice
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| a.cmp(b))
        .map_or(0, |(idx, _)| idx);

    let mut out = Vec::with_capacity(slice.len() + 1);
    out.extend_from_slice(&slice[min_idx..]);
    out.extend_from_slice(&slice[..min_idx]);
    out.push(slice[min_idx].clone());
    out
}

/// Find any concrete cycle path in `tasks` (including self-loops) for error diagnostics.
#[must_use]
pub fn find_any_cycle(tasks: &BTreeMap<String, Task>) -> Option<Vec<String>> {
    for task in tasks.values() {
        if task.depends_on.iter().any(|d| d == &task.id) {
            return Some(vec![task.id.clone(), task.id.clone()]);
        }
    }
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (id, task) in tasks {
        let deps = task
            .depends_on
            .iter()
            .filter(|d| tasks.contains_key(*d))
            .cloned()
            .collect();
        adj.insert(id.clone(), deps);
    }
    detect_cycles(&adj).into_iter().next()
}

/// Kahn's topological sort in execution order (prerequisites before dependents).
///
/// Deterministic tie-breaking: `(priority ASC, id ASC)`.
/// Returns `Err(GraphError::CycleDetected)` if the task graph contains a cycle.
pub fn topological_sort(tasks: &BTreeMap<String, Task>) -> Result<Vec<String>, GraphError> {
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut blocks: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for id in tasks.keys() {
        in_degree.insert(id.as_str(), 0);
        blocks.insert(id.as_str(), BTreeSet::new());
    }

    for (id, task) in tasks {
        let mut seen = BTreeSet::new();
        for dep in &task.depends_on {
            if tasks.contains_key(dep) && seen.insert(dep.as_str()) {
                if let Some(deg) = in_degree.get_mut(id.as_str()) {
                    *deg += 1;
                }
                if let Some(dependents) = blocks.get_mut(dep.as_str()) {
                    dependents.insert(id.as_str());
                }
            }
        }
    }

    let mut heap: BinaryHeap<Reverse<(u8, String)>> = BinaryHeap::new();
    for (id, &deg) in &in_degree {
        if deg == 0
            && let Some(task) = tasks.get(*id)
        {
            heap.push(Reverse((task.priority, (*id).to_string())));
        }
    }

    let mut order = Vec::with_capacity(tasks.len());
    while let Some(Reverse((_, id))) = heap.pop() {
        order.push(id.clone());
        if let Some(dependents) = blocks.get(id.as_str()) {
            for &dep_id in dependents {
                if let Some(deg) = in_degree.get_mut(dep_id) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0
                        && let Some(task) = tasks.get(dep_id)
                    {
                        heap.push(Reverse((task.priority, dep_id.to_string())));
                    }
                }
            }
        }
    }

    if order.len() != tasks.len() {
        let path = find_any_cycle(tasks).unwrap_or_else(|| {
            tasks
                .keys()
                .filter(|k| !order.contains(*k))
                .cloned()
                .collect()
        });
        return Err(GraphError::CycleDetected { path });
    }

    Ok(order)
}

/// Compute the Critical Path Method (CPM) over all remaining (non-`Done`) tasks.
///
/// Returns the exact longest weighted dependency path (`effort`), all zero-slack critical
/// task IDs, total effort length, and full per-task schedule.
pub fn critical_path(tasks: &BTreeMap<String, Task>) -> Result<CriticalPath, GraphError> {
    let remaining: BTreeMap<String, Task> = tasks
        .iter()
        .filter(|(_, t)| t.status != TaskStatus::Done)
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    if remaining.is_empty() {
        return Ok(CriticalPath::default());
    }

    let topo = topological_sort(&remaining)?;

    // Build active blocking adjacency (prereq -> dependents) inside `remaining`.
    let mut rem_blocks: BTreeMap<&str, BTreeSet<&str>> = remaining
        .keys()
        .map(|k| (k.as_str(), BTreeSet::new()))
        .collect();
    for (id, task) in &remaining {
        for dep in &task.depends_on {
            if let Some(children) = rem_blocks.get_mut(dep.as_str()) {
                children.insert(id.as_str());
            }
        }
    }

    // Forward pass: Earliest Start (ES), Earliest Finish (EF), and optimal predecessor.
    let mut es: BTreeMap<String, u64> = BTreeMap::new();
    let mut ef: BTreeMap<String, u64> = BTreeMap::new();
    let mut pred: BTreeMap<String, Option<String>> = BTreeMap::new();

    for id in &topo {
        let task = &remaining[id];
        let mut best_start: u64 = 0;
        let mut best_pred: Option<String> = None;

        for dep in &task.depends_on {
            let Some(dep_task) = remaining.get(dep) else {
                continue;
            };
            let dep_ef = ef.get(dep).copied().unwrap_or(0);
            let is_better = match &best_pred {
                None => true,
                Some(curr_pred) => {
                    dep_ef > best_start
                        || (dep_ef == best_start
                            && (dep_task.priority, dep.as_str())
                                < (remaining[curr_pred].priority, curr_pred.as_str()))
                }
            };
            if is_better {
                best_start = dep_ef;
                best_pred = Some(dep.clone());
            }
        }

        let finish = best_start.saturating_add(u64::from(task.effort));
        es.insert(id.clone(), best_start);
        ef.insert(id.clone(), finish);
        pred.insert(id.clone(), best_pred);
    }

    let total_effort = ef.values().copied().max().unwrap_or(0);

    // Backward pass: Latest Finish (LF), Latest Start (LS), and slack.
    let mut ls: BTreeMap<String, u64> = BTreeMap::new();
    let mut lf: BTreeMap<String, u64> = BTreeMap::new();

    for id in topo.iter().rev() {
        let task = &remaining[id];
        let latest_finish = rem_blocks
            .get(id.as_str())
            .and_then(|children| {
                children
                    .iter()
                    .filter_map(|child| ls.get(*child).copied())
                    .min()
            })
            .unwrap_or(total_effort);
        let latest_start = latest_finish.saturating_sub(u64::from(task.effort));
        lf.insert(id.clone(), latest_finish);
        ls.insert(id.clone(), latest_start);
    }

    let mut schedule = BTreeMap::new();
    let mut critical_nodes = BTreeSet::new();
    for id in &topo {
        let earliest_start = es[id];
        let earliest_finish = ef[id];
        let latest_start = ls[id];
        let latest_finish = lf[id];
        let slack = latest_start.saturating_sub(earliest_start);
        if slack == 0 {
            critical_nodes.insert(id.clone());
        }
        schedule.insert(
            id.clone(),
            CpmSchedule {
                earliest_start,
                earliest_finish,
                latest_start,
                latest_finish,
                slack,
            },
        );
    }

    // Reconstruct one deterministic concrete critical path ending at the maximum-EF terminal task.
    let end_node = topo
        .iter()
        .max_by(|a, b| {
            ef[*a]
                .cmp(&ef[*b])
                .then_with(|| remaining[*b].priority.cmp(&remaining[*a].priority))
                .then_with(|| b.cmp(a))
        })
        .cloned();

    let mut path = Vec::new();
    let mut cursor = end_node;
    while let Some(curr) = cursor {
        path.push(curr.clone());
        cursor = pred.get(&curr).and_then(Clone::clone);
    }
    path.reverse();

    Ok(CriticalPath {
        path,
        critical_nodes,
        total_effort,
        schedule,
    })
}

/// Iterative damped PageRank / blocking centrality (`d = 0.85`, 30 iterations).
///
/// Importance flows upstream from blocked downstream tasks to their upstream blockers
/// along the active (non-`Done`) dependency graph, so an upstream hub blocking many
/// high-value downstream tasks achieves a strictly higher score than leaf tasks.
/// Handles empty, single-node, and disconnected graphs cleanly with zero `NaN` values.
#[must_use]
pub fn blocking_pagerank(tasks: &BTreeMap<String, Task>) -> BTreeMap<String, f64> {
    if tasks.is_empty() {
        return BTreeMap::new();
    }

    let active_ids: Vec<&str> = tasks
        .iter()
        .filter(|(_, t)| t.status != TaskStatus::Done)
        .map(|(id, _)| id.as_str())
        .collect();

    let mut result: BTreeMap<String, f64> = tasks.keys().map(|k| (k.clone(), 0.0)).collect();
    let n = active_ids.len();
    if n == 0 {
        return result;
    }

    let active_set: BTreeSet<&str> = active_ids.iter().copied().collect();
    let mut blocked_by: BTreeMap<&str, BTreeSet<&str>> =
        active_ids.iter().map(|&id| (id, BTreeSet::new())).collect();
    let mut out_deg: BTreeMap<&str, usize> = active_ids.iter().map(|&id| (id, 0)).collect();

    // Downstream task `w` depends on upstream blocker `u` => `w` votes for `u`.
    for &w in &active_ids {
        let task = &tasks[w];
        let mut seen = BTreeSet::new();
        for dep in &task.depends_on {
            let u = dep.as_str();
            if u != w && active_set.contains(u) && seen.insert(u) {
                if let Some(voters) = blocked_by.get_mut(u) {
                    voters.insert(w);
                }
                if let Some(deg) = out_deg.get_mut(w) {
                    *deg += 1;
                }
            }
        }
    }

    let n_f64 = n as f64;
    let mut scores: BTreeMap<&str, f64> = active_ids.iter().map(|&id| (id, 1.0 / n_f64)).collect();

    for _ in 0..PAGERANK_ITERATIONS {
        let dangling_sum: f64 = active_ids
            .iter()
            .filter(|&&id| out_deg[id] == 0)
            .map(|&id| scores[id])
            .sum();

        let base = (1.0 - PAGERANK_DAMPING) / n_f64 + PAGERANK_DAMPING * dangling_sum / n_f64;
        let mut next_scores: BTreeMap<&str, f64> = BTreeMap::new();

        for &u in &active_ids {
            let incoming: f64 = blocked_by[u]
                .iter()
                .map(|&w| scores[w] / (out_deg[w] as f64))
                .sum();
            let val = base + PAGERANK_DAMPING * incoming;
            next_scores.insert(u, if val.is_finite() { val } else { 0.0 });
        }

        scores = next_scores;
    }

    for (id, score) in scores {
        result.insert(id.to_string(), score);
    }
    result
}

/// Count how many remaining (non-`Done`) tasks directly depend on each task.
#[must_use]
pub fn downstream_unblock_counts(tasks: &BTreeMap<String, Task>) -> BTreeMap<String, usize> {
    let mut counts: BTreeMap<String, usize> = tasks.keys().map(|k| (k.clone(), 0)).collect();
    for (id, task) in tasks {
        if task.status == TaskStatus::Done {
            continue;
        }
        let mut seen = BTreeSet::new();
        for dep in &task.depends_on {
            if dep != id
                && seen.insert(dep.as_str())
                && let Some(c) = counts.get_mut(dep)
            {
                *c += 1;
            }
        }
    }
    counts
}

/// Count how many distinct remaining (non-`Done`) tasks transitively depend on each task.
#[must_use]
pub fn transitive_downstream_unblock_counts(
    tasks: &BTreeMap<String, Task>,
) -> BTreeMap<String, usize> {
    let mut blocks: BTreeMap<&str, BTreeSet<&str>> = tasks
        .keys()
        .map(|k| (k.as_str(), BTreeSet::new()))
        .collect();

    for (id, task) in tasks {
        if task.status == TaskStatus::Done {
            continue;
        }
        for dep in &task.depends_on {
            if dep != id
                && let Some(children) = blocks.get_mut(dep.as_str())
            {
                children.insert(id.as_str());
            }
        }
    }

    let mut counts = BTreeMap::new();
    for id in tasks.keys() {
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        if let Some(direct) = blocks.get(id.as_str()) {
            for &child in direct {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
        while let Some(curr) = queue.pop_front() {
            if let Some(children) = blocks.get(curr) {
                for &child in children {
                    if child != id.as_str() && visited.insert(child) {
                        queue.push_back(child);
                    }
                }
            }
        }
        counts.insert(id.clone(), visited.len());
    }
    counts
}

/// Return all actionable ready tasks (`Open` with all `depends_on` existing and `Done`),
/// ranked by `(on_critical_path DESC, priority ASC, pagerank DESC, id ASC)`.
pub fn ready_tasks(tasks: &BTreeMap<String, Task>) -> Result<Vec<ReadyTask>, GraphError> {
    let cpm = critical_path(tasks)?;
    let pr = blocking_pagerank(tasks);
    let direct_unblocks = downstream_unblock_counts(tasks);
    let transitive_unblocks = transitive_downstream_unblock_counts(tasks);

    Ok(build_ready_list(
        tasks,
        &cpm,
        &pr,
        &direct_unblocks,
        &transitive_unblocks,
    ))
}

fn build_ready_list(
    tasks: &BTreeMap<String, Task>,
    cpm: &CriticalPath,
    pr: &BTreeMap<String, f64>,
    direct_unblocks: &BTreeMap<String, usize>,
    transitive_unblocks: &BTreeMap<String, usize>,
) -> Vec<ReadyTask> {
    let mut ready: Vec<ReadyTask> = tasks
        .values()
        .filter(|task| {
            task.status == TaskStatus::Open
                && task.depends_on.iter().all(|dep_id| {
                    tasks
                        .get(dep_id)
                        .is_some_and(|d| d.status == TaskStatus::Done)
                })
        })
        .map(|task| ReadyTask {
            on_critical_path: cpm.critical_nodes.contains(&task.id),
            pagerank: pr.get(&task.id).copied().unwrap_or(0.0),
            downstream_unblock_count: direct_unblocks.get(&task.id).copied().unwrap_or(0),
            transitive_unblock_count: transitive_unblocks.get(&task.id).copied().unwrap_or(0),
            task: task.clone(),
        })
        .collect();

    ready.sort_by(|a, b| {
        b.on_critical_path
            .cmp(&a.on_critical_path)
            .then_with(|| a.task.priority.cmp(&b.task.priority))
            .then_with(|| b.pagerank.total_cmp(&a.pagerank))
            .then_with(|| a.task.id.cmp(&b.task.id))
    });

    ready
}

/// Recommend the single highest-leverage actionable task with a clear human explanation.
pub fn next_recommendation(
    tasks: &BTreeMap<String, Task>,
) -> Result<Option<Recommendation>, GraphError> {
    let cpm = critical_path(tasks)?;
    let pr = blocking_pagerank(tasks);
    let direct_unblocks = downstream_unblock_counts(tasks);
    let transitive_unblocks = transitive_downstream_unblock_counts(tasks);
    let ready = build_ready_list(tasks, &cpm, &pr, &direct_unblocks, &transitive_unblocks);

    Ok(build_recommendation(&ready, cpm.total_effort))
}

fn build_recommendation(ready: &[ReadyTask], critical_path_length: u64) -> Option<Recommendation> {
    let top = ready.first()?;
    let mut reasons = Vec::new();

    if top.on_critical_path {
        reasons.push(format!(
            "on the critical path (total remaining effort: {critical_path_length})"
        ));
    }

    reasons.push(format!("priority {}", priority_label(top.task.priority)));

    if top.downstream_unblock_count > 0 {
        let noun = if top.downstream_unblock_count == 1 {
            "task"
        } else {
            "tasks"
        };
        if top.transitive_unblock_count > top.downstream_unblock_count {
            reasons.push(format!(
                "unblocks {} direct downstream {} ({} total downstream)",
                top.downstream_unblock_count, noun, top.transitive_unblock_count
            ));
        } else {
            reasons.push(format!(
                "unblocks {} downstream {}",
                top.downstream_unblock_count, noun
            ));
        }
    } else {
        reasons.push("unblocks 0 downstream tasks (ready leaf task)".to_string());
    }

    reasons.push(format!("blocking centrality {:.3}", top.pagerank));

    let explanation = format!("Recommended #1 because it is {}.", reasons.join("; "));

    Some(Recommendation {
        task: top.task.clone(),
        on_critical_path: top.on_critical_path,
        pagerank: top.pagerank,
        downstream_unblock_count: top.downstream_unblock_count,
        transitive_unblock_count: top.transitive_unblock_count,
        critical_path_length,
        reasons,
        explanation,
    })
}

/// Run full strict graph analysis (returns `Err` if a cycle exists).
pub fn analyze(tasks: &BTreeMap<String, Task>) -> Result<GraphAnalysis, GraphError> {
    let topo = topological_sort(tasks)?;
    let cpm = critical_path(tasks)?;
    let pr = blocking_pagerank(tasks);
    let direct_unblocks = downstream_unblock_counts(tasks);
    let transitive_unblocks = transitive_downstream_unblock_counts(tasks);
    let ready = build_ready_list(tasks, &cpm, &pr, &direct_unblocks, &transitive_unblocks);
    let next = build_recommendation(&ready, cpm.total_effort);

    Ok(GraphAnalysis {
        topological_order: Some(topo),
        critical_path: cpm,
        pagerank: pr,
        downstream_unblock_counts: direct_unblocks,
        transitive_unblock_counts: transitive_unblocks,
        ready,
        next,
    })
}

/// Cycle-tolerant graph analysis used by visualizers (`board`, `tree`, `export`) so even a
/// tampered file can still be inspected visually.
#[must_use]
pub fn analyze_lenient(tasks: &BTreeMap<String, Task>) -> GraphAnalysis {
    let topo = topological_sort(tasks).ok();
    let cpm = critical_path(tasks).unwrap_or_default();
    let pr = blocking_pagerank(tasks);
    let direct_unblocks = downstream_unblock_counts(tasks);
    let transitive_unblocks = transitive_downstream_unblock_counts(tasks);
    let ready = build_ready_list(tasks, &cpm, &pr, &direct_unblocks, &transitive_unblocks);
    let next = build_recommendation(&ready, cpm.total_effort);

    GraphAnalysis {
        topological_order: topo,
        critical_path: cpm,
        pagerank: pr,
        downstream_unblock_counts: direct_unblocks,
        transitive_unblock_counts: transitive_unblocks,
        ready,
        next,
    }
}
