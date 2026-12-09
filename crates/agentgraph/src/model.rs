//! Task data model and git-friendly deterministic JSONL storage.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agentkit_core::fs::{read_regular_bounded, write_atomic};
use agentkit_core::time_hash::{now_rfc3339, short_sha256};
use serde::{Deserialize, Serialize};

use crate::graph::would_create_cycle;

/// Default relative path for the task store JSONL file.
pub const DEFAULT_STORE_PATH: &str = ".agentgraph/tasks.jsonl";

/// Upper bound on JSONL store file size when reading (64 MiB).
pub const MAX_STORE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum valid priority level (`0 = P0 ..= 3 = P3`).
pub const MAX_PRIORITY: u8 = 3;

/// Default priority for newly added tasks (`P2 = normal`).
pub const DEFAULT_PRIORITY: u8 = 2;

/// Default effort weight for newly added tasks.
pub const DEFAULT_EFFORT: u32 = 1;

/// Default maximum wait duration when acquiring a store mutation lock.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Default age after which an abandoned `.lock` file is atomically reclaimed.
pub const DEFAULT_LOCK_STALE_AFTER: Duration = Duration::from_secs(30);

const LOCK_RETRY_SLEEP: Duration = Duration::from_millis(10);

static LOCK_SEQ: AtomicU64 = AtomicU64::new(0);

/// Compute the sibling `.lock` file path for a task store path.
#[must_use]
pub fn lock_path_for(store_path: &Path) -> PathBuf {
    let file_name = store_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tasks.jsonl");
    store_path.with_file_name(format!("{file_name}.lock"))
}

/// Ownership-verified filesystem lock guard for read-modify-write store mutations.
///
/// Uses atomic `O_CREAT | O_EXCL` (`OpenOptions::create_new(true)`), atomic-rename
/// stale-lock recovery so concurrent contenders cannot clobber a fresh lock, and
/// token-verified cleanup on [`Drop`] so a slow holder can never unlink another
/// holder's lock file.
#[derive(Debug)]
pub struct StoreLock {
    path: PathBuf,
    token: String,
}

impl StoreLock {
    /// Acquire an exclusive lock for `store_path` using default wait and staleness thresholds.
    pub fn acquire(store_path: &Path) -> Result<Self, GraphError> {
        Self::acquire_with_options(store_path, DEFAULT_LOCK_TIMEOUT, DEFAULT_LOCK_STALE_AFTER)
    }

    /// Acquire an exclusive lock for `store_path` with custom wait timeout and staleness threshold.
    pub fn acquire_with_options(
        store_path: &Path,
        wait_timeout: Duration,
        stale_after: Duration,
    ) -> Result<Self, GraphError> {
        let lock_path = lock_path_for(store_path);
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| GraphError::Io(format!("cannot create lock parent dir: {e}")))?;
        }

        let pid = std::process::id();
        let seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let token = format!("pid={pid};seq={seq};ts={nanos}\n");
        let deadline = Instant::now() + wait_timeout;

        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    if let Err(e) = file.write_all(token.as_bytes()).and_then(|()| file.flush()) {
                        let _ = fs::remove_file(&lock_path);
                        return Err(GraphError::Io(format!(
                            "failed writing lock token '{}': {e}",
                            lock_path.display()
                        )));
                    }
                    return Ok(Self {
                        path: lock_path,
                        token,
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    match fs::symlink_metadata(&lock_path) {
                        Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {
                            // Released between open and metadata check; retry immediately.
                            continue;
                        }
                        Err(meta_err) => {
                            return Err(GraphError::Io(format!(
                                "cannot stat lock '{}': {meta_err}",
                                lock_path.display()
                            )));
                        }
                        Ok(meta) => {
                            if !meta.file_type().is_file() {
                                return Err(GraphError::Io(format!(
                                    "refusing non-regular lock file '{}' (symlink, FIFO, directory, or device)",
                                    lock_path.display()
                                )));
                            }
                            let now_sys = SystemTime::now();
                            let is_stale = meta.modified().ok().is_some_and(|m| {
                                match now_sys.duration_since(m) {
                                    Ok(age) => age >= stale_after,
                                    Err(skew) => skew.duration().as_secs() > 60,
                                }
                            });
                            if is_stale {
                                let reclaim_seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
                                let reclaim_nanos = now_sys
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.subsec_nanos())
                                    .unwrap_or(0);
                                let lock_name = lock_path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("tasks.jsonl.lock");
                                let quarantine = lock_path.with_file_name(format!(
                                    ".{lock_name}.stale.{pid}.{reclaim_seq}.{reclaim_nanos}"
                                ));
                                if fs::rename(&lock_path, &quarantine).is_ok() {
                                    let still_stale = fs::symlink_metadata(&quarantine)
                                        .and_then(|m| m.modified())
                                        .map(|m| match SystemTime::now().duration_since(m) {
                                            Ok(age) => age >= stale_after,
                                            Err(skew) => skew.duration().as_secs() > 60,
                                        })
                                        .unwrap_or(true);
                                    if still_stale {
                                        let _ = fs::remove_file(&quarantine);
                                        continue;
                                    }
                                    let _ = fs::hard_link(&quarantine, &lock_path);
                                    let _ = fs::remove_file(&quarantine);
                                }
                            }
                        }
                    }

                    let now = Instant::now();
                    if now >= deadline {
                        return Err(GraphError::Io(format!(
                            "timed out waiting for store lock '{}'",
                            lock_path.display()
                        )));
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    std::thread::sleep(remaining.min(LOCK_RETRY_SLEEP));
                }
                Err(e) => {
                    return Err(GraphError::Io(format!(
                        "cannot acquire store lock '{}': {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }

    /// Path of the active lock file.
    #[must_use]
    pub fn lock_path(&self) -> &Path {
        &self.path
    }

    /// Ownership token written to the lock file.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        // Verified drop: only unlink if the path is still a regular file holding our exact token.
        if let Ok(contents) = read_regular_bounded(&self.path, 1024)
            && contents == self.token
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Errors returned by `agentgraph` storage, validation, and graph operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphError {
    /// Store file does not exist yet.
    StoreNotFound(String),
    /// Filesystem I/O or bounded-read error.
    Io(String),
    /// JSONL parsing failure at a specific 1-based line number.
    ParseError { line: usize, message: String },
    /// Invalid user input (empty title, invalid ID, out-of-range priority, etc.).
    InvalidInput(String),
    /// Referenced task ID does not exist in the store.
    TaskNotFound(String),
    /// Task ID already exists in the store.
    DuplicateTaskId(String),
    /// Dependency edge does not exist when attempting removal.
    DependencyNotFound {
        task_id: String,
        depends_on_id: String,
    },
    /// Adding an edge or validating a graph encountered a self-loop or cycle.
    CycleDetected { path: Vec<String> },
    /// Invalid state transition (e.g., claiming an already completed task).
    InvalidTransition(String),
}

impl fmt::Display for GraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StoreNotFound(path) => {
                write!(
                    f,
                    "store not found at '{path}'; run 'agentgraph init' first"
                )
            }
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
            Self::ParseError { line, message } => {
                write!(f, "JSONL parse error on line {line}: {message}")
            }
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::TaskNotFound(id) => write!(f, "task not found: '{id}'"),
            Self::DuplicateTaskId(id) => write!(f, "duplicate task ID: '{id}'"),
            Self::DependencyNotFound {
                task_id,
                depends_on_id,
            } => write!(f, "task '{task_id}' does not depend on '{depends_on_id}'"),
            Self::CycleDetected { path } => {
                write!(f, "dependency cycle detected: {}", path.join(" -> "))
            }
            Self::InvalidTransition(msg) => write!(f, "invalid status transition: {msg}"),
        }
    }
}

impl std::error::Error for GraphError {}

/// Lifecycle state of a task in the DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Open,
    InProgress,
    Blocked,
    Done,
}

impl TaskStatus {
    /// Lowercase canonical string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Blocked => "blocked",
            Self::Done => "done",
        }
    }

    /// Uppercase badge for Kanban columns and dependency tree rendering.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::InProgress => "IN_PROGRESS",
            Self::Blocked => "BLOCKED",
            Self::Done => "DONE",
        }
    }
}

impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TaskStatus {
    type Err = GraphError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "in_progress" | "in-progress" | "inprogress" | "wip" => Ok(Self::InProgress),
            "blocked" => Ok(Self::Blocked),
            "done" | "closed" | "complete" | "completed" => Ok(Self::Done),
            other => Err(GraphError::InvalidInput(format!(
                "unknown status '{other}'; expected one of: open, in_progress, blocked, done"
            ))),
        }
    }
}

const fn default_status() -> TaskStatus {
    TaskStatus::Open
}

const fn default_priority() -> u8 {
    DEFAULT_PRIORITY
}

const fn default_effort() -> u32 {
    DEFAULT_EFFORT
}

/// Human-readable priority label for `0..=3`.
#[must_use]
pub const fn priority_label(priority: u8) -> &'static str {
    match priority {
        0 => "P0 (critical)",
        1 => "P1 (high)",
        2 => "P2 (normal)",
        3 => "P3 (low)",
        _ => "P? (invalid)",
    }
}

/// A single task node stored as one JSON object line in `.agentgraph/tasks.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_status")]
    pub status: TaskStatus,
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default = "default_effort")]
    pub effort: u32,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl Task {
    /// Normalize `labels` and `depends_on` for deterministic git diffs.
    pub fn normalize(&mut self) {
        self.labels = normalize_list(std::mem::take(&mut self.labels));
        self.depends_on = normalize_list(std::mem::take(&mut self.depends_on));
    }
}

/// Parameters for creating a new task in a [`TaskStore`].
#[derive(Debug, Clone)]
pub struct NewTaskParams {
    pub id: Option<String>,
    pub title: String,
    pub description: String,
    pub priority: u8,
    pub effort: u32,
    pub labels: Vec<String>,
    pub depends_on: Vec<String>,
}

impl NewTaskParams {
    /// Create task parameters with sensible defaults (`priority = 2`, `effort = 1`).
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            id: None,
            title: title.into(),
            description: String::new(),
            priority: DEFAULT_PRIORITY,
            effort: DEFAULT_EFFORT,
            labels: Vec::new(),
            depends_on: Vec::new(),
        }
    }
}

/// Validate a task ID: 1..=64 characters of ASCII alphanumerics, `-`, `_`, or `.`.
pub fn validate_task_id(id: &str) -> Result<(), GraphError> {
    if id.is_empty() || id.len() > 64 {
        return Err(GraphError::InvalidInput(format!(
            "task ID '{id}' must be 1..=64 characters long"
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(GraphError::InvalidInput(format!(
            "task ID '{id}' contains invalid characters; allowed: [A-Za-z0-9._-]"
        )));
    }
    Ok(())
}

/// Validate priority range (`0..=3`).
pub fn validate_priority(priority: u8) -> Result<(), GraphError> {
    if priority > MAX_PRIORITY {
        return Err(GraphError::InvalidInput(format!(
            "priority {priority} out of range; expected 0..={MAX_PRIORITY} (0=P0..3=P3)"
        )));
    }
    Ok(())
}

/// Validate effort value (`>= 1`).
pub fn validate_effort(effort: u32) -> Result<(), GraphError> {
    if effort == 0 {
        return Err(GraphError::InvalidInput(
            "effort must be at least 1".to_string(),
        ));
    }
    Ok(())
}

/// Trim entries, drop empty strings, deduplicate, and sort alphabetically.
#[must_use]
pub fn normalize_list(items: Vec<String>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for item in items {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_string());
        }
    }
    set.into_iter().collect()
}

/// Generate a deterministic short ID (`t-<6hex>`) that does not collide with `existing_ids`.
#[must_use]
pub fn generate_deterministic_id(
    title: &str,
    description: &str,
    existing_ids: &BTreeSet<String>,
) -> String {
    let mut nonce: u64 = 0;
    loop {
        let seed = if nonce == 0 {
            format!("{title}\0{description}")
        } else {
            format!("{title}\0{description}\0{nonce}")
        };
        let candidate = format!("t-{}", short_sha256(seed.as_bytes(), 6));
        if !existing_ids.contains(&candidate) {
            return candidate;
        }
        nonce = nonce.saturating_add(1);
    }
}

/// Deterministic in-memory and JSONL-backed task repository sorted by `task.id`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskStore {
    tasks: BTreeMap<String, Task>,
}

impl TaskStore {
    /// Construct an empty task store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tasks: BTreeMap::new(),
        }
    }

    /// Construct a store from a list of tasks, rejecting duplicate IDs.
    pub fn from_tasks(tasks: Vec<Task>) -> Result<Self, GraphError> {
        let mut map = BTreeMap::new();
        for mut task in tasks {
            if map.contains_key(&task.id) {
                return Err(GraphError::DuplicateTaskId(task.id));
            }
            task.normalize();
            map.insert(task.id.clone(), task);
        }
        Ok(Self { tasks: map })
    }

    /// Initialize an empty JSONL store file if it does not already exist.
    ///
    /// Returns `Ok(true)` if a new file was created, or `Ok(false)` if it already existed
    /// (leaving existing contents untouched). Rejects symlinks (including broken symlinks).
    pub fn init_file(path: &Path) -> Result<bool, GraphError> {
        if fs::symlink_metadata(path).is_ok() {
            // Verify the existing store is readable as a regular file (rejects symlinks).
            let _ = read_regular_bounded(path, MAX_STORE_BYTES).map_err(GraphError::Io)?;
            return Ok(false);
        }
        write_atomic(path, b"").map_err(|e| GraphError::Io(e.to_string()))?;
        Ok(true)
    }

    /// Parse JSONL text into a raw `Vec<Task>` without deduplicating IDs (used by `doctor`).
    pub fn parse_jsonl_raw(content: &str) -> Result<Vec<Task>, GraphError> {
        let mut tasks = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let task: Task = serde_json::from_str(trimmed).map_err(|e| GraphError::ParseError {
                line: idx + 1,
                message: e.to_string(),
            })?;
            tasks.push(task);
        }
        Ok(tasks)
    }

    /// Read raw tasks from a JSONL file on disk without deduplicating IDs.
    pub fn load_raw_file(path: &Path) -> Result<Vec<Task>, GraphError> {
        if fs::symlink_metadata(path).is_err() {
            return Err(GraphError::StoreNotFound(path.display().to_string()));
        }
        let content = read_regular_bounded(path, MAX_STORE_BYTES).map_err(GraphError::Io)?;
        Self::parse_jsonl_raw(&content)
    }

    /// Load a task store from a JSONL file on disk.
    pub fn load_file(path: &Path) -> Result<Self, GraphError> {
        let raw = Self::load_raw_file(path)?;
        Self::from_tasks(raw)
    }

    /// Load an existing JSONL store file, or return a new empty store if the file does not exist.
    pub fn load_or_new_file(path: &Path) -> Result<Self, GraphError> {
        if fs::symlink_metadata(path).is_err() {
            return Ok(Self::new());
        }
        Self::load_file(path)
    }

    /// Serialize all tasks as deterministic sorted JSONL (one JSON object per line, sorted by `id`).
    pub fn serialize_jsonl(&self) -> Result<String, GraphError> {
        let mut out = String::new();
        for task in self.tasks.values() {
            let mut normalized = task.clone();
            normalized.normalize();
            let line = serde_json::to_string(&normalized)
                .map_err(|e| GraphError::Io(format!("JSON serialization failed: {e}")))?;
            out.push_str(&line);
            out.push('\n');
        }
        Ok(out)
    }

    /// Atomically write the store to `path` as deterministic sorted JSONL.
    pub fn save_file(&self, path: &Path) -> Result<(), GraphError> {
        if let Ok(meta) = fs::symlink_metadata(path)
            && !meta.file_type().is_file()
        {
            return Err(GraphError::Io(format!(
                "refusing non-regular file '{}' (symlink, FIFO, directory, or device)",
                path.display()
            )));
        }
        let payload = self.serialize_jsonl()?;
        if payload.len() > MAX_STORE_BYTES {
            return Err(GraphError::Io(format!(
                "refusing to write store '{}': serialized size ({} bytes) exceeds {} byte limit",
                path.display(),
                payload.len(),
                MAX_STORE_BYTES
            )));
        }
        write_atomic(path, payload.as_bytes()).map_err(|e| GraphError::Io(e.to_string()))
    }

    /// Number of tasks in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.tasks.len()
    }

    /// Whether the store contains zero tasks.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Lookup a task by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Task> {
        self.tasks.get(id)
    }

    /// Borrow the underlying deterministic `BTreeMap` of tasks.
    #[must_use]
    pub fn task_map(&self) -> &BTreeMap<String, Task> {
        &self.tasks
    }

    /// Iterate over all tasks sorted deterministically by `id`.
    pub fn tasks(&self) -> impl Iterator<Item = &Task> {
        self.tasks.values()
    }

    /// Clone all tasks into a deterministically sorted `Vec<Task>`.
    #[must_use]
    pub fn tasks_vec(&self) -> Vec<Task> {
        self.tasks.values().cloned().collect()
    }

    /// Add a new task to the store after validating inputs and dependencies.
    pub fn add_task(&mut self, params: NewTaskParams) -> Result<Task, GraphError> {
        let title = params.title.trim().to_string();
        if title.is_empty() {
            return Err(GraphError::InvalidInput(
                "task title cannot be empty".to_string(),
            ));
        }
        validate_priority(params.priority)?;
        validate_effort(params.effort)?;

        let existing_ids: BTreeSet<String> = self.tasks.keys().cloned().collect();
        let id = match params.id {
            Some(custom) => {
                let custom = custom.trim().to_string();
                validate_task_id(&custom)?;
                if existing_ids.contains(&custom) {
                    return Err(GraphError::DuplicateTaskId(custom));
                }
                custom
            }
            None => generate_deterministic_id(&title, &params.description, &existing_ids),
        };

        let depends_on = normalize_list(params.depends_on);
        for dep_id in &depends_on {
            if dep_id == &id {
                return Err(GraphError::CycleDetected {
                    path: vec![id.clone(), id],
                });
            }
            if !self.tasks.contains_key(dep_id) {
                return Err(GraphError::TaskNotFound(dep_id.clone()));
            }
        }

        let now = now_rfc3339();
        let task = Task {
            id: id.clone(),
            title,
            description: params.description.trim().to_string(),
            status: TaskStatus::Open,
            priority: params.priority,
            effort: params.effort,
            owner: None,
            labels: normalize_list(params.labels),
            depends_on,
            blocked_reason: None,
            created_at: now.clone(),
            updated_at: now,
        };
        self.tasks.insert(id, task.clone());
        Ok(task)
    }

    /// Add dependency edge: `task_id` depends on `depends_on_id`.
    ///
    /// Rejects missing tasks, self-loops, and any transitive cycle.
    /// Returns `Ok(true)` if the edge was newly added, or `Ok(false)` if already present.
    pub fn add_dependency(
        &mut self,
        task_id: &str,
        depends_on_id: &str,
    ) -> Result<bool, GraphError> {
        if !self.tasks.contains_key(task_id) {
            return Err(GraphError::TaskNotFound(task_id.to_string()));
        }
        if !self.tasks.contains_key(depends_on_id) {
            return Err(GraphError::TaskNotFound(depends_on_id.to_string()));
        }
        if let Some(cycle_path) = would_create_cycle(&self.tasks, task_id, depends_on_id) {
            return Err(GraphError::CycleDetected { path: cycle_path });
        }

        let task = self
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| GraphError::TaskNotFound(task_id.to_string()))?;
        if task.depends_on.iter().any(|d| d == depends_on_id) {
            return Ok(false);
        }
        task.depends_on.push(depends_on_id.to_string());
        task.normalize();
        task.updated_at = now_rfc3339();
        Ok(true)
    }

    /// Remove dependency edge: `task_id` no longer depends on `depends_on_id`.
    pub fn remove_dependency(
        &mut self,
        task_id: &str,
        depends_on_id: &str,
    ) -> Result<(), GraphError> {
        let task = self
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| GraphError::TaskNotFound(task_id.to_string()))?;
        let orig_len = task.depends_on.len();
        task.depends_on.retain(|d| d != depends_on_id);
        if task.depends_on.len() == orig_len {
            return Err(GraphError::DependencyNotFound {
                task_id: task_id.to_string(),
                depends_on_id: depends_on_id.to_string(),
            });
        }
        task.updated_at = now_rfc3339();
        Ok(())
    }

    /// Claim a task for `owner`, transitioning its status to `InProgress`.
    pub fn claim_task(&mut self, task_id: &str, owner: &str) -> Result<Task, GraphError> {
        let owner = owner.trim();
        if owner.is_empty() {
            return Err(GraphError::InvalidInput(
                "owner cannot be empty".to_string(),
            ));
        }
        let task = self
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| GraphError::TaskNotFound(task_id.to_string()))?;
        if task.status == TaskStatus::Done {
            return Err(GraphError::InvalidTransition(format!(
                "task '{task_id}' is already done and cannot be claimed"
            )));
        }
        task.status = TaskStatus::InProgress;
        task.owner = Some(owner.to_string());
        task.blocked_reason = None;
        task.updated_at = now_rfc3339();
        Ok(task.clone())
    }

    /// Mark a task as `Done`.
    pub fn complete_task(&mut self, task_id: &str) -> Result<Task, GraphError> {
        let task = self
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| GraphError::TaskNotFound(task_id.to_string()))?;
        task.status = TaskStatus::Done;
        task.blocked_reason = None;
        task.updated_at = now_rfc3339();
        Ok(task.clone())
    }

    /// Mark a task as `Blocked` with an optional human-readable reason.
    pub fn block_task(
        &mut self,
        task_id: &str,
        reason: Option<String>,
    ) -> Result<Task, GraphError> {
        let task = self
            .tasks
            .get_mut(task_id)
            .ok_or_else(|| GraphError::TaskNotFound(task_id.to_string()))?;
        if task.status == TaskStatus::Done {
            return Err(GraphError::InvalidTransition(format!(
                "task '{task_id}' is already done and cannot be blocked"
            )));
        }
        task.status = TaskStatus::Blocked;
        task.blocked_reason = reason.and_then(|r| {
            let trimmed = r.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
        task.updated_at = now_rfc3339();
        Ok(task.clone())
    }
}
