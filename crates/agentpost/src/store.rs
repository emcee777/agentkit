//! Local atomic file store for agents, threaded messages, and advisory leases.
//!
//! Layout inside `--store <dir>` (default `.agentpost/`):
//! - `agents.json`: JSON array of registered [`AgentRecord`] entries
//! - `messages.jsonl`: JSON Lines log of [`Message`] entries persisted via
//!   [`agentkit_core::fs::write_atomic`] so concurrent unlocked readers never
//!   observe partial lines
//! - `leases.json`: JSON array of active [`Lease`] entries
//! - `.lock`: transient cross-process advisory lock created atomically via
//!   `O_CREAT | O_EXCL` (`OpenOptions::create_new`) with ownership-token
//!   verification and atomic rename stale-lock recovery.

use crate::leases::{
    Lease, LeaseError, apply_release, apply_reserve, prune_expired, validate_owner,
};
use agentkit_core::fs::{read_regular_bounded, write_atomic};
use agentkit_core::time_hash::{format_utc_rfc3339, now_epoch_secs, short_sha256};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_STORE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_LOCK_FILE_BYTES: usize = 4096;
const LOCK_STALE_AFTER_SECS: u64 = 30;
const LOCK_FUTURE_SKEW_SECS: u64 = 60;
const LOCK_TIMEOUT_MS: u64 = 5_000;

static MSG_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static LOCK_TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default store directory name relative to current working directory.
pub const DEFAULT_STORE_DIR: &str = ".agentpost";

/// Registered agent metadata stored in `agents.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentRecord {
    pub name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub cwd: String,
    pub registered_at: String,
    pub last_seen: String,
}

/// Message priority / importance level.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Importance {
    #[default]
    Normal,
    High,
    Urgent,
}

impl fmt::Display for Importance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Importance::Normal => write!(f, "normal"),
            Importance::High => write!(f, "high"),
            Importance::Urgent => write!(f, "urgent"),
        }
    }
}

impl FromStr for Importance {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "normal" => Ok(Importance::Normal),
            "high" => Ok(Importance::High),
            "urgent" => Ok(Importance::Urgent),
            other => Err(format!(
                "invalid importance '{other}' (expected normal, high, or urgent)"
            )),
        }
    }
}

/// A threaded message stored in `messages.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message {
    pub id: String,
    pub thread_id: String,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub body: String,
    #[serde(default)]
    pub importance: Importance,
    pub created_at: String,
    #[serde(default)]
    pub acked_by: Vec<String>,
}

/// Result of acknowledging a message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AckResult {
    pub message: Message,
    pub already_acked: bool,
}

/// Result of listing active leases.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseList {
    pub leases: Vec<Lease>,
    pub expired_unpruned: usize,
}

/// Result of running lease garbage collection (`gc`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GcReport {
    pub pruned: Vec<Lease>,
    pub pruned_count: usize,
    pub active_count: usize,
}

/// Health and integrity report returned by `doctor`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DoctorReport {
    pub ok: bool,
    pub version: String,
    pub store_dir: String,
    pub initialized: bool,
    pub agent_count: usize,
    pub message_count: usize,
    pub thread_count: usize,
    pub active_leases: usize,
    pub expired_leases: usize,
    pub stale_lock: bool,
    pub issues: Vec<String>,
    pub warnings: Vec<String>,
}

/// Errors produced by [`Store`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    InvalidInput(String),
    NotFound(String),
    Lease(LeaseError),
    CorruptData(String),
    Io(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            StoreError::NotFound(msg) => write!(f, "not found: {msg}"),
            StoreError::Lease(err) => write!(f, "{err}"),
            StoreError::CorruptData(msg) => write!(f, "corrupt store data: {msg}"),
            StoreError::Io(msg) => write!(f, "store I/O error: {msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<LeaseError> for StoreError {
    fn from(value: LeaseError) -> Self {
        StoreError::Lease(value)
    }
}

/// Returns `true` if a lock file's modification time indicates a stale lock:
/// either at least [`LOCK_STALE_AFTER_SECS`] old, or more than
/// [`LOCK_FUTURE_SKEW_SECS`] in the future (protects against clock-jump deadlocks).
fn is_lock_mtime_stale(modified: SystemTime, now: SystemTime) -> bool {
    match now.duration_since(modified) {
        Ok(age) => age.as_secs() >= LOCK_STALE_AFTER_SECS,
        Err(future_err) => future_err.duration().as_secs() > LOCK_FUTURE_SKEW_SECS,
    }
}

fn next_lock_token() -> String {
    let seq = LOCK_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}:{nanos}:{seq}", std::process::id())
}

/// Cross-process advisory lock using atomic `create_new` file creation,
/// unique ownership tokens verified on `Drop`, and atomic-rename stale recovery.
struct StoreLock {
    path: PathBuf,
    token: String,
}

impl StoreLock {
    fn acquire(root: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(root).map_err(|e| {
            StoreError::Io(format!("cannot create store dir '{}': {e}", root.display()))
        })?;
        let lock_path = root.join(".lock");
        let start = Instant::now();
        let mut backoff_ms = 2u64;

        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let token = next_lock_token();
                    if let Err(e) = writeln!(f, "{token}").and_then(|()| f.flush()) {
                        let _ = fs::remove_file(&lock_path);
                        return Err(StoreError::Io(format!(
                            "cannot write store lock token '{}': {e}",
                            lock_path.display()
                        )));
                    }
                    return Ok(Self {
                        path: lock_path,
                        token,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Atomically claim & remove a stale lock via rename so competing
                    // waiters can never double-unlink a newly-acquired lock.
                    let now = SystemTime::now();
                    if let Ok(meta) = fs::symlink_metadata(&lock_path)
                        && let Ok(modified) = meta.modified()
                        && is_lock_mtime_stale(modified, now)
                    {
                        let claim_seq = LOCK_TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
                        let claim_nanos = now
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_nanos())
                            .unwrap_or(0);
                        let stale_claim = root.join(format!(
                            ".lock.stale.{}.{claim_nanos}.{claim_seq}",
                            std::process::id()
                        ));
                        if fs::rename(&lock_path, &stale_claim).is_ok() {
                            let claimed_is_stale = fs::symlink_metadata(&stale_claim)
                                .and_then(|m| m.modified())
                                .map(|m| is_lock_mtime_stale(m, SystemTime::now()))
                                .unwrap_or(true);
                            if claimed_is_stale {
                                let _ = fs::remove_file(&stale_claim);
                                continue;
                            }
                            // Ultra-rare race: another waiter replaced `.lock` with a fresh
                            // lock between `stat` and `rename`. Restore atomically without
                            // clobbering any newer lock.
                            let _ = fs::hard_link(&stale_claim, &lock_path);
                            let _ = fs::remove_file(&stale_claim);
                        } else {
                            // Another waiter already claimed the stale lock; retry promptly.
                            continue;
                        }
                    }

                    if start.elapsed().as_millis() as u64 >= LOCK_TIMEOUT_MS {
                        return Err(StoreError::Io(format!(
                            "timed out waiting for store lock '{}'",
                            lock_path.display()
                        )));
                    }

                    thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(25);
                }
                Err(e) => {
                    return Err(StoreError::Io(format!(
                        "cannot acquire store lock '{}': {e}",
                        lock_path.display()
                    )));
                }
            }
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        if let Ok(content) = read_regular_bounded(&self.path, MAX_LOCK_FILE_BYTES)
            && content.trim() == self.token
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Handle to a local `.agentpost/` store directory.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// Create a store handle pointing at `root`. The directory is created lazily on write.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Root directory of this store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn agents_path(&self) -> PathBuf {
        self.root.join("agents.json")
    }

    pub fn messages_path(&self) -> PathBuf {
        self.root.join("messages.jsonl")
    }

    pub fn leases_path(&self) -> PathBuf {
        self.root.join("leases.json")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root.join(".lock")
    }

    /// Register a new agent or update an existing agent's metadata and `last_seen`.
    pub fn register_agent(
        &self,
        name: &str,
        role: Option<&str>,
        model: Option<&str>,
        cwd: Option<&str>,
    ) -> Result<AgentRecord, StoreError> {
        let name = validate_agent_name(name)?;
        let now_str = format_utc_rfc3339(now_epoch_secs());
        let resolved_cwd = match cwd {
            Some(c) if !c.trim().is_empty() => c.trim().to_string(),
            _ => std::env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".to_string()),
        };

        let _lock = StoreLock::acquire(&self.root)?;
        let mut agents = self.read_agents_unlocked()?;

        let record = if let Some(existing) = agents.iter_mut().find(|a| a.name == name) {
            if let Some(r) = role {
                existing.role = r.trim().to_string();
            }
            if let Some(m) = model {
                existing.model = m.trim().to_string();
            }
            if cwd.is_some() || existing.cwd.is_empty() {
                existing.cwd = resolved_cwd;
            }
            existing.last_seen = now_str;
            existing.clone()
        } else {
            let created = AgentRecord {
                name,
                role: role.unwrap_or("").trim().to_string(),
                model: model.unwrap_or("").trim().to_string(),
                cwd: resolved_cwd,
                registered_at: now_str.clone(),
                last_seen: now_str,
            };
            agents.push(created.clone());
            created
        };

        self.write_agents_unlocked(&agents)?;
        Ok(record)
    }

    /// List all registered agents sorted by name.
    pub fn list_agents(&self) -> Result<Vec<AgentRecord>, StoreError> {
        let mut agents = self.read_agents_unlocked()?;
        agents.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(agents)
    }

    /// Append a threaded message to `messages.jsonl`.
    pub fn send_message(
        &self,
        from: &str,
        to: &str,
        subject: &str,
        body: &str,
        thread_id: Option<&str>,
        importance: Importance,
    ) -> Result<Message, StoreError> {
        let from = validate_agent_name(from)?;
        let to = validate_recipient(to)?;
        let subject = validate_non_empty("subject", subject)?;
        let now = now_epoch_secs();
        let created_at = format_utc_rfc3339(now);

        let id = generate_id("msg", now, &format!("{from}:{to}:{subject}:{body}"));
        let thread_id = match thread_id {
            Some(t) => validate_thread_id(t)?,
            None => generate_id("thr", now, &format!("{id}:{subject}")),
        };

        let message = Message {
            id,
            thread_id,
            from: from.clone(),
            to,
            subject,
            body: body.to_string(),
            importance,
            created_at: created_at.clone(),
            acked_by: Vec::new(),
        };

        let _lock = StoreLock::acquire(&self.root)?;
        let path = self.messages_path();

        let line = serde_json::to_string(&message)
            .map_err(|e| StoreError::Io(format!("cannot serialize message: {e}")))?;

        let mut buf = if path_exists(&path) {
            read_regular_bounded(&path, MAX_STORE_FILE_BYTES).map_err(StoreError::Io)?
        } else {
            String::new()
        };
        if !buf.is_empty() && !buf.ends_with('\n') {
            buf.push('\n');
        }
        buf.push_str(&line);
        buf.push('\n');

        if buf.len() > MAX_STORE_FILE_BYTES {
            return Err(StoreError::Io(format!(
                "refusing to write '{}': size ({} bytes) exceeds {} byte limit",
                path.display(),
                buf.len(),
                MAX_STORE_FILE_BYTES
            )));
        }
        write_atomic(&path, buf.as_bytes())
            .map_err(|e| StoreError::Io(format!("cannot write '{}': {e}", path.display())))?;

        self.touch_agent_unlocked(&from, &created_at)?;
        Ok(message)
    }

    /// Fetch inbox messages addressed to `agent` (or broadcast `*`).
    pub fn check_inbox(
        &self,
        agent: &str,
        unread_only: bool,
        thread_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<Message>, StoreError> {
        let agent = validate_agent_name(agent)?;
        let thread_filter = match thread_id {
            Some(t) => Some(validate_thread_id(t)?),
            None => None,
        };

        let messages = self.read_messages_unlocked()?;
        let mut filtered: Vec<Message> = messages
            .into_iter()
            .filter(|m| m.to == agent || m.to == "*")
            .filter(|m| !unread_only || !m.acked_by.iter().any(|a| a == &agent))
            .filter(|m| {
                thread_filter
                    .as_deref()
                    .is_none_or(|tid| m.thread_id == tid)
            })
            .collect();

        if let Some(max) = limit {
            if max == 0 {
                return Err(StoreError::InvalidInput(
                    "limit must be at least 1".to_string(),
                ));
            }
            if filtered.len() > max {
                let start = filtered.len() - max;
                filtered = filtered.split_off(start);
            }
        }

        Ok(filtered)
    }

    /// Fetch all messages belonging to `thread_id` in chronological order.
    pub fn get_thread(&self, thread_id: &str) -> Result<Vec<Message>, StoreError> {
        let tid = validate_thread_id(thread_id)?;
        let messages = self.read_messages_unlocked()?;
        Ok(messages
            .into_iter()
            .filter(|m| m.thread_id == tid)
            .collect())
    }

    /// Acknowledge a message by ID, atomically rewriting `messages.jsonl`.
    pub fn ack_message(&self, agent: &str, message_id: &str) -> Result<AckResult, StoreError> {
        let agent = validate_agent_name(agent)?;
        let message_id = validate_non_empty("message id", message_id)?;
        let now_str = format_utc_rfc3339(now_epoch_secs());

        let _lock = StoreLock::acquire(&self.root)?;
        let mut messages = self.read_messages_unlocked()?;

        let target = messages
            .iter_mut()
            .find(|m| m.id == message_id)
            .ok_or_else(|| StoreError::NotFound(format!("message '{message_id}' not found")))?;

        let already_acked = target.acked_by.iter().any(|a| a == &agent);
        if !already_acked {
            target.acked_by.push(agent.clone());
        }
        let updated = target.clone();

        if !already_acked {
            self.write_messages_atomic_unlocked(&messages)?;
        }
        self.touch_agent_unlocked(&agent, &now_str)?;

        Ok(AckResult {
            message: updated,
            already_acked,
        })
    }

    /// Reserve one or more paths using current wall-clock time.
    pub fn reserve_paths(
        &self,
        owner: &str,
        paths: &[String],
        ttl_secs: u64,
        exclusive: bool,
        reason: &str,
    ) -> Result<Vec<Lease>, StoreError> {
        self.reserve_paths_at(owner, paths, ttl_secs, exclusive, reason, now_epoch_secs())
    }

    /// Reserve one or more paths at deterministic epoch timestamp `now`.
    pub fn reserve_paths_at(
        &self,
        owner: &str,
        paths: &[String],
        ttl_secs: u64,
        exclusive: bool,
        reason: &str,
        now: u64,
    ) -> Result<Vec<Lease>, StoreError> {
        let _lock = StoreLock::acquire(&self.root)?;
        let mut leases = self.read_leases_unlocked()?;
        let original_len = leases.len();

        match apply_reserve(&mut leases, owner, paths, ttl_secs, exclusive, reason, now) {
            Ok(granted) => {
                self.write_leases_unlocked(&leases)?;
                self.touch_agent_unlocked(owner.trim(), &format_utc_rfc3339(now))?;
                Ok(granted)
            }
            Err(err) => {
                // Persist any expired-lease pruning even if an active conflict occurred.
                if leases.len() != original_len {
                    self.write_leases_unlocked(&leases)?;
                }
                Err(StoreError::Lease(err))
            }
        }
    }

    /// Release leases held by `owner` using current wall-clock time.
    pub fn release_paths(
        &self,
        owner: &str,
        paths: &[String],
        all: bool,
    ) -> Result<Vec<Lease>, StoreError> {
        self.release_paths_at(owner, paths, all, now_epoch_secs())
    }

    /// Release leases held by `owner` at deterministic epoch timestamp `now`.
    pub fn release_paths_at(
        &self,
        owner: &str,
        paths: &[String],
        all: bool,
        now: u64,
    ) -> Result<Vec<Lease>, StoreError> {
        let _lock = StoreLock::acquire(&self.root)?;
        let mut leases = self.read_leases_unlocked()?;
        let original_len = leases.len();
        let released = apply_release(&mut leases, owner, paths, all, now)?;

        if leases.len() != original_len {
            self.write_leases_unlocked(&leases)?;
        }
        self.touch_agent_unlocked(owner.trim(), &format_utc_rfc3339(now))?;
        Ok(released)
    }

    /// List active (non-expired) leases at current wall-clock time.
    pub fn list_leases(&self, owner_filter: Option<&str>) -> Result<LeaseList, StoreError> {
        self.list_leases_at(owner_filter, now_epoch_secs())
    }

    /// List active (non-expired) leases at deterministic epoch timestamp `now`.
    pub fn list_leases_at(
        &self,
        owner_filter: Option<&str>,
        now: u64,
    ) -> Result<LeaseList, StoreError> {
        let filter = match owner_filter {
            Some(o) => Some(validate_owner(o)?),
            None => None,
        };
        let mut leases = self.read_leases_unlocked()?;
        let expired = prune_expired(&mut leases, now);
        if let Some(owner) = filter {
            leases.retain(|l| l.owner == owner);
        }
        leases.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.owner.cmp(&b.owner)));
        Ok(LeaseList {
            leases,
            expired_unpruned: expired.len(),
        })
    }

    /// Prune expired leases from `leases.json` at current wall-clock time.
    pub fn gc_leases(&self) -> Result<GcReport, StoreError> {
        self.gc_leases_at(now_epoch_secs())
    }

    /// Prune expired leases from `leases.json` at deterministic epoch timestamp `now`.
    pub fn gc_leases_at(&self, now: u64) -> Result<GcReport, StoreError> {
        let _lock = StoreLock::acquire(&self.root)?;
        let mut leases = self.read_leases_unlocked()?;
        let pruned = prune_expired(&mut leases, now);
        if !pruned.is_empty() || self.leases_path().exists() {
            self.write_leases_unlocked(&leases)?;
        }
        Ok(GcReport {
            pruned_count: pruned.len(),
            active_count: leases.len(),
            pruned,
        })
    }

    /// Run read-only store diagnostics at current wall-clock time.
    pub fn doctor(&self) -> DoctorReport {
        self.doctor_at(now_epoch_secs())
    }

    /// Run read-only store diagnostics at deterministic epoch timestamp `now`.
    pub fn doctor_at(&self, now: u64) -> DoctorReport {
        let mut issues = Vec::new();
        let mut warnings = Vec::new();
        let initialized = self.root.exists();

        if initialized && !self.root.is_dir() {
            issues.push(format!(
                "store path '{}' exists but is not a directory",
                self.root.display()
            ));
        }

        let agent_count = match self.read_agents_unlocked() {
            Ok(a) => a.len(),
            Err(e) => {
                issues.push(format!("agents.json: {e}"));
                0
            }
        };

        let (message_count, thread_count) = match self.read_messages_unlocked() {
            Ok(msgs) => {
                let threads: HashSet<&str> = msgs.iter().map(|m| m.thread_id.as_str()).collect();
                (msgs.len(), threads.len())
            }
            Err(e) => {
                issues.push(format!("messages.jsonl: {e}"));
                (0, 0)
            }
        };

        let (active_leases, expired_leases) = match self.read_leases_unlocked() {
            Ok(mut leases) => {
                let expired = prune_expired(&mut leases, now);
                if !expired.is_empty() {
                    warnings.push(format!(
                        "{} expired lease(s) can be cleaned up with `agentpost gc`",
                        expired.len()
                    ));
                }
                (leases.len(), expired.len())
            }
            Err(e) => {
                issues.push(format!("leases.json: {e}"));
                (0, 0)
            }
        };

        let lock_path = self.lock_path();
        let stale_lock = if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            let now_sys = SystemTime::now();
            if let Ok(modified) = meta.modified()
                && is_lock_mtime_stale(modified, now_sys)
            {
                let detail = match now_sys.duration_since(modified) {
                    Ok(age) => format!("{}s old", age.as_secs()),
                    Err(future_err) => {
                        format!("{}s in the future", future_err.duration().as_secs())
                    }
                };
                warnings.push(format!(
                    "stale lock file detected at '{}' ({detail}); will auto-recover on next write",
                    lock_path.display()
                ));
                true
            } else {
                warnings.push(format!(
                    "active lock file present at '{}'",
                    lock_path.display()
                ));
                false
            }
        } else {
            false
        };

        if !initialized {
            warnings.push(format!(
                "store directory '{}' does not exist yet (will be created on first write)",
                self.root.display()
            ));
        }

        DoctorReport {
            ok: issues.is_empty(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            store_dir: self.root.to_string_lossy().into_owned(),
            initialized,
            agent_count,
            message_count,
            thread_count,
            active_leases,
            expired_leases,
            stale_lock,
            issues,
            warnings,
        }
    }

    fn read_agents_unlocked(&self) -> Result<Vec<AgentRecord>, StoreError> {
        let path = self.agents_path();
        if !path_exists(&path) {
            return Ok(Vec::new());
        }
        let content = read_regular_bounded(&path, MAX_STORE_FILE_BYTES).map_err(StoreError::Io)?;
        if content.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&content)
            .map_err(|e| StoreError::CorruptData(format!("cannot parse '{}': {e}", path.display())))
    }

    fn write_agents_unlocked(&self, agents: &[AgentRecord]) -> Result<(), StoreError> {
        let mut bytes = serde_json::to_vec_pretty(agents)
            .map_err(|e| StoreError::Io(format!("cannot serialize agents: {e}")))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_STORE_FILE_BYTES {
            return Err(StoreError::Io(format!(
                "refusing to write '{}': size ({} bytes) exceeds {} byte limit",
                self.agents_path().display(),
                bytes.len(),
                MAX_STORE_FILE_BYTES
            )));
        }
        write_atomic(&self.agents_path(), &bytes).map_err(|e| {
            StoreError::Io(format!(
                "cannot write '{}': {e}",
                self.agents_path().display()
            ))
        })
    }

    fn touch_agent_unlocked(&self, name: &str, timestamp: &str) -> Result<(), StoreError> {
        let path = self.agents_path();
        if !path_exists(&path) {
            return Ok(());
        }
        let mut agents = self.read_agents_unlocked()?;
        if let Some(agent) = agents.iter_mut().find(|a| a.name == name) {
            agent.last_seen = timestamp.to_string();
            self.write_agents_unlocked(&agents)?;
        }
        Ok(())
    }

    fn read_messages_unlocked(&self) -> Result<Vec<Message>, StoreError> {
        let path = self.messages_path();
        if !path_exists(&path) {
            return Ok(Vec::new());
        }
        let content = read_regular_bounded(&path, MAX_STORE_FILE_BYTES).map_err(StoreError::Io)?;
        let mut messages = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Message = serde_json::from_str(trimmed).map_err(|e| {
                StoreError::CorruptData(format!(
                    "invalid JSON at '{}' line {}: {e}",
                    path.display(),
                    idx + 1
                ))
            })?;
            messages.push(msg);
        }
        Ok(messages)
    }

    fn write_messages_atomic_unlocked(&self, messages: &[Message]) -> Result<(), StoreError> {
        let mut buf = String::new();
        for msg in messages {
            let line = serde_json::to_string(msg)
                .map_err(|e| StoreError::Io(format!("cannot serialize message: {e}")))?;
            buf.push_str(&line);
            buf.push('\n');
        }
        if buf.len() > MAX_STORE_FILE_BYTES {
            return Err(StoreError::Io(format!(
                "refusing to write '{}': size ({} bytes) exceeds {} byte limit",
                self.messages_path().display(),
                buf.len(),
                MAX_STORE_FILE_BYTES
            )));
        }
        write_atomic(&self.messages_path(), buf.as_bytes()).map_err(|e| {
            StoreError::Io(format!(
                "cannot write '{}': {e}",
                self.messages_path().display()
            ))
        })
    }

    fn read_leases_unlocked(&self) -> Result<Vec<Lease>, StoreError> {
        let path = self.leases_path();
        if !path_exists(&path) {
            return Ok(Vec::new());
        }
        let content = read_regular_bounded(&path, MAX_STORE_FILE_BYTES).map_err(StoreError::Io)?;
        if content.trim().is_empty() {
            return Ok(Vec::new());
        }
        serde_json::from_str(&content)
            .map_err(|e| StoreError::CorruptData(format!("cannot parse '{}': {e}", path.display())))
    }

    fn write_leases_unlocked(&self, leases: &[Lease]) -> Result<(), StoreError> {
        let mut bytes = serde_json::to_vec_pretty(leases)
            .map_err(|e| StoreError::Io(format!("cannot serialize leases: {e}")))?;
        bytes.push(b'\n');
        if bytes.len() > MAX_STORE_FILE_BYTES {
            return Err(StoreError::Io(format!(
                "refusing to write '{}': size ({} bytes) exceeds {} byte limit",
                self.leases_path().display(),
                bytes.len(),
                MAX_STORE_FILE_BYTES
            )));
        }
        write_atomic(&self.leases_path(), &bytes).map_err(|e| {
            StoreError::Io(format!(
                "cannot write '{}': {e}",
                self.leases_path().display()
            ))
        })
    }
}

fn path_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn validate_agent_name(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidInput(
            "agent name must not be empty".to_string(),
        ));
    }
    if trimmed == "*" {
        return Err(StoreError::InvalidInput(
            "agent name cannot be '*' (reserved for broadcast recipient)".to_string(),
        ));
    }
    if trimmed.len() > 128 {
        return Err(StoreError::InvalidInput(
            "agent name exceeds 128 characters".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "agent name must not contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_recipient(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    if trimmed == "*" {
        return Ok("*".to_string());
    }
    validate_agent_name(trimmed)
}

fn validate_thread_id(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidInput(
            "thread_id must not be empty".to_string(),
        ));
    }
    if trimmed.len() > 128 {
        return Err(StoreError::InvalidInput(
            "thread_id exceeds 128 characters".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(
            "thread_id must not contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_non_empty(field: &str, raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidInput(format!(
            "{field} must not be empty"
        )));
    }
    Ok(trimmed.to_string())
}

fn generate_id(prefix: &str, now: u64, payload: &str) -> String {
    let seq = MSG_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seed = format!(
        "{prefix}:{now}:{nanos}:{}:{seq}:{payload}",
        std::process::id()
    );
    format!("{prefix}-{}", short_sha256(seed.as_bytes(), 12))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempStoreDir {
        path: PathBuf,
    }

    impl TempStoreDir {
        fn new(label: &str) -> Self {
            let seq = MSG_ID_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let dir = std::env::temp_dir().join(format!(
                "agentpost-store-test-{label}-{}-{nanos}-{seq}",
                std::process::id()
            ));
            Self { path: dir }
        }

        fn store(&self) -> Store {
            Store::new(&self.path)
        }
    }

    impl Drop for TempStoreDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn register_and_update_agent_preserves_registered_at() {
        let tmp = TempStoreDir::new("agents");
        let store = tmp.store();

        let first = store
            .register_agent("worker-a", Some("coder"), Some("model-1"), Some("/work/a"))
            .unwrap();
        assert_eq!(first.name, "worker-a");
        assert_eq!(first.role, "coder");
        assert_eq!(first.model, "model-1");
        assert_eq!(first.cwd, "/work/a");

        let updated = store
            .register_agent("worker-a", Some("reviewer"), None, None)
            .unwrap();
        assert_eq!(updated.registered_at, first.registered_at);
        assert_eq!(updated.role, "reviewer");
        assert_eq!(updated.model, "model-1");
        assert_eq!(updated.cwd, "/work/a");

        let list = store.list_agents().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].role, "reviewer");
    }

    #[test]
    fn threaded_messages_inbox_broadcast_and_idempotent_ack() {
        let tmp = TempStoreDir::new("messages");
        let store = tmp.store();

        let m1 = store
            .send_message(
                "alice",
                "bob",
                "Plan review",
                "Please check crate layout.",
                Some("thr-design"),
                Importance::High,
            )
            .unwrap();
        assert_eq!(m1.thread_id, "thr-design");
        assert_eq!(m1.importance, Importance::High);

        let m2 = store
            .send_message(
                "bob",
                "alice",
                "Re: Plan review",
                "Looks clean.",
                Some("thr-design"),
                Importance::Normal,
            )
            .unwrap();

        let broadcast = store
            .send_message(
                "coordinator",
                "*",
                "Build green",
                "All checks passed.",
                None,
                Importance::Urgent,
            )
            .unwrap();

        // Bob sees direct message + broadcast.
        let bob_unread = store.check_inbox("bob", true, None, None).unwrap();
        assert_eq!(bob_unread.len(), 2);
        assert_eq!(bob_unread[0].id, m1.id);
        assert_eq!(bob_unread[1].id, broadcast.id);

        // Ack m1 once, then verify idempotency.
        let ack1 = store.ack_message("bob", &m1.id).unwrap();
        assert!(!ack1.already_acked);
        assert_eq!(ack1.message.acked_by, vec!["bob".to_string()]);

        let ack2 = store.ack_message("bob", &m1.id).unwrap();
        assert!(ack2.already_acked);
        assert_eq!(ack2.message.acked_by, vec!["bob".to_string()]);

        // Unread inbox now only has the broadcast.
        let bob_unread_after = store.check_inbox("bob", true, None, None).unwrap();
        assert_eq!(bob_unread_after.len(), 1);
        assert_eq!(bob_unread_after[0].id, broadcast.id);

        // Full thread preserves order [m1, m2].
        let thread = store.get_thread("thr-design").unwrap();
        assert_eq!(thread.len(), 2);
        assert_eq!(thread[0].id, m1.id);
        assert_eq!(thread[1].id, m2.id);
        assert_eq!(thread[0].acked_by, vec!["bob".to_string()]);
    }

    #[test]
    fn leases_persist_conflict_gc_and_doctor() {
        let tmp = TempStoreDir::new("leases");
        let store = tmp.store();
        let t0 = 1_700_000_000;

        let granted = store
            .reserve_paths_at(
                "alice",
                &["./src/".to_string()],
                100,
                true,
                "refactoring",
                t0,
            )
            .unwrap();
        assert_eq!(granted.len(), 1);
        assert_eq!(granted[0].path, "src");

        // Conflict on nested path while active.
        let err = store
            .reserve_paths_at(
                "bob",
                &["src/lib.rs".to_string()],
                100,
                true,
                "edit",
                t0 + 50,
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::Lease(LeaseError::Conflict(_))));

        // Doctor at t0 + 150 reports 1 expired lease and healthy store.
        let doc = store.doctor_at(t0 + 150);
        assert!(doc.ok);
        assert_eq!(doc.active_leases, 0);
        assert_eq!(doc.expired_leases, 1);

        // GC removes the expired lease cleanly.
        let gc = store.gc_leases_at(t0 + 150).unwrap();
        assert_eq!(gc.pruned_count, 1);
        assert_eq!(gc.active_count, 0);

        let doc_after = store.doctor_at(t0 + 150);
        assert!(doc_after.ok);
        assert_eq!(doc_after.expired_leases, 0);
    }

    #[test]
    fn doctor_flags_corrupt_store_files() {
        let tmp = TempStoreDir::new("corrupt");
        fs::create_dir_all(&tmp.path).unwrap();
        fs::write(tmp.path.join("agents.json"), "{ not valid json").unwrap();

        let store = tmp.store();
        let report = store.doctor();
        assert!(!report.ok);
        assert!(!report.issues.is_empty());
        assert!(report.issues[0].contains("agents.json"));
    }

    #[test]
    fn concurrent_sends_and_exclusive_reservations_remain_consistent() {
        let tmp = TempStoreDir::new("concurrent");
        let root = tmp.path.clone();

        let mut handles = Vec::new();
        for idx in 0..4u32 {
            let store = Store::new(&root);
            handles.push(thread::spawn(move || {
                let agent = format!("worker-{idx}");
                store
                    .register_agent(&agent, Some("coder"), Some("m"), Some("/work"))
                    .unwrap();
                for n in 0..5u32 {
                    store
                        .send_message(
                            &agent,
                            "*",
                            &format!("note-{idx}-{n}"),
                            "payload",
                            Some("thr-race"),
                            Importance::Normal,
                        )
                        .unwrap();
                }
                // All 4 workers compete for the exact same exclusive path; exactly 1 wins.
                store
                    .reserve_paths(
                        &agent,
                        &["src/shared_target.rs".to_string()],
                        300,
                        true,
                        "race",
                    )
                    .is_ok()
            }));
        }

        let winners: usize = handles
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum();
        assert_eq!(winners, 1, "exactly one worker must win exclusive lease");

        let store = Store::new(&root);
        assert_eq!(store.list_agents().unwrap().len(), 4);
        assert_eq!(store.get_thread("thr-race").unwrap().len(), 20);
        assert_eq!(store.list_leases(None).unwrap().leases.len(), 1);
        assert!(store.doctor().ok);
    }

    #[test]
    fn lock_staleness_checks_past_and_future_skew_boundaries() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        // Past boundaries (stale at >= 30s)
        assert!(!is_lock_mtime_stale(now - Duration::from_secs(29), now));
        assert!(is_lock_mtime_stale(now - Duration::from_secs(30), now));
        assert!(is_lock_mtime_stale(now - Duration::from_secs(120), now));

        // Future boundaries (stale at > 60s ahead)
        assert!(!is_lock_mtime_stale(now + Duration::from_secs(10), now));
        assert!(!is_lock_mtime_stale(now + Duration::from_secs(60), now));
        assert!(is_lock_mtime_stale(now + Duration::from_secs(61), now));
        assert!(is_lock_mtime_stale(now + Duration::from_secs(3600), now));
    }

    #[test]
    fn store_lock_drop_verifies_ownership_token_before_unlinking() {
        let tmp = TempStoreDir::new("lock-drop-token");
        let lock_path = tmp.path.join(".lock");

        let holder_a = StoreLock::acquire(&tmp.path).unwrap();
        let disk_token = fs::read_to_string(&lock_path).unwrap();
        assert_eq!(disk_token.trim(), holder_a.token);

        // Simulate successor taking over `.lock` after holder A was paused.
        let successor_token = "99999:123456789:42";
        fs::write(&lock_path, format!("{successor_token}\n")).unwrap();

        // Dropping holder A MUST NOT remove successor's lock file.
        drop(holder_a);
        assert!(
            lock_path.exists(),
            "holder A must not delete successor lock"
        );
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap().trim(),
            successor_token
        );
    }

    #[test]
    fn store_lock_recovers_past_and_future_stale_locks_via_atomic_rename() {
        let tmp = TempStoreDir::new("lock-stale-recover");
        fs::create_dir_all(&tmp.path).unwrap();
        let lock_path = tmp.path.join(".lock");

        // 1. Past stale lock (60s old)
        {
            let mut f = fs::File::create(&lock_path).unwrap();
            writeln!(f, "1111:1:1").unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(60))
                .unwrap();
        }
        let acquired = StoreLock::acquire(&tmp.path).unwrap();
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap().trim(),
            acquired.token
        );
        drop(acquired);
        assert!(!lock_path.exists());

        // 2. Future-mtime stale lock (120s ahead — clock jump deadlock protection)
        {
            let mut f = fs::File::create(&lock_path).unwrap();
            writeln!(f, "2222:2:2").unwrap();
            f.set_modified(SystemTime::now() + Duration::from_secs(120))
                .unwrap();
        }
        assert!(
            tmp.store().doctor().stale_lock,
            "doctor must flag future-mtime lock as stale"
        );
        let recovered = StoreLock::acquire(&tmp.path).unwrap();
        assert_eq!(
            fs::read_to_string(&lock_path).unwrap().trim(),
            recovered.token
        );
        drop(recovered);

        // Confirm no `.lock.stale.*` debris remains in store directory
        let leftovers: Vec<_> = fs::read_dir(&tmp.path)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".lock"))
            .collect();
        assert!(leftovers.is_empty(), "leftover lock files: {leftovers:?}");
    }

    #[test]
    fn concurrent_unlocked_readers_never_observe_partial_messages_jsonl() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let tmp = TempStoreDir::new("atomic-messages-read");
        let root = tmp.path.clone();
        let done = Arc::new(AtomicBool::new(false));
        let large_body = "x".repeat(12 * 1024);

        let reader_handles: Vec<_> = (0..3)
            .map(|_| {
                let store = Store::new(&root);
                let done_flag = Arc::clone(&done);
                thread::spawn(move || {
                    let mut reads = 0usize;
                    while !done_flag.load(Ordering::Relaxed) || reads < 10 {
                        let msgs = store.check_inbox("bob", false, None, None).unwrap();
                        let _ = store.get_thread("thr-atomic").unwrap();
                        assert!(
                            msgs.iter().all(|m| m.body.len() == 12 * 1024),
                            "reader observed corrupted or partial message body"
                        );
                        reads += 1;
                    }
                    reads
                })
            })
            .collect();

        let writer_store = Store::new(&root);
        for idx in 0..25u32 {
            let msg = writer_store
                .send_message(
                    "alice",
                    "bob",
                    &format!("bulk-{idx}"),
                    &large_body,
                    Some("thr-atomic"),
                    Importance::Normal,
                )
                .unwrap();
            if idx % 5 == 0 {
                writer_store.ack_message("bob", &msg.id).unwrap();
            }
        }
        done.store(true, Ordering::Relaxed);

        for h in reader_handles {
            let reads = h.join().unwrap();
            assert!(reads >= 10);
        }

        let final_msgs = writer_store.check_inbox("bob", false, None, None).unwrap();
        assert_eq!(final_msgs.len(), 25);
        assert!(writer_store.doctor().ok);
    }

    #[test]
    fn check_inbox_rejects_zero_limit() {
        let tmp = TempStoreDir::new("zero-limit");
        let store = tmp.store();
        let err = store.check_inbox("bob", false, None, Some(0)).unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));
    }
}
