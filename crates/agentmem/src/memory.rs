//! Local-first procedural memory store with SHA-256 + Jaccard deduplication,
//! BM25 + confidence + recency-decay ranked recall, soft-archival, stats, and export.

use agentkit_core::bm25::{Bm25Index, jaccard_similarity, tokenize};
use agentkit_core::fs::{read_regular_bounded, write_atomic};
use agentkit_core::time_hash::{format_utc_rfc3339, now_epoch_secs, short_sha256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Default relative path for the procedural memory store.
pub const DEFAULT_STORE_PATH: &str = ".agentmem/memories.jsonl";
/// Default Jaccard similarity threshold at or above which an active memory is flagged as a duplicate.
pub const DEFAULT_DEDUP_JACCARD_THRESHOLD: f64 = 0.78;
/// Default ordered token-bigram Jaccard similarity threshold required alongside unigram Jaccard.
pub const DEFAULT_DEDUP_BIGRAM_THRESHOLD: f64 = 0.70;
/// Default confidence score assigned when callers omit confidence.
pub const DEFAULT_CONFIDENCE: f64 = 0.85;
/// Default recency decay half-life in days.
pub const DEFAULT_HALF_LIFE_DAYS: f64 = 30.0;
/// Maximum store file size permitted when loading (64 MiB).
pub const MAX_STORE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum auto-generated summary length in Unicode scalar values.
const MAX_AUTO_SUMMARY_CHARS: usize = 120;
/// Default maximum wait time when acquiring the store mutation lock.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Default age threshold after which an abandoned lock file is considered stale and recovered.
pub const DEFAULT_LOCK_STALE_AFTER: Duration = Duration::from_secs(30);

static LOCK_SEQ: AtomicU64 = AtomicU64::new(0);

/// Semantic category for a procedural memory record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryKind {
    Learning,
    Decision,
    Pitfall,
    Pattern,
}

impl MemoryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            MemoryKind::Learning => "learning",
            MemoryKind::Decision => "decision",
            MemoryKind::Pitfall => "pitfall",
            MemoryKind::Pattern => "pattern",
        }
    }

    pub fn all() -> &'static [MemoryKind] {
        &[
            MemoryKind::Learning,
            MemoryKind::Decision,
            MemoryKind::Pitfall,
            MemoryKind::Pattern,
        ]
    }
}

impl fmt::Display for MemoryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MemoryKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "learning" => Ok(MemoryKind::Learning),
            "decision" => Ok(MemoryKind::Decision),
            "pitfall" => Ok(MemoryKind::Pitfall),
            "pattern" => Ok(MemoryKind::Pattern),
            other => Err(format!(
                "invalid memory kind '{other}' (expected learning, decision, pitfall, or pattern)"
            )),
        }
    }
}

/// A single persisted procedural memory entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Memory {
    pub id: String,
    pub kind: MemoryKind,
    pub content: String,
    pub summary: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub created_at: u64,
    pub created_iso: String,
    #[serde(default)]
    pub archived: bool,
    pub fingerprint: String,
}

/// Input parameters for storing a new memory.
#[derive(Debug, Clone)]
pub struct RememberInput {
    pub kind: MemoryKind,
    pub content: String,
    pub summary: Option<String>,
    pub tags: Vec<String>,
    pub confidence: f64,
    pub evidence: Option<String>,
    pub source: Option<String>,
    pub force: bool,
}

impl Default for RememberInput {
    fn default() -> Self {
        Self {
            kind: MemoryKind::Learning,
            content: String::new(),
            summary: None,
            tags: Vec::new(),
            confidence: DEFAULT_CONFIDENCE,
            evidence: None,
            source: None,
            force: false,
        }
    }
}

/// Why a candidate memory was classified as a duplicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateReason {
    ExactFingerprint,
    HighSimilarity,
}

impl fmt::Display for DuplicateReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DuplicateReason::ExactFingerprint => f.write_str("exact_fingerprint"),
            DuplicateReason::HighSimilarity => f.write_str("high_similarity"),
        }
    }
}

/// Result of attempting to store a memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RememberOutcome {
    Stored {
        memory: Memory,
        forced: bool,
    },
    Duplicate {
        reason: DuplicateReason,
        existing_id: String,
        existing_summary: String,
        similarity: f64,
    },
}

/// Filter and ranking options for memory recall.
#[derive(Debug, Clone)]
pub struct RecallOptions {
    pub kind: Option<MemoryKind>,
    pub tag: Option<String>,
    pub include_archived: bool,
    pub limit: usize,
    pub half_life_days: f64,
}

impl Default for RecallOptions {
    fn default() -> Self {
        Self {
            kind: None,
            tag: None,
            include_archived: false,
            limit: 10,
            half_life_days: DEFAULT_HALF_LIFE_DAYS,
        }
    }
}

/// A single ranked memory match returned by `recall`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallHit {
    pub memory: Memory,
    pub score: f64,
    pub bm25_score: f64,
    pub confidence_factor: f64,
    pub recency_factor: f64,
    pub age_days: f64,
    pub snippet: String,
}

/// Result of soft-archiving a memory by ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchiveOutcome {
    pub memory: Memory,
    pub already_archived: bool,
}

/// Tag frequency item in store statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagCount {
    pub tag: String,
    pub count: usize,
}

/// Aggregate statistics for a procedural memory store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryStats {
    pub store_path: String,
    pub total: usize,
    pub active: usize,
    pub archived: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub active_by_kind: BTreeMap<String, usize>,
    pub top_tags: Vec<TagCount>,
    pub avg_confidence: f64,
    pub oldest_iso: Option<String>,
    pub newest_iso: Option<String>,
}

/// Output format for memory export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Markdown,
    Json,
}

impl FromStr for ExportFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(ExportFormat::Markdown),
            "json" => Ok(ExportFormat::Json),
            other => Err(format!(
                "invalid export format '{other}' (expected markdown or json)"
            )),
        }
    }
}

/// Derive the sibling `.lock` file path for a store file.
pub fn lock_path_for(store_path: &Path) -> PathBuf {
    let mut os = store_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Ownership-verified advisory filesystem lock guard for serialized store mutations.
///
/// Uses `OpenOptions::create_new(true)` (`O_CREAT | O_EXCL`), recovers abandoned locks
/// via atomic rename (never blindly unlinking a live replacement lock), and verifies
/// its unique ownership token before unlinking on `Drop`.
#[derive(Debug)]
pub struct StoreLockGuard {
    path: PathBuf,
    token: String,
}

impl StoreLockGuard {
    /// Acquire the store lock using default timeout and staleness thresholds.
    pub fn acquire_for_store(store_path: &Path) -> Result<Self, String> {
        Self::acquire(
            lock_path_for(store_path),
            DEFAULT_LOCK_TIMEOUT,
            DEFAULT_LOCK_STALE_AFTER,
        )
    }

    /// Acquire a lock at `lock_path` with explicit timeout and stale-lock recovery threshold.
    pub fn acquire(
        lock_path: PathBuf,
        timeout: Duration,
        stale_after: Duration,
    ) -> Result<Self, String> {
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create parent directory for lock '{}': {e}",
                        lock_path.display()
                    )
                })?;
            }
        }

        let seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let token = format!(
            "pid={} seq={} ts={} ns={}\n",
            std::process::id(),
            seq,
            now_epoch_secs(),
            nanos
        );

        let deadline = Instant::now() + timeout;
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut file) => {
                    if let Err(e) = file.write_all(token.as_bytes()) {
                        let _ = fs::remove_file(&lock_path);
                        return Err(format!(
                            "failed to write ownership token to lock '{}': {e}",
                            lock_path.display()
                        ));
                    }
                    let _ = file.sync_all();
                    return Ok(Self {
                        path: lock_path,
                        token,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
                        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                            return Err(format!(
                                "refusing non-regular lock path '{}'",
                                lock_path.display()
                            ));
                        }
                        let now_sys = SystemTime::now();
                        let is_stale = meta.modified().ok().is_some_and(|mtime| {
                            match now_sys.duration_since(mtime) {
                                Ok(age) => age >= stale_after,
                                Err(skew) => skew.duration().as_secs() > 60,
                            }
                        });
                        if is_stale {
                            let stale_seq = LOCK_SEQ.fetch_add(1, Ordering::Relaxed);
                            let mut stale_os = lock_path.as_os_str().to_os_string();
                            stale_os.push(format!(".stale.{}.{}", std::process::id(), stale_seq));
                            let stale_path = PathBuf::from(stale_os);
                            // Atomic rename guarantees only one contender reclaims the stale lock.
                            if fs::rename(&lock_path, &stale_path).is_ok() {
                                let still_stale = fs::symlink_metadata(&stale_path)
                                    .and_then(|m| m.modified())
                                    .map(|m| match SystemTime::now().duration_since(m) {
                                        Ok(age) => age >= stale_after,
                                        Err(skew) => skew.duration().as_secs() > 60,
                                    })
                                    .unwrap_or(true);
                                if still_stale {
                                    let _ = fs::remove_file(&stale_path);
                                    continue;
                                }
                                let _ = fs::hard_link(&stale_path, &lock_path);
                                let _ = fs::remove_file(&stale_path);
                            }
                        }
                    }

                    if Instant::now() >= deadline {
                        return Err(format!(
                            "timed out waiting for memory store lock '{}'",
                            lock_path.display()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(e) => {
                    return Err(format!(
                        "failed to acquire memory store lock '{}': {e}",
                        lock_path.display()
                    ));
                }
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StoreLockGuard {
    fn drop(&mut self) {
        if let Ok(current) = read_regular_bounded(&self.path, 1024)
            && current == self.token
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// JSONL-backed procedural memory store.
#[derive(Debug, Clone)]
pub struct MemoryStore {
    path: PathBuf,
    memories: Vec<Memory>,
}

impl MemoryStore {
    /// Load an existing JSONL store from `path`, or initialize an empty in-memory store
    /// if the file does not exist yet. Rejects symlinks, directories, FIFOs, and oversized files.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let memories = read_store_records(&path)?;
        Ok(Self { path, memories })
    }

    fn reload_from_disk(&mut self) -> Result<(), String> {
        self.memories = read_store_records(&self.path)?;
        Ok(())
    }

    /// Return the store file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Borrow all stored memories (including archived).
    pub fn memories(&self) -> &[Memory] {
        &self.memories
    }

    /// Persist all memories atomically to the JSONL store path.
    pub fn save(&self) -> Result<(), String> {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to write non-regular store path '{}'",
                    self.path.display()
                ));
            }
        }
        let mut out = String::new();
        for mem in &self.memories {
            let line = serde_json::to_string(mem)
                .map_err(|e| format!("failed to serialize memory '{}': {e}", mem.id))?;
            out.push_str(&line);
            out.push('\n');
        }
        if out.len() > MAX_STORE_BYTES {
            return Err(format!(
                "refusing to write store '{}': serialized size ({} bytes) exceeds {} byte limit",
                self.path.display(),
                out.len(),
                MAX_STORE_BYTES
            ));
        }
        write_atomic(&self.path, out.as_bytes())
            .map_err(|e| format!("failed to write store '{}': {e}", self.path.display()))
    }

    /// Store a new procedural memory using the current UTC wall-clock timestamp.
    pub fn remember(&mut self, input: RememberInput) -> Result<RememberOutcome, String> {
        self.remember_at(input, now_epoch_secs())
    }

    /// Store a new procedural memory with an explicit Unix epoch timestamp (seconds).
    ///
    /// Checks exact normalized SHA-256 fingerprint AND Jaccard token similarity (`>= 0.78`)
    /// against active (`!archived`) memories. Unless `input.force` is `true`, duplicates are
    /// refused with the existing memory ID and no disk write occurs.
    pub fn remember_at(
        &mut self,
        input: RememberInput,
        created_at: u64,
    ) -> Result<RememberOutcome, String> {
        let content = input.content.trim().to_string();
        if content.is_empty() {
            return Err("memory content cannot be empty".to_string());
        }
        if !input.confidence.is_finite() || !(0.0..=1.0).contains(&input.confidence) {
            return Err(format!(
                "confidence must be a finite number in 0.0..=1.0 (got {})",
                input.confidence
            ));
        }

        let _lock = StoreLockGuard::acquire_for_store(&self.path)?;
        self.reload_from_disk()?;

        let fingerprint = compute_fingerprint(&content);

        if !input.force {
            if let Some(dup) = self.find_active_duplicate(
                input.kind,
                &content,
                &fingerprint,
                DEFAULT_DEDUP_JACCARD_THRESHOLD,
                DEFAULT_DEDUP_BIGRAM_THRESHOLD,
            ) {
                return Ok(dup);
            }
        }

        let summary = match input.summary.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => auto_summarize(&content, MAX_AUTO_SUMMARY_CHARS),
        };
        let tags = normalize_tags(&input.tags);
        let evidence = normalize_optional_text(input.evidence);
        let source = normalize_optional_text(input.source);
        let id = self.allocate_unique_id(&fingerprint, input.kind, created_at);
        let created_iso = format_utc_rfc3339(created_at);

        let memory = Memory {
            id,
            kind: input.kind,
            content,
            summary,
            tags,
            confidence: input.confidence,
            evidence,
            source,
            created_at,
            created_iso,
            archived: false,
            fingerprint,
        };

        self.memories.push(memory.clone());
        self.save()?;

        Ok(RememberOutcome::Stored {
            memory,
            forced: input.force,
        })
    }

    /// Soft-archive a memory by exact ID. Archived memories remain in the store and are
    /// excluded from default recall and duplicate detection.
    pub fn archive(&mut self, id: &str) -> Result<ArchiveOutcome, String> {
        let target = id.trim();
        if target.is_empty() {
            return Err("memory id cannot be empty".to_string());
        }
        let _lock = StoreLockGuard::acquire_for_store(&self.path)?;
        self.reload_from_disk()?;
        let Some(pos) = self.memories.iter().position(|m| m.id == target) else {
            return Err(format!("memory '{target}' not found"));
        };
        if self.memories[pos].archived {
            return Ok(ArchiveOutcome {
                memory: self.memories[pos].clone(),
                already_archived: true,
            });
        }
        self.memories[pos].archived = true;
        let updated = self.memories[pos].clone();
        self.save()?;
        Ok(ArchiveOutcome {
            memory: updated,
            already_archived: false,
        })
    }

    /// Ranked recall using the current UTC wall-clock timestamp.
    pub fn recall(&self, query: &str, opts: &RecallOptions) -> Result<Vec<RecallHit>, String> {
        self.recall_at(query, opts, now_epoch_secs())
    }

    /// Ranked recall at an explicit Unix epoch timestamp (`now_epoch`).
    ///
    /// Score formula:
    /// `bm25_score * (0.5 + 0.5 * confidence) * 0.5_f64.powf(age_days / half_life_days)`
    /// where `age_secs = now_epoch.saturating_sub(memory.created_at)` so future timestamps
    /// clamp safely to 0 age (`recency_factor == 1.0`).
    pub fn recall_at(
        &self,
        query: &str,
        opts: &RecallOptions,
        now_epoch: u64,
    ) -> Result<Vec<RecallHit>, String> {
        if !opts.half_life_days.is_finite() || opts.half_life_days <= 0.0 {
            return Err(format!(
                "half_life_days must be a finite positive number (got {})",
                opts.half_life_days
            ));
        }
        if opts.limit == 0 {
            return Ok(Vec::new());
        }

        let tag_filter = opts
            .tag
            .as_deref()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty());

        let candidates: Vec<&Memory> = self
            .memories
            .iter()
            .filter(|m| opts.include_archived || !m.archived)
            .filter(|m| opts.kind.is_none_or(|k| m.kind == k))
            .filter(|m| match &tag_filter {
                Some(tf) => m.tags.iter().any(|t| t.eq_ignore_ascii_case(tf)),
                None => true,
            })
            .collect();

        if candidates.is_empty() {
            return Ok(Vec::new());
        }

        let trimmed_query = query.trim();
        let mut hits: Vec<RecallHit> = if trimmed_query.is_empty() {
            candidates
                .iter()
                .map(|m| {
                    let (confidence_factor, recency_factor, age_days) =
                        scoring_factors(m, now_epoch, opts.half_life_days);
                    RecallHit {
                        memory: (*m).clone(),
                        score: confidence_factor * recency_factor,
                        bm25_score: 0.0,
                        confidence_factor,
                        recency_factor,
                        age_days,
                        snippet: m.summary.clone(),
                    }
                })
                .collect()
        } else {
            let mut index = Bm25Index::new();
            for mem in &candidates {
                index.add_document(&mem.id, build_searchable_text(mem));
            }
            let expanded_query = expand_compound_terms(trimmed_query);
            let bm25_hits = index.search(&expanded_query, candidates.len());
            bm25_hits
                .into_iter()
                .filter_map(|hit| {
                    let mem = candidates.get(hit.doc_index)?;
                    let (confidence_factor, recency_factor, age_days) =
                        scoring_factors(mem, now_epoch, opts.half_life_days);
                    let final_score = hit.score * confidence_factor * recency_factor;
                    Some(RecallHit {
                        memory: (*mem).clone(),
                        score: final_score,
                        bm25_score: hit.score,
                        confidence_factor,
                        recency_factor,
                        age_days,
                        snippet: hit.snippet,
                    })
                })
                .collect()
        };

        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| b.memory.created_at.cmp(&a.memory.created_at))
                .then_with(|| a.memory.id.cmp(&b.memory.id))
        });
        hits.truncate(opts.limit);
        Ok(hits)
    }

    /// Compute aggregate store statistics.
    pub fn stats(&self) -> MemoryStats {
        let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
        let mut active_by_kind: BTreeMap<String, usize> = BTreeMap::new();
        for kind in MemoryKind::all() {
            by_kind.insert(kind.as_str().to_string(), 0);
            active_by_kind.insert(kind.as_str().to_string(), 0);
        }

        let mut tag_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut active = 0usize;
        let mut archived = 0usize;
        let mut conf_sum = 0.0_f64;
        let mut oldest: Option<(u64, &str)> = None;
        let mut newest: Option<(u64, &str)> = None;

        for m in &self.memories {
            *by_kind.entry(m.kind.as_str().to_string()).or_insert(0) += 1;
            if m.archived {
                archived += 1;
            } else {
                active += 1;
                *active_by_kind
                    .entry(m.kind.as_str().to_string())
                    .or_insert(0) += 1;
                conf_sum += clamp_confidence(m.confidence);
                for tag in &m.tags {
                    *tag_counts.entry(tag.clone()).or_insert(0) += 1;
                }
            }
            if oldest.is_none_or(|(ts, _)| m.created_at < ts) {
                oldest = Some((m.created_at, m.created_iso.as_str()));
            }
            if newest.is_none_or(|(ts, _)| m.created_at > ts) {
                newest = Some((m.created_at, m.created_iso.as_str()));
            }
        }

        let mut top_tags: Vec<TagCount> = tag_counts
            .into_iter()
            .map(|(tag, count)| TagCount { tag, count })
            .collect();
        top_tags.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.tag.cmp(&b.tag)));
        top_tags.truncate(15);

        let avg_confidence = if active > 0 {
            conf_sum / active as f64
        } else {
            0.0
        };

        MemoryStats {
            store_path: self.path.display().to_string(),
            total: self.memories.len(),
            active,
            archived,
            by_kind,
            active_by_kind,
            top_tags,
            avg_confidence,
            oldest_iso: oldest.map(|(_, iso)| iso.to_string()),
            newest_iso: newest.map(|(_, iso)| iso.to_string()),
        }
    }

    /// Export memories in Markdown or JSON format.
    pub fn export(
        &self,
        format: ExportFormat,
        kind: Option<MemoryKind>,
        include_archived: bool,
    ) -> Result<String, String> {
        let mut filtered: Vec<&Memory> = self
            .memories
            .iter()
            .filter(|m| include_archived || !m.archived)
            .filter(|m| kind.is_none_or(|k| m.kind == k))
            .collect();
        filtered.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });

        match format {
            ExportFormat::Json => serde_json::to_string_pretty(&filtered)
                .map_err(|e| format!("failed to serialize export JSON: {e}")),
            ExportFormat::Markdown => Ok(render_markdown_export(&filtered)),
        }
    }

    fn find_active_duplicate(
        &self,
        kind: MemoryKind,
        content: &str,
        fingerprint: &str,
        jaccard_threshold: f64,
        bigram_threshold: f64,
    ) -> Option<RememberOutcome> {
        // Pass 1: exact normalized SHA-256 fingerprint match against active memories.
        for mem in self.memories.iter().filter(|m| !m.archived) {
            if mem.fingerprint == fingerprint {
                return Some(RememberOutcome::Duplicate {
                    reason: DuplicateReason::ExactFingerprint,
                    existing_id: mem.id.clone(),
                    existing_summary: mem.summary.clone(),
                    similarity: 1.0,
                });
            }
        }

        // Pass 2: high Jaccard token similarity scoped to the SAME MemoryKind,
        // additionally requiring ordered token-bigram similarity >= bigram_threshold
        // when both texts have >= 2 word tokens so word-order inversions ("Prefer X over Y"
        // vs "Prefer Y over X") and differing numeric/value tokens are not falsely refused.
        let candidate_has_tokens = !tokenize(content).is_empty();
        if !candidate_has_tokens {
            return None;
        }
        let candidate_words = word_tokens(content);

        let mut best_match: Option<(&Memory, f64)> = None;
        for mem in self
            .memories
            .iter()
            .filter(|m| !m.archived && m.kind == kind)
        {
            if tokenize(&mem.content).is_empty() {
                continue;
            }
            let sim = jaccard_similarity(&mem.content, content);
            if sim < jaccard_threshold {
                continue;
            }
            let existing_words = word_tokens(&mem.content);
            if candidate_words.len() >= 2 && existing_words.len() >= 2 {
                let bigram_sim = bigram_jaccard(&existing_words, &candidate_words);
                if bigram_sim < bigram_threshold {
                    continue;
                }
            }
            if best_match.is_none_or(|(_, best_sim)| sim > best_sim) {
                best_match = Some((mem, sim));
            }
        }

        best_match.map(|(mem, similarity)| RememberOutcome::Duplicate {
            reason: DuplicateReason::HighSimilarity,
            existing_id: mem.id.clone(),
            existing_summary: mem.summary.clone(),
            similarity,
        })
    }

    fn allocate_unique_id(&self, fingerprint: &str, kind: MemoryKind, created_at: u64) -> String {
        let existing: HashSet<&str> = self.memories.iter().map(|m| m.id.as_str()).collect();
        for nonce in 0u64..10_000 {
            let seed = format!("{}:{}:{}:{nonce}", kind.as_str(), fingerprint, created_at);
            let candidate = format!("mem-{}", short_sha256(seed.as_bytes(), 12));
            if !existing.contains(candidate.as_str()) {
                return candidate;
            }
        }
        format!("mem-{created_at}-{}", self.memories.len())
    }
}

/// Compute a normalized SHA-256 fingerprint of memory content (whitespace-collapsed, lowercase).
pub fn compute_fingerprint(content: &str) -> String {
    let normalized = content
        .split_whitespace()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    short_sha256(normalized.as_bytes(), 64)
}

/// Compute ordered token-bigram Jaccard similarity between two texts.
/// Preserves single-character alphanumeric tokens (e.g., `x`, `y`, `0`, `2`) so short
/// variables and exit codes contribute to bigram order sensitivity.
pub fn token_bigram_similarity(a: &str, b: &str) -> f64 {
    let ta = word_tokens(a);
    let tb = word_tokens(b);
    bigram_jaccard(&ta, &tb)
}

fn word_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '-' {
            for lc in ch.to_lowercase() {
                cur.push(lc);
            }
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn bigram_jaccard(a: &[String], b: &[String]) -> f64 {
    if a.len() < 2 || b.len() < 2 {
        return 0.0;
    }
    let ba: HashSet<(&str, &str)> = a
        .windows(2)
        .map(|w| (w[0].as_str(), w[1].as_str()))
        .collect();
    let bb: HashSet<(&str, &str)> = b
        .windows(2)
        .map(|w| (w[0].as_str(), w[1].as_str()))
        .collect();
    let inter = ba.intersection(&bb).count() as f64;
    let union = ba.union(&bb).count() as f64;
    if union == 0.0 { 0.0 } else { inter / union }
}

fn read_store_records(path: &Path) -> Result<Vec<Memory>, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!("cannot inspect store '{}': {e}", path.display()));
        }
    }

    let raw = read_regular_bounded(path, MAX_STORE_BYTES)?;
    let mut memories = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mem: Memory = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "corrupt JSONL entry at '{}' line {}: {e}",
                path.display(),
                idx + 1
            )
        })?;
        memories.push(mem);
    }
    Ok(memories)
}

/// Compute `(confidence_factor, recency_factor, age_days)` for ranked recall.
pub fn scoring_factors(memory: &Memory, now_epoch: u64, half_life_days: f64) -> (f64, f64, f64) {
    let confidence = clamp_confidence(memory.confidence);
    let confidence_factor = 0.5 + 0.5 * confidence;
    let age_secs = now_epoch.saturating_sub(memory.created_at);
    let age_days = age_secs as f64 / 86_400.0;
    let recency_factor = 0.5_f64.powf(age_days / half_life_days).clamp(0.0, 1.0);
    (confidence_factor, recency_factor, age_days)
}

fn clamp_confidence(raw: f64) -> f64 {
    if raw.is_finite() {
        raw.clamp(0.0, 1.0)
    } else {
        0.5
    }
}

fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in tags {
        let norm = raw.trim().to_ascii_lowercase();
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

fn normalize_optional_text(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn auto_summarize(content: &str, max_chars: usize) -> String {
    let first_line = content
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    let char_count = first_line.chars().count();
    if char_count <= max_chars {
        first_line
    } else {
        let keep = max_chars.saturating_sub(3);
        let prefix: String = first_line.chars().take(keep).collect();
        format!("{}...", prefix.trim_end())
    }
}

fn build_searchable_text(mem: &Memory) -> String {
    let mut parts = vec![
        mem.summary.clone(),
        mem.content.clone(),
        mem.kind.as_str().to_string(),
    ];
    if !mem.tags.is_empty() {
        parts.push(mem.tags.join(" "));
    }
    if let Some(ev) = &mem.evidence {
        parts.push(ev.clone());
    }
    if let Some(src) = &mem.source {
        parts.push(src.clone());
    }
    expand_compound_terms(&parts.join("\n"))
}

/// Preserve original hyphen/underscore tokens while also emitting space-separated subterms
/// so kebab-case and snake_case identifiers match natural-language BM25 queries.
pub(crate) fn expand_compound_terms(text: &str) -> String {
    let mut expanded = String::with_capacity(text.len() + 32);
    expanded.push_str(text);
    for token in text.split_whitespace() {
        if token.contains('-') || token.contains('_') {
            expanded.push(' ');
            for ch in token.chars() {
                if ch == '-' || ch == '_' {
                    expanded.push(' ');
                } else {
                    expanded.push(ch);
                }
            }
        }
    }
    expanded
}

fn render_markdown_export(memories: &[&Memory]) -> String {
    let mut out = String::new();
    out.push_str("# Procedural Memory Export\n\n");
    if memories.is_empty() {
        out.push_str("_No memories matched the export filter._\n");
        return out;
    }

    for kind in MemoryKind::all() {
        let group: Vec<&&Memory> = memories.iter().filter(|m| m.kind == *kind).collect();
        if group.is_empty() {
            continue;
        }
        let heading = match kind {
            MemoryKind::Learning => "Learnings",
            MemoryKind::Decision => "Decisions",
            MemoryKind::Pitfall => "Pitfalls",
            MemoryKind::Pattern => "Patterns",
        };
        out.push_str(&format!("## {heading} ({})\n\n", group.len()));
        for mem in group {
            let archived_badge = if mem.archived { " [ARCHIVED]" } else { "" };
            out.push_str(&format!("### {}{archived_badge}\n\n", mem.summary));
            out.push_str(&format!(
                "- **ID:** `{}`\n- **Kind:** `{}`\n- **Confidence:** {:.2}\n- **Created:** {}\n",
                mem.id, mem.kind, mem.confidence, mem.created_iso
            ));
            if !mem.tags.is_empty() {
                let tag_list = mem
                    .tags
                    .iter()
                    .map(|t| format!("`{t}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("- **Tags:** {tag_list}\n"));
            }
            if let Some(ev) = &mem.evidence {
                out.push_str(&format!("- **Evidence:** {ev}\n"));
            }
            if let Some(src) = &mem.source {
                out.push_str(&format!("- **Source:** {src}\n"));
            }
            out.push('\n');
            out.push_str(&mem.content);
            out.push_str("\n\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_store_path(label: &str) -> PathBuf {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentmem-unit-{}-{}-{seq}",
            label,
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir.join("memories.jsonl")
    }

    #[test]
    fn dedup_rejects_exact_fingerprint_and_high_jaccard_unless_forced() {
        let path = temp_store_path("dedup");
        let mut store = MemoryStore::load(&path).unwrap();

        let first = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pitfall,
                    content: "Always run cargo clippy with deny warnings before merging changes"
                        .to_string(),
                    tags: vec!["rust".to_string(), "ci".to_string()],
                    confidence: 0.9,
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap();
        let first_id = match first {
            RememberOutcome::Stored { memory, forced } => {
                assert!(!forced);
                memory.id
            }
            other => panic!("expected Stored, got {other:?}"),
        };

        // Exact normalized match (different spacing + casing)
        let exact_dup = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pitfall,
                    content:
                        "  ALWAYS   run cargo clippy with deny warnings before merging changes "
                            .to_string(),
                    ..Default::default()
                },
                1_700_000_010,
            )
            .unwrap();
        match exact_dup {
            RememberOutcome::Duplicate {
                reason,
                existing_id,
                similarity,
                ..
            } => {
                assert_eq!(reason, DuplicateReason::ExactFingerprint);
                assert_eq!(existing_id, first_id);
                assert!((similarity - 1.0).abs() < 1e-9);
            }
            other => panic!("expected exact Duplicate, got {other:?}"),
        }

        // High Jaccard similarity (>= 0.78): 9 of 10 unique tokens overlap -> 9/11 = 0.818
        let near_dup = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pitfall,
                    content: "Always run cargo clippy with deny warnings before merging pull"
                        .to_string(),
                    ..Default::default()
                },
                1_700_000_020,
            )
            .unwrap();
        match near_dup {
            RememberOutcome::Duplicate {
                reason,
                existing_id,
                similarity,
                ..
            } => {
                assert_eq!(reason, DuplicateReason::HighSimilarity);
                assert_eq!(existing_id, first_id);
                assert!(similarity >= DEFAULT_DEDUP_JACCARD_THRESHOLD);
            }
            other => panic!("expected high-similarity Duplicate, got {other:?}"),
        }

        // Store still has only 1 entry
        assert_eq!(store.memories().len(), 1);

        // --force bypasses deduplication and allocates a distinct ID
        let forced = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pitfall,
                    content: "Always run cargo clippy with deny warnings before merging changes"
                        .to_string(),
                    force: true,
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap();
        match forced {
            RememberOutcome::Stored { memory, forced } => {
                assert!(forced);
                assert_ne!(memory.id, first_id);
            }
            other => panic!("expected forced Stored, got {other:?}"),
        }
        assert_eq!(store.memories().len(), 2);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn ranked_recall_combines_bm25_confidence_recency_and_clamps_future_timestamps() {
        let path = temp_store_path("ranking");
        let mut store = MemoryStore::load(&path).unwrap();
        let now = 1_750_000_000u64;
        let ninety_days = 90 * 86_400u64;

        // Old + low confidence
        store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Learning,
                    content: "Use atomic rename when writing sqlite wal checkpoint metadata"
                        .to_string(),
                    confidence: 0.2,
                    ..Default::default()
                },
                now - ninety_days,
            )
            .unwrap();

        // Fresh + high confidence (same keywords, distinct wording so not deduped)
        let fresh_id = match store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pattern,
                    content: "Atomic rename prevents corrupt checkpoint metadata on sqlite crashes"
                        .to_string(),
                    confidence: 0.95,
                    ..Default::default()
                },
                now - 3600,
            )
            .unwrap()
        {
            RememberOutcome::Stored { memory, .. } => memory.id,
            other => panic!("unexpected {other:?}"),
        };

        // Future timestamp (clock skew +10 days into the future)
        let future_id = match store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Decision,
                    content: "Prefer monotonic clock saturation for future timestamp safety"
                        .to_string(),
                    confidence: 1.0,
                    ..Default::default()
                },
                now + 10 * 86_400,
            )
            .unwrap()
        {
            RememberOutcome::Stored { memory, .. } => memory.id,
            other => panic!("unexpected {other:?}"),
        };

        let hits = store
            .recall_at(
                "atomic rename sqlite checkpoint metadata",
                &RecallOptions::default(),
                now,
            )
            .unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].memory.id, fresh_id);
        assert!(hits[0].score > hits[1].score);
        assert!(hits[0].recency_factor > hits[1].recency_factor);
        assert!(hits[0].confidence_factor > hits[1].confidence_factor);

        // Verify future timestamp clamps age to 0 and recency_factor to exactly 1.0 (never NaN or >1.0)
        let future_hits = store
            .recall_at(
                "monotonic clock saturation timestamp",
                &RecallOptions::default(),
                now,
            )
            .unwrap();
        assert_eq!(future_hits.len(), 1);
        assert_eq!(future_hits[0].memory.id, future_id);
        assert_eq!(future_hits[0].age_days, 0.0);
        assert_eq!(future_hits[0].recency_factor, 1.0);
        assert!(future_hits[0].score.is_finite());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn validates_inputs_and_matches_compound_identifiers() {
        let path = temp_store_path("validate");
        let mut store = MemoryStore::load(&path).unwrap();

        assert!(store.remember(RememberInput::default()).is_err());
        assert!(
            store
                .remember(RememberInput {
                    content: "valid content".to_string(),
                    confidence: f64::NAN,
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            store
                .remember(RememberInput {
                    content: "valid content".to_string(),
                    confidence: 1.5,
                    ..Default::default()
                })
                .is_err()
        );

        store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pattern,
                    content: "Call write_atomic for crash-safe jsonl persistence".to_string(),
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap();

        let hits = store
            .recall_at(
                "atomic persistence",
                &RecallOptions::default(),
                1_700_000_000,
            )
            .unwrap();
        assert_eq!(hits.len(), 1);

        // Multi-byte Unicode summary truncation never panics on UTF-8 char boundaries
        let long_unicode = "🚀".repeat(140);
        let stored = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Learning,
                    content: long_unicode,
                    ..Default::default()
                },
                1_700_000_050,
            )
            .unwrap();
        match stored {
            RememberOutcome::Stored { memory, .. } => {
                assert!(memory.summary.chars().count() <= MAX_AUTO_SUMMARY_CHARS);
                assert!(memory.summary.ends_with("..."));
            }
            other => panic!("expected Stored, got {other:?}"),
        }

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn soft_archive_preserves_record_and_excludes_from_default_recall_and_dedup() {
        let path = temp_store_path("archive");
        let mut store = MemoryStore::load(&path).unwrap();

        let id = match store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Decision,
                    content: "Use workspace offline flag for hermetic cargo verification"
                        .to_string(),
                    tags: vec!["cargo".to_string()],
                    confidence: 0.9,
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap()
        {
            RememberOutcome::Stored { memory, .. } => memory.id,
            other => panic!("unexpected {other:?}"),
        };

        let arc = store.archive(&id).unwrap();
        assert!(!arc.already_archived);
        assert!(arc.memory.archived);

        // Idempotent second archive
        let arc2 = store.archive(&id).unwrap();
        assert!(arc2.already_archived);

        // Reload from disk: record still exists (soft-delete, never hard-delete)
        let mut reloaded = MemoryStore::load(&path).unwrap();
        assert_eq!(reloaded.memories().len(), 1);
        assert!(reloaded.memories()[0].archived);

        // Excluded from default recall
        let active_hits = reloaded
            .recall_at(
                "hermetic cargo offline",
                &RecallOptions::default(),
                1_700_000_100,
            )
            .unwrap();
        assert!(active_hits.is_empty());

        // Included when include_archived = true
        let all_hits = reloaded
            .recall_at(
                "hermetic cargo offline",
                &RecallOptions {
                    include_archived: true,
                    ..Default::default()
                },
                1_700_000_100,
            )
            .unwrap();
        assert_eq!(all_hits.len(), 1);
        assert_eq!(all_hits[0].memory.id, id);

        // Archiving allows re-remembering the same content as a fresh active memory
        let re_stored = reloaded
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Decision,
                    content: "Use workspace offline flag for hermetic cargo verification"
                        .to_string(),
                    ..Default::default()
                },
                1_700_000_200,
            )
            .unwrap();
        assert!(matches!(re_stored, RememberOutcome::Stored { .. }));
        assert_eq!(reloaded.memories().len(), 2);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn stats_and_exports_work_cleanly() {
        let path = temp_store_path("stats");
        let mut store = MemoryStore::load(&path).unwrap();
        store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Learning,
                    content: "Keep unit tests deterministic with injected timestamps".to_string(),
                    tags: vec![
                        "testing".to_string(),
                        "Rust".to_string(),
                        "rust".to_string(),
                    ],
                    confidence: 0.8,
                    evidence: Some("cargo test output".to_string()),
                    source: Some("ci-run".to_string()),
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap();

        let stats = store.stats();
        assert_eq!(stats.total, 1);
        assert_eq!(stats.active, 1);
        assert_eq!(stats.archived, 0);
        assert!((stats.avg_confidence - 0.8).abs() < 1e-9);
        assert_eq!(stats.top_tags.len(), 2);

        let md = store.export(ExportFormat::Markdown, None, false).unwrap();
        assert!(md.contains("# Procedural Memory Export"));
        assert!(md.contains("## Learnings (1)"));
        assert!(md.contains("cargo test output"));

        let js = store.export(ExportFormat::Json, None, false).unwrap();
        let parsed: Vec<Memory> = serde_json::from_str(&js).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].tags, vec!["testing", "rust"]);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn dedup_avoids_false_refusals_for_word_order_digits_and_different_kinds() {
        let path = temp_store_path("dedup-no-false-refusal");
        let mut store = MemoryStore::load(&path).unwrap();

        // 1. Reversed word order: "Prefer X over Y" vs "Prefer Y over X"
        let r1 = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Decision,
                    content: "Prefer X over Y".to_string(),
                    ..Default::default()
                },
                1_700_000_000,
            )
            .unwrap();
        assert!(matches!(r1, RememberOutcome::Stored { .. }));

        let r2 = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Decision,
                    content: "Prefer Y over X".to_string(),
                    ..Default::default()
                },
                1_700_000_001,
            )
            .unwrap();
        assert!(
            matches!(r2, RememberOutcome::Stored { .. }),
            "word-order inversion must not be refused as duplicate: {r2:?}"
        );

        // 2. Single-digit numeric distinction: "Use exit code 0" vs "Use exit code 2"
        let e1 = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pattern,
                    content: "Use exit code 0".to_string(),
                    ..Default::default()
                },
                1_700_000_002,
            )
            .unwrap();
        assert!(matches!(e1, RememberOutcome::Stored { .. }));

        let e2 = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pattern,
                    content: "Use exit code 2".to_string(),
                    ..Default::default()
                },
                1_700_000_003,
            )
            .unwrap();
        assert!(
            matches!(e2, RememberOutcome::Stored { .. }),
            "distinct exit code digits must not be refused as duplicate: {e2:?}"
        );

        // 3. Longer numeric difference (high unigram overlap, low bigram overlap around digit)
        let l1 = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pattern,
                    content: "Always return exit code 0 when verification succeeds cleanly"
                        .to_string(),
                    ..Default::default()
                },
                1_700_000_004,
            )
            .unwrap();
        assert!(matches!(l1, RememberOutcome::Stored { .. }));

        let l2 = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pattern,
                    content: "Always return exit code 2 when verification succeeds cleanly"
                        .to_string(),
                    ..Default::default()
                },
                1_700_000_005,
            )
            .unwrap();
        assert!(
            matches!(l2, RememberOutcome::Stored { .. }),
            "numeric change breaking bigrams must not be refused: {l2:?}"
        );

        // 4. High-Jaccard near-duplicate with DIFFERENT MemoryKind must NOT be refused
        let k1 = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Pitfall,
                    content: "Always run cargo clippy with deny warnings before merging changes"
                        .to_string(),
                    ..Default::default()
                },
                1_700_000_006,
            )
            .unwrap();
        assert!(matches!(k1, RememberOutcome::Stored { .. }));

        let k2 = store
            .remember_at(
                RememberInput {
                    kind: MemoryKind::Decision,
                    content: "Always run cargo clippy with deny warnings before merging pull"
                        .to_string(),
                    ..Default::default()
                },
                1_700_000_007,
            )
            .unwrap();
        assert!(
            matches!(k2, RememberOutcome::Stored { .. }),
            "different MemoryKind must not trigger fuzzy Jaccard refusal: {k2:?}"
        );

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn store_lock_guard_recovers_stale_lock_verifies_drop_and_serializes_concurrent_writes() {
        let path = temp_store_path("lock-guard");
        let lock_path = lock_path_for(&path);

        // 1. Stale lock recovery + verified Drop does not remove a replacement holder's lock
        let guard_old = StoreLockGuard::acquire(
            lock_path.clone(),
            Duration::from_millis(200),
            Duration::from_secs(60),
        )
        .unwrap();
        assert!(lock_path.exists());

        // Acquire with stale_after = ZERO -> atomically renames old lock and creates a new one
        let guard_new = StoreLockGuard::acquire(
            lock_path.clone(),
            Duration::from_millis(500),
            Duration::ZERO,
        )
        .unwrap();
        let new_token = fs::read_to_string(&lock_path).unwrap();

        // Dropping old guard MUST NOT delete guard_new's lock file
        drop(guard_old);
        assert!(
            lock_path.exists(),
            "old guard drop must not unlink replacement holder's lock"
        );
        assert_eq!(fs::read_to_string(&lock_path).unwrap(), new_token);

        // Dropping active guard removes lock file cleanly
        drop(guard_new);
        assert!(!lock_path.exists());

        // 2. Concurrent multi-threaded writes preserve every unique record without lost updates
        let mut handles = Vec::new();
        for idx in 0..8usize {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                let mut s = MemoryStore::load(&p).unwrap();
                let outcome = s
                    .remember_at(
                        RememberInput {
                            kind: MemoryKind::Learning,
                            content: format!(
                                "Concurrent worker {idx} observed isolated transaction token alpha_{idx}"
                            ),
                            ..Default::default()
                        },
                        1_700_001_000 + idx as u64,
                    )
                    .unwrap();
                assert!(matches!(outcome, RememberOutcome::Stored { .. }));
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let final_store = MemoryStore::load(&path).unwrap();
        assert_eq!(final_store.memories().len(), 8);
        assert!(!lock_path.exists());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
