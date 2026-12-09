//! Multi-provider local usage telemetry scanner, parser, and aggregator.
//!
//! Supports Claude Code (`message.usage`), Codex CLI (`token_count` / `usage`),
//! Gemini CLI / Antigravity (`usageMetadata` / `tokens`), Cursor, Copilot, and
//! generic `{usage: {...}}` JSON/JSONL session logs.

use crate::pricing::{CostBreakdown, PricingTable, TokenCounts, infer_provider_from_model};
use agentkit_core::agents::AgentKind;
use agentkit_core::fs::{home_dir, read_regular_bounded, resolve_home_contained_root};
use agentkit_core::time_hash::{format_utc_rfc3339, now_epoch_secs};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const MAX_SCAN_DEPTH: usize = 12;
const MAX_SCAN_FILES: usize = 10_000;
const MAX_SCAN_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_JSON_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_JSONL_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_JSONL_LINE_BYTES: usize = 16 * 1024 * 1024;
const SKIP_SCAN_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
];
const ANTIGRAVITY_SKIP_DIRS: &[&str] = &[
    "chunks",
    "scratch",
    "steps",
    "tasks",
    "messages",
    "subagents",
    "swarm",
    ".user_uploaded",
];

/// Dimension along which usage records are grouped in reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupBy {
    Provider,
    Model,
    Day,
    Project,
    Session,
}

impl GroupBy {
    pub fn as_str(&self) -> &'static str {
        match self {
            GroupBy::Provider => "provider",
            GroupBy::Model => "model",
            GroupBy::Day => "day",
            GroupBy::Project => "project",
            GroupBy::Session => "session",
        }
    }
}

/// A root directory to scan with an optional default provider tag.
#[derive(Debug, Clone)]
pub struct ScanRoot {
    pub path: PathBuf,
    pub default_provider: Option<String>,
}

/// Configuration for scanning local session logs.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub roots: Vec<ScanRoot>,
    pub since_epoch_secs: Option<u64>,
    pub until_epoch_secs: Option<u64>,
}

impl ScanOptions {
    /// Scan all standard local session directories across all known AI coding agents.
    pub fn for_default_home(home: &Path) -> Self {
        let mut roots = Vec::new();
        for kind in AgentKind::all() {
            for dir in kind.default_session_dirs(home) {
                roots.push(ScanRoot {
                    path: dir,
                    default_provider: Some(kind.as_str().to_string()),
                });
            }
        }
        Self {
            roots,
            since_epoch_secs: None,
            until_epoch_secs: None,
        }
    }

    /// Scan a single custom directory tree (e.g. `--root <dir>`).
    pub fn for_root(path: PathBuf) -> Self {
        Self {
            roots: vec![ScanRoot {
                path,
                default_provider: None,
            }],
            since_epoch_secs: None,
            until_epoch_secs: None,
        }
    }

    pub fn with_since(mut self, since_epoch_secs: Option<u64>) -> Self {
        self.since_epoch_secs = since_epoch_secs;
        self
    }
}

/// A single extracted and priced token usage event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRecord {
    pub provider: String,
    pub model: String,
    pub canonical_model: String,
    pub project: String,
    pub session_id: String,
    pub timestamp_secs: u64,
    pub timestamp_rfc3339: String,
    pub day: String,
    pub tokens: TokenCounts,
    pub cost: CostBreakdown,
    pub source_file: String,
}

/// Output of scanning one or more telemetry roots.
#[derive(Debug, Clone)]
pub struct ScanOutput {
    pub records: Vec<UsageRecord>,
    pub files_scanned: usize,
    pub parse_errors: usize,
}

/// Aggregated metrics for a group key or report total.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateBucket {
    pub key: String,
    pub record_count: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub total_tokens: u64,
    /// Safe cache hit ratio in `[0.0, 1.0]`. Guaranteed `0.0` (never `NaN`) when denominator is 0.
    pub cache_hit_ratio: f64,
    pub input_usd: f64,
    pub output_usd: f64,
    pub cache_read_usd: f64,
    pub cache_write_usd: f64,
    pub total_usd: f64,
    pub has_estimated_pricing: bool,
}

impl AggregateBucket {
    pub fn empty(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            record_count: 0,
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            total_tokens: 0,
            cache_hit_ratio: 0.0,
            input_usd: 0.0,
            output_usd: 0.0,
            cache_read_usd: 0.0,
            cache_write_usd: 0.0,
            total_usd: 0.0,
            has_estimated_pricing: false,
        }
    }

    pub fn accumulate(&mut self, rec: &UsageRecord) {
        self.record_count = self.record_count.saturating_add(1);
        self.input_tokens = self.input_tokens.saturating_add(rec.tokens.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(rec.tokens.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(rec.tokens.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(rec.tokens.cache_write_tokens);
        self.total_tokens = self
            .input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens);

        let counts = TokenCounts {
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cache_read_tokens: self.cache_read_tokens,
            cache_write_tokens: self.cache_write_tokens,
        };
        self.cache_hit_ratio = counts.cache_hit_ratio();

        self.input_usd += rec.cost.input_usd;
        self.output_usd += rec.cost.output_usd;
        self.cache_read_usd += rec.cost.cache_read_usd;
        self.cache_write_usd += rec.cost.cache_write_usd;
        self.total_usd += rec.cost.total_usd;
        self.has_estimated_pricing |= rec.cost.pricing_estimated;
    }
}

/// Complete structured usage report returned by `agentmeter report`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageReport {
    pub generated_at: String,
    pub days: Option<u32>,
    pub group_by: GroupBy,
    pub files_scanned: usize,
    pub records_matched: usize,
    pub parse_errors: usize,
    pub totals: AggregateBucket,
    pub buckets: Vec<AggregateBucket>,
}

/// Real-time daily and session spend snapshot used by the spend circuit-breaker hook.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendSnapshot {
    pub today_utc: String,
    pub daily_spend_usd: f64,
    pub daily_tokens: TokenCounts,
    pub daily_records: u64,
    pub session_id: Option<String>,
    pub session_spend_usd: f64,
    pub session_tokens: TokenCounts,
    pub session_records: u64,
    pub files_scanned: usize,
    pub parse_errors: usize,
}

/// Scan all configured roots and extract priced `UsageRecord`s.
pub fn scan_usage(opts: &ScanOptions, pricing: &PricingTable) -> ScanOutput {
    let home = home_dir();
    scan_usage_with_home(opts, pricing, &home)
}

/// Scan all configured roots using an explicit `home` directory for `$HOME`-contained symlink
/// root verification.
pub fn scan_usage_with_home(opts: &ScanOptions, pricing: &PricingTable, home: &Path) -> ScanOutput {
    let mut records = Vec::new();
    let mut files_scanned = 0usize;
    let mut total_bytes_scanned = 0u64;
    let mut parse_errors = 0usize;

    for root in &opts.roots {
        if files_scanned >= MAX_SCAN_FILES || total_bytes_scanned >= MAX_SCAN_TOTAL_BYTES {
            break;
        }
        let Ok(resolved_root) = resolve_scan_root(&root.path, home) else {
            continue;
        };
        let effective_provider = root
            .default_provider
            .as_deref()
            .or_else(|| infer_provider_from_path(&root.path))
            .or_else(|| infer_provider_from_path(&resolved_root));
        let is_antigravity_root = effective_provider == Some("antigravity");

        let mut files = Vec::new();
        let remaining_files = MAX_SCAN_FILES.saturating_sub(files_scanned);
        collect_session_files(
            &resolved_root,
            0,
            remaining_files,
            is_antigravity_root,
            &mut files,
        );
        files.sort();

        for path in files {
            if files_scanned >= MAX_SCAN_FILES || total_bytes_scanned >= MAX_SCAN_TOTAL_BYTES {
                break;
            }
            let file_len = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
            if total_bytes_scanned.saturating_add(file_len) > MAX_SCAN_TOTAL_BYTES {
                continue;
            }
            total_bytes_scanned = total_bytes_scanned.saturating_add(file_len);
            files_scanned += 1;
            let (mut file_records, file_errors) =
                parse_session_file(&path, effective_provider, pricing);
            parse_errors += file_errors;
            for rec in file_records.drain(..) {
                if let Some(since) = opts.since_epoch_secs {
                    if rec.timestamp_secs < since {
                        continue;
                    }
                }
                if let Some(until) = opts.until_epoch_secs {
                    if rec.timestamp_secs > until {
                        continue;
                    }
                }
                records.push(rec);
            }
        }
    }

    ScanOutput {
        records,
        files_scanned,
        parse_errors,
    }
}

fn resolve_scan_root(path: &Path, home: &Path) -> Result<PathBuf, String> {
    match resolve_home_contained_root(path, home) {
        Ok(dir) => Ok(dir),
        Err(dir_err) => {
            if let Ok(meta) = fs::symlink_metadata(path)
                && meta.file_type().is_file()
                && let Some(file_name) = path.file_name()
            {
                let parent = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let resolved_parent = resolve_home_contained_root(parent, home)?;
                let resolved_file = resolved_parent.join(file_name);
                let fmeta = fs::symlink_metadata(&resolved_file)
                    .map_err(|e| format!("cannot stat '{}': {e}", resolved_file.display()))?;
                if !fmeta.file_type().is_file() {
                    return Err(format!(
                        "refusing non-regular file '{}'",
                        resolved_file.display()
                    ));
                }
                return Ok(resolved_file);
            }
            Err(dir_err)
        }
    }
}

/// Aggregate scanned records into a `UsageReport` grouped by `group_by`.
pub fn build_report(
    scan: &ScanOutput,
    group_by: GroupBy,
    days: Option<u32>,
    now_secs: u64,
) -> UsageReport {
    let mut totals = AggregateBucket::empty("total");
    let mut grouped: BTreeMap<String, AggregateBucket> = BTreeMap::new();

    for rec in &scan.records {
        totals.accumulate(rec);
        let key = match group_by {
            GroupBy::Provider => rec.provider.clone(),
            GroupBy::Model => rec.model.clone(),
            GroupBy::Day => rec.day.clone(),
            GroupBy::Project => rec.project.clone(),
            GroupBy::Session => rec.session_id.clone(),
        };
        grouped
            .entry(key.clone())
            .or_insert_with(|| AggregateBucket::empty(key))
            .accumulate(rec);
    }

    let mut buckets: Vec<AggregateBucket> = grouped.into_values().collect();
    match group_by {
        GroupBy::Day => buckets.sort_by(|a, b| a.key.cmp(&b.key)),
        _ => buckets.sort_by(|a, b| {
            b.total_usd
                .total_cmp(&a.total_usd)
                .then_with(|| b.total_tokens.cmp(&a.total_tokens))
                .then_with(|| a.key.cmp(&b.key))
        }),
    }

    UsageReport {
        generated_at: format_utc_rfc3339(now_secs),
        days,
        group_by,
        files_scanned: scan.files_scanned,
        records_matched: scan.records.len(),
        parse_errors: scan.parse_errors,
        totals,
        buckets,
    }
}

/// Compute today's UTC spend and optional active-session spend from scanned usage records.
pub fn compute_spend_snapshot(
    scan: &ScanOutput,
    now_secs: u64,
    session_id: Option<&str>,
) -> SpendSnapshot {
    let today_utc = utc_day_from_epoch(now_secs);
    let mut daily_spend_usd = 0.0f64;
    let mut daily_tokens = TokenCounts::default();
    let mut daily_records = 0u64;

    let mut session_spend_usd = 0.0f64;
    let mut session_tokens = TokenCounts::default();
    let mut session_records = 0u64;

    let target_session = session_id.map(str::trim).filter(|s| !s.is_empty());

    for rec in &scan.records {
        if rec.day == today_utc {
            daily_spend_usd += rec.cost.total_usd;
            daily_tokens.add_assign(rec.tokens);
            daily_records = daily_records.saturating_add(1);
        }
        if let Some(sid) = target_session {
            if rec.session_id == sid {
                session_spend_usd += rec.cost.total_usd;
                session_tokens.add_assign(rec.tokens);
                session_records = session_records.saturating_add(1);
            }
        }
    }

    SpendSnapshot {
        today_utc,
        daily_spend_usd,
        daily_tokens,
        daily_records,
        session_id: target_session.map(str::to_string),
        session_spend_usd,
        session_tokens,
        session_records,
        files_scanned: scan.files_scanned,
        parse_errors: scan.parse_errors,
    }
}

/// Count candidate `.json` / `.jsonl` session files under a directory without parsing them.
pub fn count_session_files(dir: &Path) -> usize {
    let home = home_dir();
    count_session_files_with_home(dir, &home)
}

/// Count candidate `.json` / `.jsonl` session files under a directory using an explicit `home`
/// for `$HOME`-contained symlink root verification.
pub fn count_session_files_with_home(dir: &Path, home: &Path) -> usize {
    let Ok(resolved) = resolve_scan_root(dir, home) else {
        return 0;
    };
    let is_antigravity = infer_provider_from_path(dir) == Some("antigravity")
        || infer_provider_from_path(&resolved) == Some("antigravity");
    let mut files = Vec::new();
    collect_session_files(&resolved, 0, MAX_SCAN_FILES, is_antigravity, &mut files);
    files.len()
}

fn is_antigravity_non_transcript_dir(
    dir_path: &Path,
    dir_name: &str,
    is_antigravity_root: bool,
) -> bool {
    if !ANTIGRAVITY_SKIP_DIRS.contains(&dir_name) {
        return false;
    }
    if is_antigravity_root || dir_name == ".user_uploaded" {
        return true;
    }
    dir_path.ancestors().skip(1).any(|a| {
        a.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == ".system_generated")
    })
}

/// Deduplicate sibling `transcript.jsonl` and `transcript_full.jsonl` in the same directory
/// (Antigravity `.system_generated/logs/`) so token usage is never double-counted.
fn redundant_antigravity_transcript_name(children: &[PathBuf]) -> Option<&'static str> {
    let mut compact_meta: Option<fs::Metadata> = None;
    let mut full_meta: Option<fs::Metadata> = None;

    for child in children {
        let Some(name) = child.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name == "transcript.jsonl" {
            if let Ok(m) = fs::symlink_metadata(child)
                && m.file_type().is_file()
            {
                compact_meta = Some(m);
            }
        } else if name == "transcript_full.jsonl"
            && let Ok(m) = fs::symlink_metadata(child)
            && m.file_type().is_file()
        {
            full_meta = Some(m);
        }
    }

    let (compact, full) = (compact_meta?, full_meta?);
    let full_usable = full.len() > 0 && full.len() <= MAX_JSONL_FILE_BYTES;
    if full_usable {
        Some("transcript.jsonl")
    } else if compact.len() > 0 && compact.len() <= MAX_JSONL_FILE_BYTES {
        Some("transcript_full.jsonl")
    } else if full.len() <= MAX_JSONL_FILE_BYTES {
        Some("transcript.jsonl")
    } else {
        Some("transcript_full.jsonl")
    }
}

fn collect_session_files(
    path: &Path,
    depth: usize,
    max_files: usize,
    is_antigravity_root: bool,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_SCAN_DEPTH || out.len() >= max_files {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return;
    }
    if ft.is_file() {
        if is_session_log_file(path) {
            out.push(path.to_path_buf());
        }
        return;
    }
    if !ft.is_dir() {
        return;
    }
    let effective_antigravity =
        is_antigravity_root || infer_provider_from_path(path) == Some("antigravity");
    if depth > 0
        && let Some(name) = path.file_name().and_then(|n| n.to_str())
        && (SKIP_SCAN_DIRS.contains(&name)
            || is_antigravity_non_transcript_dir(path, name, effective_antigravity))
    {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();
    let skip_sibling = redundant_antigravity_transcript_name(&children);
    for child in children {
        if out.len() >= max_files {
            break;
        }
        if let Some(skip_name) = skip_sibling
            && child.file_name().and_then(|n| n.to_str()) == Some(skip_name)
        {
            continue;
        }
        collect_session_files(&child, depth + 1, max_files, effective_antigravity, out);
    }
}

fn is_session_log_file(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    ext.eq_ignore_ascii_case("jsonl") || ext.eq_ignore_ascii_case("json")
}

struct FileContext {
    source_file: String,
    path_provider_hint: Option<String>,
    session_id: String,
    project: String,
    model: Option<String>,
    fallback_timestamp_secs: u64,
    last_cumulative_codex: Option<TokenCounts>,
    seen_message_ids: HashMap<String, usize>,
}

impl FileContext {
    fn new(path: &Path, root_provider: Option<&str>) -> Self {
        let fallback_timestamp_secs = fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or_else(now_epoch_secs);

        let session_id = antigravity_session_id_from_path(path)
            .or_else(|| {
                path.file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "unknown-session".to_string());

        let path_provider_hint = root_provider
            .map(str::to_string)
            .or_else(|| infer_provider_from_path(path).map(str::to_string));

        Self {
            source_file: path.display().to_string(),
            path_provider_hint,
            session_id,
            project: "unknown".to_string(),
            model: None,
            fallback_timestamp_secs,
            last_cumulative_codex: None,
            seen_message_ids: HashMap::new(),
        }
    }
}

fn parse_session_file(
    path: &Path,
    root_provider: Option<&str>,
    pricing: &PricingTable,
) -> (Vec<UsageRecord>, usize) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (Vec::new(), 1);
    };
    if !meta.file_type().is_file() {
        return (Vec::new(), 0);
    }

    let is_jsonl = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"));

    let mut ctx = FileContext::new(path, root_provider);
    let mut records = Vec::new();
    let mut errors = 0usize;

    if is_jsonl {
        if meta.len() > MAX_JSONL_FILE_BYTES {
            return (Vec::new(), 1);
        }
        let Ok(file) = File::open(path) else {
            return (Vec::new(), 1);
        };
        if !file.metadata().is_ok_and(|m| m.file_type().is_file()) {
            return (Vec::new(), 1);
        }
        let mut reader = BufReader::new(file.take(MAX_JSONL_FILE_BYTES));
        let mut buf = Vec::new();
        loop {
            match read_bounded_line(&mut reader, &mut buf, MAX_JSONL_LINE_BYTES) {
                Ok(BoundedLineStatus::Eof) => break,
                Ok(BoundedLineStatus::TooLong) => {
                    errors += 1;
                    continue;
                }
                Ok(BoundedLineStatus::Line) => {}
                Err(_) => {
                    errors += 1;
                    break;
                }
            }
            let Ok(line) = std::str::from_utf8(&buf) else {
                errors += 1;
                continue;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(trimmed) {
                Ok(Value::Object(obj)) => {
                    process_event_object(&obj, &mut ctx, pricing, &mut records);
                }
                Ok(_) => {}
                Err(_) => {
                    errors += 1;
                }
            }
        }
    } else {
        let Ok(content) = read_regular_bounded(path, MAX_JSON_FILE_BYTES) else {
            return (Vec::new(), 1);
        };
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return (Vec::new(), 0);
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(Value::Array(items)) => {
                for item in items {
                    if let Value::Object(obj) = item {
                        process_event_object(&obj, &mut ctx, pricing, &mut records);
                    }
                }
            }
            Ok(Value::Object(obj)) => {
                update_context_from_object(&obj, &mut ctx);
                let before_children = records.len();
                let container_keys = [
                    "messages", "events", "turns", "history", "contents", "records", "items",
                    "entries",
                ];
                for key in container_keys {
                    if let Some(Value::Array(items)) = obj.get(key) {
                        for item in items {
                            if let Value::Object(child) = item {
                                process_event_object(child, &mut ctx, pricing, &mut records);
                            }
                        }
                    }
                }
                // Only inspect top-level usage if no child events produced records,
                // avoiding double-counting files with both per-turn usage and a summary total.
                if records.len() == before_children {
                    process_event_object(&obj, &mut ctx, pricing, &mut records);
                }
            }
            Ok(_) => {}
            Err(_) => {
                errors += 1;
            }
        }
    }

    (records, errors)
}

#[derive(Debug)]
struct ExtractedUsage {
    tokens: TokenCounts,
    format_provider_hint: Option<&'static str>,
    model_override: Option<String>,
    dedup_message_id: Option<String>,
}

fn process_event_object(
    obj: &Map<String, Value>,
    ctx: &mut FileContext,
    pricing: &PricingTable,
    records: &mut Vec<UsageRecord>,
) {
    update_context_from_object(obj, ctx);

    let Some(extracted) = extract_usage_from_object(obj, ctx) else {
        return;
    };

    let model = extracted
        .model_override
        .or_else(|| extract_model(obj))
        .or_else(|| ctx.model.clone())
        .unwrap_or_else(|| "unknown".to_string());

    let explicit_provider = obj
        .get("provider")
        .and_then(Value::as_str)
        .map(normalize_provider_name)
        .filter(|s| !s.is_empty());

    let provider = explicit_provider
        .or_else(|| ctx.path_provider_hint.clone())
        .or_else(|| extracted.format_provider_hint.map(str::to_string))
        .or_else(|| infer_provider_from_model(&model).map(str::to_string))
        .unwrap_or_else(|| "unknown".to_string());

    let session_id = extract_session_id(obj).unwrap_or_else(|| ctx.session_id.clone());
    let project = extract_project(obj).unwrap_or_else(|| ctx.project.clone());
    let timestamp_secs = extract_timestamp(obj).unwrap_or(ctx.fallback_timestamp_secs);
    let timestamp_rfc3339 = format_utc_rfc3339(timestamp_secs);
    let day = utc_day_from_epoch(timestamp_secs);

    let (resolved, cost) = pricing.calculate_cost(&model, extracted.tokens);
    let record = UsageRecord {
        provider,
        model,
        canonical_model: resolved.matched_id,
        project,
        session_id,
        timestamp_secs,
        timestamp_rfc3339,
        day,
        tokens: extracted.tokens,
        cost,
        source_file: ctx.source_file.clone(),
    };

    // Deduplicate streaming Claude Code chunks that share a non-empty `message.id`.
    if let Some(msg_id) = extracted.dedup_message_id {
        if let Some(&idx) = ctx.seen_message_ids.get(&msg_id) {
            if record.tokens.total_tokens() >= records[idx].tokens.total_tokens() {
                records[idx] = record;
            }
            return;
        }
        let idx = records.len();
        ctx.seen_message_ids.insert(msg_id, idx);
    }

    records.push(record);
}

fn update_context_from_object(obj: &Map<String, Value>, ctx: &mut FileContext) {
    if let Some(sid) = extract_session_id(obj) {
        ctx.session_id = sid;
    }
    if let Some(proj) = extract_project(obj) {
        ctx.project = proj;
    }
    if let Some(model) = extract_model(obj) {
        ctx.model = Some(model);
    }
}

fn extract_usage_from_object(
    obj: &Map<String, Value>,
    ctx: &mut FileContext,
) -> Option<ExtractedUsage> {
    // 1. Claude Code: `message.usage`
    if let Some(msg) = obj.get("message").and_then(Value::as_object) {
        if let Some(usage) = msg.get("usage").and_then(Value::as_object) {
            if let Some(tokens) = parse_generic_usage_map(usage) {
                let msg_id = msg
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let msg_model = msg
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let hint = if usage.contains_key("cache_creation_input_tokens")
                    || usage.contains_key("cache_read_input_tokens")
                {
                    Some("claude")
                } else {
                    None
                };
                return Some(ExtractedUsage {
                    tokens,
                    format_provider_hint: hint,
                    model_override: msg_model,
                    dedup_message_id: msg_id,
                });
            }
        }
    }

    // 2. Codex CLI: `event_msg` with `payload.type == "token_count"` or top-level `type == "token_count"`
    if let Some(codex) = extract_codex_token_count(obj, ctx) {
        return Some(codex);
    }

    // 3. Gemini CLI / Antigravity: `usageMetadata` (top-level or nested in response/message/payload/result/metadata)
    let meta_containers = [
        Some(obj),
        obj.get("response").and_then(Value::as_object),
        obj.get("message").and_then(Value::as_object),
        obj.get("payload").and_then(Value::as_object),
        obj.get("result").and_then(Value::as_object),
        obj.get("metadata").and_then(Value::as_object),
    ];
    for container in meta_containers.into_iter().flatten() {
        let um = container
            .get("usageMetadata")
            .or_else(|| container.get("usage_metadata"))
            .and_then(Value::as_object);
        if let Some(tokens) = um.and_then(parse_gemini_usage_metadata) {
            let model_override = container
                .get("modelVersion")
                .or_else(|| container.get("model"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            return Some(ExtractedUsage {
                tokens,
                format_provider_hint: Some("gemini"),
                model_override,
                dedup_message_id: None,
            });
        }
    }

    // 3b. Antigravity CLI (`agy` v1.5+): `PLANNER_RESPONSE` with top-level token fields
    if obj.get("type").and_then(Value::as_str) == Some("PLANNER_RESPONSE")
        && let Some(tokens) = parse_generic_usage_map(obj)
    {
        return Some(ExtractedUsage {
            tokens,
            format_provider_hint: Some("antigravity"),
            model_override: extract_model(obj),
            dedup_message_id: None,
        });
    }

    // 4. Generic `{usage: {...}}` or nested `response.usage` / `payload.usage` / `result.usage` / `data.usage`
    let usage_containers = [
        Some(obj),
        obj.get("response").and_then(Value::as_object),
        obj.get("payload").and_then(Value::as_object),
        obj.get("result").and_then(Value::as_object),
        obj.get("data").and_then(Value::as_object),
        obj.get("metadata").and_then(Value::as_object),
    ];
    for container in usage_containers.into_iter().flatten() {
        if let Some(usage) = container.get("usage").and_then(Value::as_object) {
            if let Some(tokens) = parse_generic_usage_map(usage) {
                let hint = if usage.contains_key("cache_creation_input_tokens")
                    || usage.contains_key("cache_read_input_tokens")
                {
                    Some("claude")
                } else if usage.contains_key("cached_input_tokens") {
                    Some("codex")
                } else {
                    None
                };
                let model_override = container
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                return Some(ExtractedUsage {
                    tokens,
                    format_provider_hint: hint,
                    model_override,
                    dedup_message_id: None,
                });
            }
        }

        // Gemini CLI alternate `{tokens: {input, output, cached}}`
        if let Some(tokens) = container
            .get("tokens")
            .and_then(Value::as_object)
            .and_then(parse_generic_usage_map)
        {
            return Some(ExtractedUsage {
                tokens,
                format_provider_hint: None,
                model_override: None,
                dedup_message_id: None,
            });
        }
    }

    None
}

fn extract_codex_token_count(
    obj: &Map<String, Value>,
    ctx: &mut FileContext,
) -> Option<ExtractedUsage> {
    let top_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    let payload = obj.get("payload").and_then(Value::as_object);
    let payload_type = payload
        .and_then(|p| p.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let is_token_count = top_type == "token_count" || payload_type == "token_count";
    if !is_token_count {
        return None;
    }

    let source = if payload_type == "token_count" {
        payload?
    } else {
        obj
    };
    let info = source.get("info").and_then(Value::as_object);

    // Prefer per-turn `last_token_usage` over cumulative `total_token_usage`.
    let last_usage = info
        .and_then(|i| i.get("last_token_usage"))
        .or_else(|| source.get("last_token_usage"))
        .and_then(Value::as_object);

    if let Some(tokens) = last_usage.and_then(parse_generic_usage_map) {
        if let Some(tot) = info
            .and_then(|i| i.get("total_token_usage"))
            .or_else(|| source.get("total_token_usage"))
            .and_then(Value::as_object)
            .and_then(parse_generic_usage_map)
        {
            ctx.last_cumulative_codex = Some(tot);
        }
        return Some(ExtractedUsage {
            tokens,
            format_provider_hint: Some("codex"),
            model_override: extract_model(source),
            dedup_message_id: None,
        });
    }

    // Fallback when only cumulative `total_token_usage` is present: emit delta.
    let total_usage = info
        .and_then(|i| i.get("total_token_usage"))
        .or_else(|| source.get("total_token_usage"))
        .and_then(Value::as_object);

    if let Some(cum) = total_usage.and_then(parse_generic_usage_map) {
        let delta = if let Some(prev) = ctx.last_cumulative_codex {
            TokenCounts {
                input_tokens: cum.input_tokens.saturating_sub(prev.input_tokens),
                output_tokens: cum.output_tokens.saturating_sub(prev.output_tokens),
                cache_read_tokens: cum.cache_read_tokens.saturating_sub(prev.cache_read_tokens),
                cache_write_tokens: cum
                    .cache_write_tokens
                    .saturating_sub(prev.cache_write_tokens),
            }
        } else {
            cum
        };
        ctx.last_cumulative_codex = Some(cum);
        return Some(ExtractedUsage {
            tokens: delta,
            format_provider_hint: Some("codex"),
            model_override: extract_model(source),
            dedup_message_id: None,
        });
    }

    // Flattened `token_count` event with `usage` or direct token fields.
    if let Some(tokens) = source
        .get("usage")
        .and_then(Value::as_object)
        .and_then(parse_generic_usage_map)
    {
        return Some(ExtractedUsage {
            tokens,
            format_provider_hint: Some("codex"),
            model_override: extract_model(source),
            dedup_message_id: None,
        });
    }

    if let Some(tokens) = parse_generic_usage_map(source) {
        return Some(ExtractedUsage {
            tokens,
            format_provider_hint: Some("codex"),
            model_override: extract_model(source),
            dedup_message_id: None,
        });
    }

    None
}

fn parse_gemini_usage_metadata(map: &Map<String, Value>) -> Option<TokenCounts> {
    let prompt = first_u64(
        map,
        &["promptTokenCount", "prompt_token_count", "inputTokenCount"],
    );
    let candidates = first_u64(
        map,
        &[
            "candidatesTokenCount",
            "candidates_token_count",
            "outputTokenCount",
        ],
    );
    let cached = first_u64(
        map,
        &["cachedContentTokenCount", "cached_content_token_count"],
    );
    let thoughts = first_u64(map, &["thoughtsTokenCount", "thoughts_token_count"]);
    let total = first_u64(map, &["totalTokenCount", "total_token_count"]);

    if prompt.is_none() && candidates.is_none() && cached.is_none() && thoughts.is_none() {
        return None;
    }

    let raw_prompt = prompt.unwrap_or(0);
    let cached_tokens = cached.unwrap_or(0);
    // Gemini `promptTokenCount` already includes `cachedContentTokenCount`.
    let input_tokens = raw_prompt.saturating_sub(cached_tokens);
    let cand_tokens = candidates.unwrap_or(0);
    let thought_tokens = thoughts.unwrap_or(0);
    let output_tokens = if thought_tokens > 0 {
        // Only add thoughts when totalTokenCount confirms thoughts aren't already folded into candidates.
        match total {
            Some(t) if t == raw_prompt.saturating_add(cand_tokens) => cand_tokens,
            _ => cand_tokens.saturating_add(thought_tokens),
        }
    } else {
        cand_tokens
    };

    Some(TokenCounts {
        input_tokens,
        output_tokens,
        cache_read_tokens: cached_tokens,
        cache_write_tokens: 0,
    })
}

fn parse_generic_usage_map(map: &Map<String, Value>) -> Option<TokenCounts> {
    let input = first_u64(
        map,
        &[
            "input_tokens",
            "prompt_tokens",
            "promptTokenCount",
            "inputTokens",
            "input",
        ],
    );
    let output = first_u64(
        map,
        &[
            "output_tokens",
            "completion_tokens",
            "candidatesTokenCount",
            "outputTokens",
            "output",
        ],
    );
    let reasoning = first_u64(map, &["reasoning_output_tokens", "reasoning_tokens"]);

    let nested_cached = map
        .get("input_tokens_details")
        .or_else(|| map.get("prompt_tokens_details"))
        .and_then(Value::as_object)
        .and_then(|d| first_u64(d, &["cached_tokens", "cached_input_tokens"]));

    let cache_read = first_u64(
        map,
        &[
            "cache_read_input_tokens",
            "cached_input_tokens",
            "cache_read_tokens",
            "cachedContentTokenCount",
            "cached_tokens",
            "cached",
        ],
    )
    .or(nested_cached);

    let cache_write = first_u64(
        map,
        &[
            "cache_creation_input_tokens",
            "cache_write_input_tokens",
            "cache_write_tokens",
            "cache_creation_tokens",
        ],
    );

    if input.is_none()
        && output.is_none()
        && cache_read.is_none()
        && cache_write.is_none()
        && reasoning.is_none()
    {
        return None;
    }

    let output_tokens = match (output, reasoning) {
        (Some(0) | None, Some(r)) => r,
        (Some(o), _) => o,
        (None, None) => 0,
    };

    Some(TokenCounts {
        input_tokens: input.unwrap_or(0),
        output_tokens,
        cache_read_tokens: cache_read.unwrap_or(0),
        cache_write_tokens: cache_write.unwrap_or(0),
    })
}

fn first_u64(map: &Map<String, Value>, keys: &[&str]) -> Option<u64> {
    for &k in keys {
        if let Some(v) = map.get(k) {
            if let Some(u) = v.as_u64() {
                return Some(u);
            }
            if let Some(i) = v.as_i64() {
                if i >= 0 {
                    return Some(i as u64);
                }
            }
        }
    }
    None
}

fn extract_model(obj: &Map<String, Value>) -> Option<String> {
    let direct = ["model", "modelVersion", "model_name", "modelName"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(m) = direct {
        return Some(m.to_string());
    }

    for nested_key in ["message", "payload", "response", "info", "metadata"] {
        if let Some(nested) = obj.get(nested_key).and_then(Value::as_object) {
            if let Some(m) = ["model", "modelVersion", "model_name"]
                .iter()
                .find_map(|k| nested.get(*k).and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(m.to_string());
            }
        }
    }
    None
}

fn extract_session_id(obj: &Map<String, Value>) -> Option<String> {
    let keys = [
        "session_id",
        "sessionId",
        "conversationId",
        "conversation_id",
        "thread_id",
        "threadId",
    ];
    for k in keys {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    if let Some(payload) = obj.get("payload").and_then(Value::as_object) {
        let is_session_meta = obj.get("type").and_then(Value::as_str) == Some("session_meta");
        for k in ["session_id", "sessionId", "id"] {
            if k == "id" && !is_session_meta {
                continue;
            }
            if let Some(s) = payload.get(k).and_then(Value::as_str) {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn extract_project(obj: &Map<String, Value>) -> Option<String> {
    let keys = ["project", "cwd", "workingDirectory", "working_directory"];
    for k in keys {
        if let Some(s) = obj.get(k).and_then(Value::as_str) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    if let Some(payload) = obj.get("payload").and_then(Value::as_object) {
        for k in keys {
            if let Some(s) = payload.get(k).and_then(Value::as_str) {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn extract_timestamp(obj: &Map<String, Value>) -> Option<u64> {
    let keys = ["timestamp", "created_at", "createdAt", "time", "ts", "date"];
    for k in keys {
        if let Some(ts) = obj.get(k).and_then(parse_timestamp_value) {
            return Some(ts);
        }
    }
    if let Some(payload) = obj.get("payload").and_then(Value::as_object) {
        for k in keys {
            if let Some(ts) = payload.get(k).and_then(parse_timestamp_value) {
                return Some(ts);
            }
        }
    }
    None
}

fn normalize_provider_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "anthropic" | "claude-code" | "claude" => "claude".to_string(),
        "openai" | "codex-cli" | "codex" => "codex".to_string(),
        "google" | "gemini-cli" | "gemini" => "gemini".to_string(),
        "agy" | "antigravity" | "antigravity-cli" => "antigravity".to_string(),
        "xai" | "grok" => "grok".to_string(),
        "cursor" => "cursor".to_string(),
        "github-copilot" | "copilot" => "copilot".to_string(),
        other => other.to_string(),
    }
}

fn infer_provider_from_path(path: &Path) -> Option<&'static str> {
    let segs: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();

    // Check `antigravity-cli` / `antigravity` BEFORE `.gemini` so
    // `~/.gemini/antigravity-cli/brain/...` maps to `antigravity` instead of `gemini`.
    if segs
        .iter()
        .any(|s| s == "antigravity-cli" || s == "antigravity")
    {
        return Some("antigravity");
    }

    for seg in &segs {
        if seg == ".claude" || seg == "claude" {
            return Some("claude");
        }
        if seg == ".codex" || seg == "codex" {
            return Some("codex");
        }
        if seg == ".gemini" || seg == "gemini" {
            return Some("gemini");
        }
        if seg == ".cursor" || seg == "cursor" || seg == "agent-transcripts" {
            return Some("cursor");
        }
        if seg == ".copilot" || seg == "copilot" {
            return Some("copilot");
        }
    }
    None
}

/// Derive Antigravity `<conv-id>` session ID from `<brain>/<conv-id>/.system_generated/logs/transcript*.jsonl`
/// or `<brain>/<conv-id>/transcript*.jsonl` when absent in JSON records.
fn antigravity_session_id_from_path(path: &Path) -> Option<String> {
    let parent = path.parent()?;
    let parent_name = parent.file_name().and_then(|n| n.to_str())?;

    if parent_name == "logs"
        && let Some(grandparent) = parent.parent()
        && grandparent.file_name().and_then(|n| n.to_str()) == Some(".system_generated")
        && let Some(conv_dir) = grandparent.parent()
        && let Some(conv_id) = conv_dir.file_name().and_then(|n| n.to_str())
    {
        let trimmed = conv_id.trim();
        if !trimmed.is_empty() && trimmed != "brain" {
            return Some(trimmed.to_string());
        }
    }

    if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        && (stem.eq_ignore_ascii_case("transcript") || stem.eq_ignore_ascii_case("transcript_full"))
        && !matches!(parent_name, "logs" | "brain" | ".system_generated")
    {
        let trimmed = parent_name.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    None
}

/// Extract UTC `YYYY-MM-DD` date string from Unix epoch seconds.
pub fn utc_day_from_epoch(epoch_secs: u64) -> String {
    let rfc = format_utc_rfc3339(epoch_secs);
    rfc.get(..10).unwrap_or("1970-01-01").to_string()
}

/// Parse a JSON timestamp value (RFC 3339 / ISO-8601 string or Unix seconds/milliseconds).
pub fn parse_timestamp_value(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Some(normalize_epoch_unit(u))
            } else {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| normalize_epoch_unit(f as u64))
            }
        }
        Value::String(s) => parse_timestamp_str(s),
        _ => None,
    }
}

fn normalize_epoch_unit(raw: u64) -> u64 {
    if raw >= 1_000_000_000_000_000_000 {
        raw / 1_000_000_000
    } else if raw >= 1_000_000_000_000_000 {
        raw / 1_000_000
    } else if raw >= 1_000_000_000_000 {
        raw / 1_000
    } else {
        raw
    }
}

/// Zero-dependency RFC 3339 / ISO-8601 / Unix-epoch parser using Howard Hinnant's
/// `days_from_civil` algorithm (exact inverse of `agentkit_core::time_hash::format_utc_rfc3339`).
pub fn parse_timestamp_str(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    // Pure numeric epoch string
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u64>().ok().map(normalize_epoch_unit);
    }

    // Require at least `YYYY-MM-DD` (10 ASCII bytes)
    let bytes = s.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let mut secs = days.checked_mul(86_400)?;

    if bytes.len() == 10 {
        return u64::try_from(secs).ok();
    }

    // Expect `T`, `t`, or ` ` separator followed by `HH:MM:SS`
    if !matches!(bytes[10], b'T' | b't' | b' ') || bytes.len() < 19 {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    let second: i64 = s.get(17..19)?.parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    secs = secs
        .checked_add(hour * 3600)?
        .checked_add(minute * 60)?
        .checked_add(second.min(59))?;

    let mut rest = &s[19..];
    // Skip optional fractional seconds (`.123456`)
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        rest = &after_dot[digits..];
    }

    // Parse optional timezone (`Z`, `z`, `+HH:MM`, `-HH:MM`, `+HHMM`, `-HHMM`)
    if rest.is_empty() || rest == "Z" || rest == "z" {
        return u64::try_from(secs).ok();
    }

    let sign: i64 = match rest.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let tz = &rest[1..];
    if !tz.is_ascii() {
        return None;
    }
    let (tz_h, tz_m): (i64, i64) = if tz.len() == 5 && tz.as_bytes()[2] == b':' {
        (tz.get(0..2)?.parse().ok()?, tz.get(3..5)?.parse().ok()?)
    } else if tz.len() == 4 {
        (tz.get(0..2)?.parse().ok()?, tz.get(2..4)?.parse().ok()?)
    } else {
        return None;
    };
    if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
        return None;
    }
    let offset_secs = sign * (tz_h * 3600 + tz_m * 60);
    // UTC = local - offset
    secs = secs.checked_sub(offset_secs)?;
    u64::try_from(secs).ok()
}

/// Howard Hinnant's civil-to-days algorithm: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundedLineStatus {
    Eof,
    Line,
    TooLong,
}

/// Read a single `\n`-delimited line into `buf` without ever buffering more than `max_bytes + 1` bytes.
/// Oversized lines are drained via `fill_buf`/`consume` with zero additional allocation.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedLineStatus> {
    buf.clear();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader.take(limit).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(BoundedLineStatus::Eof);
    }
    if buf.len() > max_bytes {
        let mut ended = buf.last() == Some(&b'\n');
        while !ended {
            let chunk = reader.fill_buf()?;
            if chunk.is_empty() {
                break;
            }
            if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                reader.consume(pos + 1);
                ended = true;
            } else {
                let len = chunk.len();
                reader.consume(len);
            }
        }
        buf.clear();
        return Ok(BoundedLineStatus::TooLong);
    }
    Ok(BoundedLineStatus::Line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "agentmeter-telemetry-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rfc3339_roundtrips_with_core_formatter() {
        assert_eq!(parse_timestamp_str("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_timestamp_str("2023-11-14T22:13:20Z"),
            Some(1_700_000_000)
        );
        assert_eq!(
            parse_timestamp_str("2023-11-14T15:13:20.456-07:00"),
            Some(1_700_000_000)
        );
        // Epoch units: seconds, milliseconds (1e12), microseconds (1e15), nanoseconds (1e18)
        assert_eq!(parse_timestamp_str("1700000000"), Some(1_700_000_000));
        assert_eq!(parse_timestamp_str("1700000000000"), Some(1_700_000_000));
        assert_eq!(parse_timestamp_str("1700000000000000"), Some(1_700_000_000));
        assert_eq!(
            parse_timestamp_str("1700000000000000000"),
            Some(1_700_000_000)
        );
        assert_eq!(utc_day_from_epoch(1_700_000_000), "2023-11-14");

        // Regression test: multi-byte UTF-8 in timezone offset must return None and NEVER panic.
        assert_eq!(parse_timestamp_str("2026-04-11T10:00:00+€a"), None);
        assert_eq!(parse_timestamp_str("2026-04-11T10:00:00-€:0"), None);
    }

    #[test]
    fn parses_claude_codex_gemini_and_generic_logs() {
        let dir = make_temp_dir("multi-provider");

        // Claude Code JSONL (including streaming duplicate message.id deduplication)
        let claude_dir = dir.join(".claude").join("projects").join("demo-app");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(
            claude_dir.join("sess-claude.jsonl"),
            concat!(
                r#"{"type":"assistant","sessionId":"sess-claude","cwd":"/workspace/demo-app","timestamp":"2026-04-10T10:00:00Z","message":{"id":"msg_1","model":"claude-sonnet-4-5-20250929","usage":{"input_tokens":1000,"output_tokens":100,"cache_read_input_tokens":4000,"cache_creation_input_tokens":500}}}"#,
                "\n",
                r#"{"type":"assistant","sessionId":"sess-claude","cwd":"/workspace/demo-app","timestamp":"2026-04-10T10:00:01Z","message":{"id":"msg_1","model":"claude-sonnet-4-5-20250929","usage":{"input_tokens":1000,"output_tokens":500,"cache_read_input_tokens":4000,"cache_creation_input_tokens":500}}}"#,
                "\n"
            ),
        )
        .unwrap();

        // Codex CLI JSONL (session_meta + token_count event_msg with last_token_usage)
        let codex_dir = dir.join(".codex").join("sessions");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("rollout-1.jsonl"),
            concat!(
                r#"{"type":"session_meta","payload":{"id":"sess-codex","cwd":"/workspace/backend","model":"gpt-5-codex"}}"#,
                "\n",
                r#"{"timestamp":"2026-04-10T11:00:00Z","type":"event_msg","payload":{"type":"token_count","info":{"last_token_usage":{"input_tokens":2000,"cached_input_tokens":6000,"output_tokens":1000},"total_token_usage":{"input_tokens":2000,"cached_input_tokens":6000,"output_tokens":1000}}}}"#,
                "\n"
            ),
        )
        .unwrap();

        // Gemini JSON with usageMetadata
        let gemini_dir = dir.join(".gemini").join("tmp");
        fs::create_dir_all(&gemini_dir).unwrap();
        fs::write(
            gemini_dir.join("chat-1.json"),
            r#"{
                "sessionId": "sess-gemini",
                "cwd": "/workspace/ml",
                "messages": [
                    {
                        "timestamp": "2026-04-11T09:30:00Z",
                        "modelVersion": "gemini-2.5-pro",
                        "usageMetadata": {
                            "promptTokenCount": 3000,
                            "candidatesTokenCount": 700,
                            "thoughtsTokenCount": 300,
                            "cachedContentTokenCount": 1000,
                            "totalTokenCount": 4000
                        }
                    }
                ]
            }"#,
        )
        .unwrap();

        // Generic JSONL with zero tokens (tests zero-denominator cache hit ratio safety!)
        fs::write(
            dir.join("generic-zero.jsonl"),
            r#"{"provider":"cursor","model":"claude-haiku-4-5","session_id":"sess-zero","project":"/workspace/zero","timestamp":"2026-04-11T12:00:00Z","usage":{"input_tokens":0,"output_tokens":0}}"#,
        )
        .unwrap();

        let pricing = PricingTable::builtin();
        let scan = scan_usage(&ScanOptions::for_root(dir.clone()), &pricing);
        assert_eq!(scan.files_scanned, 4);
        assert_eq!(scan.parse_errors, 0);
        // Deduplication ensures Claude produced 1 record (with output_tokens == 500), plus Codex + Gemini + Generic = 4.
        assert_eq!(scan.records.len(), 4);

        let by_provider = build_report(&scan, GroupBy::Provider, None, 1_776_000_000);
        assert_eq!(by_provider.buckets.len(), 4);
        assert!(!by_provider.totals.cache_hit_ratio.is_nan());

        let claude = by_provider
            .buckets
            .iter()
            .find(|b| b.key == "claude")
            .unwrap();
        assert_eq!(claude.output_tokens, 500);
        assert_eq!(claude.cache_read_tokens, 4000);
        assert_eq!(claude.cache_write_tokens, 500);

        // Gemini promptTokenCount (3000) already includes cachedContentTokenCount (1000) ->
        // uncached input_tokens must be 2000, cache_read_tokens 1000, output_tokens 700 + 300 = 1000.
        let gemini = by_provider
            .buckets
            .iter()
            .find(|b| b.key == "gemini")
            .unwrap();
        assert_eq!(gemini.input_tokens, 2000);
        assert_eq!(gemini.cache_read_tokens, 1000);
        assert_eq!(gemini.output_tokens, 1000);
        assert_eq!(gemini.total_tokens, 4000);

        let cursor = by_provider
            .buckets
            .iter()
            .find(|b| b.key == "cursor")
            .unwrap();
        assert_eq!(cursor.total_tokens, 0);
        assert_eq!(cursor.cache_hit_ratio, 0.0);
        assert!(!cursor.cache_hit_ratio.is_nan());

        let by_day = build_report(&scan, GroupBy::Day, None, 1_776_000_000);
        assert_eq!(by_day.buckets.len(), 2);
        assert_eq!(by_day.buckets[0].key, "2026-04-10");
        assert_eq!(by_day.buckets[1].key, "2026-04-11");

        let by_project = build_report(&scan, GroupBy::Project, None, 1_776_000_000);
        assert_eq!(by_project.buckets.len(), 4);

        let by_session = build_report(&scan, GroupBy::Session, None, 1_776_000_000);
        assert_eq!(by_session.buckets.len(), 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn codex_cumulative_total_token_usage_computes_exact_deltas() {
        let dir = make_temp_dir("codex-delta");
        fs::write(
            dir.join("rollout-cum.jsonl"),
            concat!(
                r#"{"type":"session_meta","payload":{"id":"s-cum","model":"gpt-5"}}"#,
                "\n",
                r#"{"timestamp":"2026-04-11T10:00:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":1000,"cached_input_tokens":400,"output_tokens":200}}}}"#,
                "\n",
                r#"{"timestamp":"2026-04-11T10:05:00Z","type":"event_msg","payload":{"type":"token_count","info":{"total_token_usage":{"input_tokens":2500,"cached_input_tokens":1000,"output_tokens":500}}}}"#,
                "\n"
            ),
        )
        .unwrap();

        let pricing = PricingTable::builtin();
        let scan = scan_usage(&ScanOptions::for_root(dir.clone()), &pricing);
        assert_eq!(scan.records.len(), 2);
        let report = build_report(&scan, GroupBy::Session, None, 1_776_000_000);
        // Total across both delta events MUST equal the final cumulative count (not 1000+2500=3500!).
        assert_eq!(report.totals.input_tokens, 2500);
        assert_eq!(report.totals.cache_read_tokens, 1000);
        assert_eq!(report.totals.output_tokens, 500);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn infers_antigravity_before_gemini_on_nested_path() {
        let agy_path = Path::new("/tmp/home/.gemini/antigravity-cli/brain/conv-1/log.json");
        assert_eq!(infer_provider_from_path(agy_path), Some("antigravity"));

        let gem_path = Path::new("/tmp/home/.gemini/tmp/session.json");
        assert_eq!(infer_provider_from_path(gem_path), Some("gemini"));
    }

    #[test]
    fn read_bounded_line_skips_oversized_line_and_continues() {
        let data = format!("{}\n{{\"ok\":true}}\n", "x".repeat(200));
        let mut cursor = std::io::Cursor::new(data.as_bytes());
        let mut buf = Vec::new();

        assert_eq!(
            read_bounded_line(&mut cursor, &mut buf, 64).unwrap(),
            BoundedLineStatus::TooLong
        );
        assert!(buf.is_empty());

        assert_eq!(
            read_bounded_line(&mut cursor, &mut buf, 64).unwrap(),
            BoundedLineStatus::Line
        );
        assert_eq!(std::str::from_utf8(&buf).unwrap(), "{\"ok\":true}\n");

        assert_eq!(
            read_bounded_line(&mut cursor, &mut buf, 64).unwrap(),
            BoundedLineStatus::Eof
        );
    }

    #[test]
    fn antigravity_v15_planner_response_dedup_and_transient_dir_skip() {
        let dir = make_temp_dir("agy-v15");
        let conv = dir
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join("97039c52-5c42-4d30-95ad-36f6ad1ddedf");
        let logs = conv.join(".system_generated").join("logs");
        fs::create_dir_all(logs.join("chunks").join("transcript_full")).unwrap();

        let line = concat!(
            r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","created_at":"2026-12-09T06:35:12Z","content":"Run diagnostics"}"#,
            "\n",
            r#"{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-12-09T06:35:26Z","model":"gemini-4-neon-xhigh","input_tokens":2000,"cache_read_tokens":8000,"output_tokens":500,"thinking":"Checking..."}"#,
            "\n"
        );
        // Write BOTH transcript.jsonl and transcript_full.jsonl plus noisy sibling dirs.
        fs::write(logs.join("transcript.jsonl"), line).unwrap();
        fs::write(logs.join("transcript_full.jsonl"), line).unwrap();
        fs::write(
            logs.join("chunks")
                .join("transcript_full")
                .join("00000000.jsonl"),
            line,
        )
        .unwrap();
        for noisy in [
            conv.join(".system_generated").join("messages"),
            conv.join(".system_generated").join("steps"),
            conv.join(".system_generated").join("tasks"),
            conv.join(".system_generated").join("swarm"),
            conv.join(".system_generated").join("subagents"),
            conv.join("scratch"),
            conv.join(".user_uploaded"),
        ] {
            fs::create_dir_all(&noisy).unwrap();
            fs::write(noisy.join("junk.jsonl"), b"{{{corrupt json\n").unwrap();
        }

        let pricing = PricingTable::builtin();
        let scan = scan_usage(&ScanOptions::for_root(conv.clone()), &pricing);
        assert_eq!(scan.files_scanned, 1);
        assert_eq!(scan.parse_errors, 0);
        // Exactly 1 record (never double-counted across transcript.jsonl + transcript_full.jsonl + chunks!)
        assert_eq!(scan.records.len(), 1);
        let rec = &scan.records[0];
        assert_eq!(rec.provider, "antigravity");
        assert_eq!(rec.session_id, "97039c52-5c42-4d30-95ad-36f6ad1ddedf");
        assert_eq!(rec.canonical_model, "gemini-4-neon");
        assert!(!rec.cost.pricing_estimated);
        assert_eq!(rec.tokens.input_tokens, 2000);
        assert_eq!(rec.tokens.cache_read_tokens, 8000);
        assert_eq!(rec.tokens.output_tokens, 500);
        assert!(rec.cost.total_usd > 0.0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn scan_allows_in_home_symlink_root_and_rejects_escape_and_descendant_symlinks() {
        use std::os::unix::fs::symlink;

        let base = make_temp_dir("symlink-roots");
        let home = base.join("home");
        let real_claude = home.join("personal-os").join("infra").join("claude");
        let real_projects = real_claude.join("projects");
        let outside = base.join("outside");
        fs::create_dir_all(&real_projects).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(
            real_projects.join("sess.jsonl"),
            r#"{"type":"assistant","sessionId":"stow-meter-1","timestamp":"2026-12-09T06:00:00Z","message":{"id":"m1","model":"claude-sonnet-4-5","usage":{"input_tokens":1000,"output_tokens":200}}}"#,
        )
        .unwrap();
        let secret_file = outside.join("secret.jsonl");
        fs::write(
            &secret_file,
            r#"{"type":"assistant","sessionId":"secret-meter","timestamp":"2026-12-09T06:00:00Z","message":{"id":"m2","model":"claude-sonnet-4-5","usage":{"input_tokens":99999,"output_tokens":99999}}}"#,
        )
        .unwrap();

        let dot_claude = home.join(".claude");
        symlink(&real_claude, &dot_claude).unwrap();
        symlink(&secret_file, real_projects.join("descendant.jsonl")).unwrap();
        let escape_root = home.join(".escape");
        symlink(&outside, &escape_root).unwrap();

        let pricing = PricingTable::builtin();
        let opts = ScanOptions {
            roots: vec![
                ScanRoot {
                    path: dot_claude.join("projects"),
                    default_provider: Some("claude".to_string()),
                },
                ScanRoot {
                    path: escape_root,
                    default_provider: Some("codex".to_string()),
                },
            ],
            since_epoch_secs: None,
            until_epoch_secs: None,
        };

        let scan = scan_usage_with_home(&opts, &pricing, &home);
        assert_eq!(scan.files_scanned, 1);
        assert_eq!(scan.parse_errors, 0);
        assert_eq!(scan.records.len(), 1);
        assert_eq!(scan.records[0].provider, "claude");
        assert_eq!(scan.records[0].session_id, "stow-meter-1");
        assert_eq!(scan.records[0].tokens.input_tokens, 1000);

        let _ = fs::remove_dir_all(&base);
    }
}
