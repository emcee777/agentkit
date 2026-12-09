//! Component-boundary path canonicalization and TTL advisory file lease engine.
//!
//! Guarantees that directory and file leases detect ancestor/descendant overlap
//! strictly on path-component boundaries (`src` overlaps `src/lib.rs`, while
//! `src` and `src2` never falsely collide), automatically expire stale leases,
//! allow concurrent shared read leases, and support idempotent self-renewal.

use agentkit_core::fs::normalize_lexical_path;
use agentkit_core::time_hash::{format_utc_rfc3339, short_sha256};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static LEASE_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Default lease TTL in seconds (10 minutes).
pub const DEFAULT_LEASE_TTL_SECS: u64 = 600;

/// An active advisory file or directory lease.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lease {
    pub id: String,
    pub owner: String,
    pub path: String,
    pub exclusive: bool,
    #[serde(default)]
    pub reason: String,
    pub created_at: u64,
    pub expires_at: u64,
}

impl Lease {
    /// Returns `true` if this lease is expired at Unix epoch timestamp `now`.
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at <= now
    }

    /// Remaining seconds until expiration at `now` (`0` if expired).
    pub fn remaining_secs(&self, now: u64) -> u64 {
        self.expires_at.saturating_sub(now)
    }

    /// Format `created_at` as RFC 3339 UTC.
    pub fn created_at_rfc3339(&self) -> String {
        format_utc_rfc3339(self.created_at)
    }

    /// Format `expires_at` as RFC 3339 UTC.
    pub fn expires_at_rfc3339(&self) -> String {
        format_utc_rfc3339(self.expires_at)
    }
}

/// Structured details when a reservation request conflicts with an existing lease.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseConflict {
    pub requested_path: String,
    pub conflicting_lease: Lease,
}

/// Errors produced by lease validation or reservation conflict detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseError {
    InvalidInput(String),
    InvalidPath { raw: String, reason: String },
    Conflict(Vec<LeaseConflict>),
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LeaseError::InvalidInput(msg) => write!(f, "invalid lease input: {msg}"),
            LeaseError::InvalidPath { raw, reason } => {
                write!(f, "invalid lease path '{raw}': {reason}")
            }
            LeaseError::Conflict(conflicts) => {
                write!(f, "lease conflict on {} path(s):", conflicts.len())?;
                for c in conflicts {
                    let mode = if c.conflicting_lease.exclusive {
                        "exclusive"
                    } else {
                        "shared"
                    };
                    write!(
                        f,
                        " '{}' conflicts with {} lease on '{}' held by '{}' (expires {})",
                        c.requested_path,
                        mode,
                        c.conflicting_lease.path,
                        c.conflicting_lease.owner,
                        c.conflicting_lease.expires_at_rfc3339(),
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for LeaseError {}

/// Canonicalize a relative or absolute lexical path for lease matching.
///
/// Rules:
/// - Rejects empty / whitespace-only paths, NUL bytes, control characters, and
///   platform drive prefixes.
/// - Normalizes backslashes to `/`, strips leading `./` and trailing `/`, and
///   collapses redundant separators.
/// - Rejects any `..` traversal that would escape above the root (e.g. `..`,
///   `../secret`, `../../secret`, `src/../../secret`, `/../etc`), while permitting
///   safe internal traversal such as `src/a/../b.rs` -> `src/b.rs`.
pub fn canonicalize_lease_path(raw: &str) -> Result<String, LeaseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LeaseError::InvalidPath {
            raw: raw.to_string(),
            reason: "path must not be empty".to_string(),
        });
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(LeaseError::InvalidPath {
            raw: raw.to_string(),
            reason: "path must not contain NUL or control characters".to_string(),
        });
    }

    let unified = trimmed.replace('\\', "/");

    // Verify component depth before lexical normalization so multi-`..` escapes
    // cannot be silently popped or cancelled.
    let mut depth: usize = 0;
    for comp in Path::new(&unified).components() {
        match comp {
            Component::Prefix(_) => {
                return Err(LeaseError::InvalidPath {
                    raw: raw.to_string(),
                    reason: "platform drive prefixes are not supported".to_string(),
                });
            }
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) => {
                depth += 1;
            }
            Component::ParentDir => {
                if depth == 0 {
                    return Err(LeaseError::InvalidPath {
                        raw: raw.to_string(),
                        reason: "path escapes root via '..'".to_string(),
                    });
                }
                depth -= 1;
            }
        }
    }

    let normalized = normalize_lexical_path(Path::new(&unified));
    let mut s = normalized.to_string_lossy().replace('\\', "/");

    // Strip any trailing slash unless the canonical path is root "/".
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }

    if s.is_empty() {
        return Err(LeaseError::InvalidPath {
            raw: raw.to_string(),
            reason: "normalized path is empty".to_string(),
        });
    }

    Ok(s)
}

/// Returns `true` if two already-canonicalized paths overlap on component boundaries.
///
/// Examples:
/// - `src` and `src/lib.rs` -> `true`
/// - `src/a` and `src/a/b.rs` -> `true`
/// - `src` and `src2` -> `false`
/// - `src/a` and `src/ab` -> `false`
/// - `.` and `src/lib.rs` -> `true` (workspace root contains all relative paths)
/// - `/` and `/src/lib.rs` -> `true` (filesystem root contains all absolute paths)
/// - `/src` and `src` -> `false` (absolute vs relative do not share a root)
pub fn canonical_paths_overlap(a: &str, b: &str) -> bool {
    let a_abs = a.starts_with('/');
    let b_abs = b.starts_with('/');
    if a_abs != b_abs {
        return false;
    }

    let a_segs = path_segments(a);
    let b_segs = path_segments(b);
    a_segs.zip(b_segs).all(|(x, y)| x == y)
}

/// Canonicalize two raw paths and check whether they overlap on component boundaries.
pub fn paths_overlap(a: &str, b: &str) -> Result<bool, LeaseError> {
    let ca = canonicalize_lease_path(a)?;
    let cb = canonicalize_lease_path(b)?;
    Ok(canonical_paths_overlap(&ca, &cb))
}

fn path_segments(canonical: &str) -> impl Iterator<Item = &str> {
    canonical
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
}

/// Remove all expired leases (`expires_at <= now`) and return the pruned entries.
pub fn prune_expired(leases: &mut Vec<Lease>, now: u64) -> Vec<Lease> {
    let mut pruned = Vec::new();
    let mut active = Vec::with_capacity(leases.len());
    for lease in leases.drain(..) {
        if lease.is_expired(now) {
            pruned.push(lease);
        } else {
            active.push(lease);
        }
    }
    *leases = active;
    pruned
}

/// Validate a non-empty owner/agent identifier.
pub fn validate_owner(owner: &str) -> Result<String, LeaseError> {
    let trimmed = owner.trim();
    if trimmed.is_empty() {
        return Err(LeaseError::InvalidInput(
            "owner/agent name must not be empty".to_string(),
        ));
    }
    if trimmed.len() > 128 {
        return Err(LeaseError::InvalidInput(
            "owner/agent name exceeds 128 characters".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(LeaseError::InvalidInput(
            "owner/agent name must not contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Generate a collision-free lease identifier.
pub fn generate_lease_id(owner: &str, canonical_path: &str, now: u64) -> String {
    let seq = LEASE_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seed = format!(
        "lease:{}:{}:{}:{}:{}:{}",
        now,
        nanos,
        std::process::id(),
        seq,
        owner,
        canonical_path
    );
    format!("lse-{}", short_sha256(seed.as_bytes(), 12))
}

/// Atomically evaluate and apply a batch of path reservations against `leases`.
///
/// - Automatically prunes expired leases (`expires_at <= now`) first.
/// - Canonicalizes and deduplicates all requested paths.
/// - Checks all conflicts against other owners before mutating any lease
///   (all-or-nothing transaction).
/// - Two agents may hold overlapping leases if and only if BOTH leases are shared
///   (`exclusive == false`).
/// - Same owner renewing an existing exact path extends/updates its TTL in place.
pub fn apply_reserve(
    leases: &mut Vec<Lease>,
    owner: &str,
    paths: &[String],
    ttl_secs: u64,
    exclusive: bool,
    reason: &str,
    now: u64,
) -> Result<Vec<Lease>, LeaseError> {
    let owner = validate_owner(owner)?;
    if paths.is_empty() {
        return Err(LeaseError::InvalidInput(
            "at least one path is required".to_string(),
        ));
    }
    if ttl_secs == 0 {
        return Err(LeaseError::InvalidInput(
            "ttl_secs must be greater than 0".to_string(),
        ));
    }

    // 1. Canonicalize & deduplicate requested paths (preserving input order).
    let mut canonical_paths = Vec::with_capacity(paths.len());
    let mut seen = HashSet::with_capacity(paths.len());
    for raw in paths {
        let canonical = canonicalize_lease_path(raw)?;
        if seen.insert(canonical.clone()) {
            canonical_paths.push(canonical);
        }
    }

    // 2. Prune expired leases prior to conflict checking.
    prune_expired(leases, now);

    // 3. Detect conflicts against any other owner's active leases.
    let mut conflicts = Vec::new();
    for req_path in &canonical_paths {
        for existing in leases.iter() {
            if existing.owner == owner {
                continue;
            }
            if canonical_paths_overlap(req_path, &existing.path)
                && (exclusive || existing.exclusive)
            {
                conflicts.push(LeaseConflict {
                    requested_path: req_path.clone(),
                    conflicting_lease: existing.clone(),
                });
            }
        }
    }

    if !conflicts.is_empty() {
        return Err(LeaseError::Conflict(conflicts));
    }

    // 4. All paths are clear — apply grants and renewals.
    let expires_at = now.saturating_add(ttl_secs);
    let trimmed_reason = reason.trim();
    let mut granted = Vec::with_capacity(canonical_paths.len());

    for req_path in canonical_paths {
        if let Some(existing) = leases
            .iter_mut()
            .find(|l| l.owner == owner && l.path == req_path)
        {
            existing.expires_at = expires_at;
            existing.exclusive = exclusive;
            if !trimmed_reason.is_empty() {
                existing.reason = trimmed_reason.to_string();
            }
            granted.push(existing.clone());
        } else {
            let lease = Lease {
                id: generate_lease_id(&owner, &req_path, now),
                owner: owner.clone(),
                path: req_path,
                exclusive,
                reason: trimmed_reason.to_string(),
                created_at: now,
                expires_at,
            };
            leases.push(lease.clone());
            granted.push(lease);
        }
    }

    Ok(granted)
}

/// Release leases held by `owner`.
///
/// - Automatically prunes expired leases first.
/// - When `all == true`, releases every active lease owned by `owner`.
/// - Otherwise releases every active lease owned by `owner` whose canonical path
///   matches one of `paths`.
/// - Never modifies leases owned by other agents.
pub fn apply_release(
    leases: &mut Vec<Lease>,
    owner: &str,
    paths: &[String],
    all: bool,
    now: u64,
) -> Result<Vec<Lease>, LeaseError> {
    let owner = validate_owner(owner)?;
    if !all && paths.is_empty() {
        return Err(LeaseError::InvalidInput(
            "specify --all or at least one path to release".to_string(),
        ));
    }

    let targets: HashSet<String> = if all {
        HashSet::new()
    } else {
        let mut set = HashSet::with_capacity(paths.len());
        for raw in paths {
            set.insert(canonicalize_lease_path(raw)?);
        }
        set
    };

    prune_expired(leases, now);

    let mut released = Vec::new();
    let mut remaining = Vec::with_capacity(leases.len());
    for lease in leases.drain(..) {
        let should_release = lease.owner == owner && (all || targets.contains(&lease.path));
        if should_release {
            released.push(lease);
        } else {
            remaining.push(lease);
        }
    }
    *leases = remaining;
    Ok(released)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_relative_and_nested_paths_cleanly() {
        assert_eq!(
            canonicalize_lease_path("./src/lib.rs").unwrap(),
            "src/lib.rs"
        );
        assert_eq!(
            canonicalize_lease_path("src/lib.rs/").unwrap(),
            "src/lib.rs"
        );
        assert_eq!(canonicalize_lease_path("src//a/./b/").unwrap(), "src/a/b");
        assert_eq!(
            canonicalize_lease_path("src/a/../b.rs").unwrap(),
            "src/b.rs"
        );
        assert_eq!(
            canonicalize_lease_path("src\\a\\b.rs").unwrap(),
            "src/a/b.rs"
        );
        assert_eq!(canonicalize_lease_path(".").unwrap(), ".");
        assert_eq!(canonicalize_lease_path("./").unwrap(), ".");
        assert_eq!(canonicalize_lease_path("/var/data/").unwrap(), "/var/data");
        assert_eq!(canonicalize_lease_path("/").unwrap(), "/");
    }

    #[test]
    fn rejects_empty_control_and_parent_escape_paths() {
        for bad in [
            "",
            "   ",
            "..",
            "../outside",
            "../../outside",
            "../../../etc/passwd",
            "src/../../escape",
            "src/../../../escape",
            "/../etc/passwd",
            "src/\0lib.rs",
            "src/\nlib.rs",
        ] {
            let res = canonicalize_lease_path(bad);
            assert!(
                res.is_err(),
                "expected '{bad:?}' to be rejected, got {res:?}"
            );
        }
    }

    #[test]
    fn overlap_respects_component_boundaries() {
        // True overlaps (ancestor/descendant and exact)
        assert!(paths_overlap("src", "src/lib.rs").unwrap());
        assert!(paths_overlap("./src/lib.rs", "src/").unwrap());
        assert!(paths_overlap("src/a", "src/a/b.rs").unwrap());
        assert!(paths_overlap("src/a/b.rs", "src/a").unwrap());
        assert!(paths_overlap("src/lib.rs", "./src/lib.rs").unwrap());
        assert!(paths_overlap(".", "src/lib.rs").unwrap());
        assert!(paths_overlap("src/lib.rs", ".").unwrap());
        assert!(paths_overlap("/", "/src/lib.rs").unwrap());

        // Non-overlaps (prefix trick MUST NOT falsely match)
        assert!(!paths_overlap("src", "src2").unwrap());
        assert!(!paths_overlap("src", "src2/lib.rs").unwrap());
        assert!(!paths_overlap("src/a", "src/ab").unwrap());
        assert!(!paths_overlap("src/a", "src/a_extra/file.rs").unwrap());
        assert!(!paths_overlap("src/lib.rs", "src/main.rs").unwrap());
        assert!(!paths_overlap("tests/a", "src/a").unwrap());
        assert!(!paths_overlap("/src", "src").unwrap());
    }

    #[test]
    fn exclusive_conflict_and_non_overlapping_success() {
        let mut leases = Vec::new();
        let now = 1_700_000_000;

        let granted = apply_reserve(
            &mut leases,
            "agent-alpha",
            &["./src/".to_string()],
            600,
            true,
            "refactor",
            now,
        )
        .unwrap();
        assert_eq!(granted.len(), 1);
        assert_eq!(granted[0].path, "src");
        assert_eq!(granted[0].expires_at, now + 600);

        // Second agent requesting child file MUST conflict.
        let err = apply_reserve(
            &mut leases,
            "agent-beta",
            &["src/lib.rs".to_string()],
            300,
            true,
            "edit",
            now + 10,
        )
        .unwrap_err();
        match err {
            LeaseError::Conflict(conflicts) => {
                assert_eq!(conflicts.len(), 1);
                assert_eq!(conflicts[0].requested_path, "src/lib.rs");
                assert_eq!(conflicts[0].conflicting_lease.owner, "agent-alpha");
                assert_eq!(conflicts[0].conflicting_lease.path, "src");
            }
            other => panic!("expected Conflict, got {other:?}"),
        }

        // Second agent requesting sibling prefix `src2` MUST succeed.
        let beta = apply_reserve(
            &mut leases,
            "agent-beta",
            &["src2/lib.rs".to_string()],
            300,
            true,
            "separate crate",
            now + 10,
        )
        .unwrap();
        assert_eq!(beta.len(), 1);
        assert_eq!(beta[0].path, "src2/lib.rs");
    }

    #[test]
    fn shared_leases_coexist_but_block_exclusive() {
        let mut leases = Vec::new();
        let now = 1_700_000_000;

        apply_reserve(
            &mut leases,
            "reader-1",
            &["src/lib.rs".to_string()],
            300,
            false,
            "reviewing",
            now,
        )
        .unwrap();

        // Another shared lease on parent dir `src` MUST coexist.
        apply_reserve(
            &mut leases,
            "reader-2",
            &["src".to_string()],
            300,
            false,
            "auditing",
            now + 5,
        )
        .unwrap();
        assert_eq!(leases.len(), 2);

        // Exclusive lease from writer MUST conflict with BOTH shared leases.
        let err = apply_reserve(
            &mut leases,
            "writer-1",
            &["src/lib.rs".to_string()],
            300,
            true,
            "patching",
            now + 10,
        )
        .unwrap_err();
        match err {
            LeaseError::Conflict(conflicts) => assert_eq!(conflicts.len(), 2),
            other => panic!("expected Conflict, got {other:?}"),
        }

        // reader-1 trying to upgrade to exclusive while reader-2 holds shared MUST conflict.
        let upgrade_err = apply_reserve(
            &mut leases,
            "reader-1",
            &["src/lib.rs".to_string()],
            300,
            true,
            "upgrading",
            now + 15,
        )
        .unwrap_err();
        assert!(matches!(upgrade_err, LeaseError::Conflict(_)));
    }

    #[test]
    fn exclusive_child_lease_blocks_parent_exclusive_and_shared_requests() {
        let mut leases = Vec::new();
        let now = 1_700_000_000;

        apply_reserve(
            &mut leases,
            "writer-1",
            &["src/a/b.rs".to_string()],
            300,
            true,
            "editing leaf",
            now,
        )
        .unwrap();

        // Another agent requesting parent `src/a` as shared MUST conflict.
        let shared_parent = apply_reserve(
            &mut leases,
            "reader-1",
            &["src/a".to_string()],
            300,
            false,
            "reading dir",
            now + 5,
        );
        assert!(matches!(shared_parent, Err(LeaseError::Conflict(_))));

        // Another agent requesting workspace root `.` MUST conflict.
        let root_req = apply_reserve(
            &mut leases,
            "agent-root",
            &[".".to_string()],
            300,
            true,
            "workspace lock",
            now + 5,
        );
        assert!(matches!(root_req, Err(LeaseError::Conflict(_))));
    }

    #[test]
    fn expired_leases_auto_prune_on_exact_boundary() {
        let mut leases = Vec::new();
        let t0 = 1_700_000_000;

        apply_reserve(
            &mut leases,
            "agent-alpha",
            &["src/lib.rs".to_string()],
            60,
            true,
            "short lock",
            t0,
        )
        .unwrap();

        // At t0 + 59, still active -> conflict.
        let err = apply_reserve(
            &mut leases,
            "agent-beta",
            &["src/lib.rs".to_string()],
            60,
            true,
            "takeover",
            t0 + 59,
        );
        assert!(matches!(err, Err(LeaseError::Conflict(_))));

        // At t0 + 60 (expires_at <= now), automatically pruned -> beta succeeds!
        let granted = apply_reserve(
            &mut leases,
            "agent-beta",
            &["src/lib.rs".to_string()],
            60,
            true,
            "takeover",
            t0 + 60,
        )
        .unwrap();
        assert_eq!(granted.len(), 1);
        assert_eq!(granted[0].owner, "agent-beta");
        assert_eq!(leases.len(), 1);
    }

    #[test]
    fn self_renewal_extends_ttl_without_duplicate_entries() {
        let mut leases = Vec::new();
        let t0 = 1_700_000_000;

        let first = apply_reserve(
            &mut leases,
            "agent-alpha",
            &["src/lib.rs".to_string()],
            100,
            true,
            "initial",
            t0,
        )
        .unwrap();
        let original_id = first[0].id.clone();

        let renewed = apply_reserve(
            &mut leases,
            "agent-alpha",
            &["./src/lib.rs".to_string()],
            200,
            true,
            "extended",
            t0 + 50,
        )
        .unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(renewed[0].id, original_id);
        assert_eq!(renewed[0].created_at, t0);
        assert_eq!(renewed[0].expires_at, t0 + 250);
        assert_eq!(renewed[0].reason, "extended");
    }

    #[test]
    fn batch_reservation_is_all_or_nothing() {
        let mut leases = Vec::new();
        let now = 1_700_000_000;

        apply_reserve(
            &mut leases,
            "agent-alpha",
            &["src/b.rs".to_string()],
            600,
            true,
            "locked b",
            now,
        )
        .unwrap();

        let res = apply_reserve(
            &mut leases,
            "agent-beta",
            &["src/a.rs".to_string(), "src/b.rs".to_string()],
            600,
            true,
            "batch",
            now,
        );
        assert!(matches!(res, Err(LeaseError::Conflict(_))));
        // src/a.rs MUST NOT have been partially granted.
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].owner, "agent-alpha");
    }

    #[test]
    fn release_only_affects_calling_owner() {
        let mut leases = Vec::new();
        let now = 1_700_000_000;

        apply_reserve(
            &mut leases,
            "agent-alpha",
            &["src/a.rs".to_string(), "src/b.rs".to_string()],
            600,
            true,
            "",
            now,
        )
        .unwrap();
        apply_reserve(
            &mut leases,
            "agent-beta",
            &["src/c.rs".to_string()],
            600,
            true,
            "",
            now,
        )
        .unwrap();

        // Beta cannot release alpha's path.
        let released = apply_release(
            &mut leases,
            "agent-beta",
            &["src/a.rs".to_string()],
            false,
            now,
        )
        .unwrap();
        assert!(released.is_empty());
        assert_eq!(leases.len(), 3);

        // Alpha releases specific path.
        let released = apply_release(
            &mut leases,
            "agent-alpha",
            &["./src/a.rs".to_string()],
            false,
            now,
        )
        .unwrap();
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].path, "src/a.rs");
        assert_eq!(leases.len(), 2);

        // Alpha releases all remaining of its own leases.
        let released = apply_release(&mut leases, "agent-alpha", &[], true, now).unwrap();
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].path, "src/b.rs");
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].owner, "agent-beta");
    }
}
