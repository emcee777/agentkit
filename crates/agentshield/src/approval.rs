//! Human-only single-use approval grants.
//!
//! Security properties (fixes dcg Issue #689 by construction):
//! - NO `--yes` / non-interactive bypass flag exists.
//! - Granting an approval requires a real interactive human TTY (`stdin().is_terminal()`
//!   AND `stderr().is_terminal()`) AND refuses execution when agent environment markers
//!   are present (`CLAUDECODE`, `CODEX_THREAD_ID`, `GEMINI_CLI`, `ANTIGRAVITY_*`, `CURSOR_AGENT`).
//! - Every grant is cryptographically bound to `(command_sha256, canonical_cwd, rule_id)`,
//!   expires after a short TTL (default 5 minutes), and is atomically consumed on first use.

use crate::policy::config_dir;
use crate::shell::normalizer::normalize_lexical_path;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_TTL_SECS: u64 = 300;
const MAX_PENDING_ENTRIES: usize = 64;

const AGENT_ENV_MARKERS: &[&str] = &[
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    "CODEX_THREAD_ID",
    "CODEX_SANDBOX",
    "GEMINI_CLI",
    "ANTIGRAVITY_CLI",
    "CURSOR_AGENT",
    "COPILOT_AGENT",
    "CI",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingDenial {
    pub code: String,
    pub command_sha256: String,
    pub command_preview: String,
    pub cwd: String,
    pub rule_id: String,
    pub title: String,
    pub created_at: u64,
    pub expires_at: u64,
    /// Optional first reviewer recorded for two-person (dual-custody) approvals.
    #[serde(default)]
    pub first_approver: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovedGrant {
    pub code: String,
    pub command_sha256: String,
    pub cwd: String,
    pub rule_id: String,
    pub approved_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ApprovalStore {
    #[serde(default)]
    pending: Vec<PendingDenial>,
    #[serde(default)]
    grants: Vec<ApprovedGrant>,
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Deterministic 6-hex-char short code derived from (command_sha256, rule_id).
pub fn short_code_for(command_sha256: &str, rule_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(command_sha256.as_bytes());
    h.update(b":");
    h.update(rule_id.as_bytes());
    let d = h.finalize();
    format!("{:02x}{:02x}{:02x}", d[0], d[1], d[2])
}

fn store_path(home: &Path) -> PathBuf {
    config_dir(home).join("approvals.json")
}

fn load_store(home: &Path) -> ApprovalStore {
    let p = store_path(home);
    let Ok(text) = agentkit_core::fs::read_regular_bounded(&p, 512 * 1024) else {
        return ApprovalStore::default();
    };
    let mut store: ApprovalStore = serde_json::from_str(&text).unwrap_or_default();
    let now = now_epoch_secs();
    store.pending.retain(|e| e.expires_at > now);
    store.grants.retain(|g| g.expires_at > now);
    store
}

fn save_store(home: &Path, store: &ApprovalStore) -> io::Result<()> {
    let dir = config_dir(home);
    fs::create_dir_all(&dir)?;
    let path = store_path(home);
    let json = serde_json::to_string_pretty(store).map_err(io::Error::other)?;
    agentkit_core::fs::write_atomic_mode(&path, json.as_bytes(), Some(0o600))
}

struct ApprovalLock {
    path: PathBuf,
    token: String,
}

impl ApprovalLock {
    fn acquire(home: &Path) -> io::Result<Self> {
        let dir = config_dir(home);
        fs::create_dir_all(&dir)?;
        let path = dir.join(".approvals.lock");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let token = format!("{}:{nanos}", std::process::id());

        for attempt in 0..25 {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut f) => {
                    let _ = f.write_all(token.as_bytes());
                    return Ok(Self { path, token });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::symlink_metadata(&path) {
                        if let Ok(mod_t) = meta.modified() {
                            let stale = match SystemTime::now().duration_since(mod_t) {
                                Ok(age) => age.as_secs() >= 10,
                                Err(fut) => fut.duration().as_secs() > 60,
                            };
                            if stale {
                                let claim = dir.join(format!(
                                    ".approvals.lock.stale.{}.{attempt}",
                                    std::process::id()
                                ));
                                if fs::rename(&path, &claim).is_ok() {
                                    // Re-verify staleness after rename so a freshly-created lock
                                    // from a concurrent holder is restored rather than unlinked.
                                    let still_stale = fs::symlink_metadata(&claim)
                                        .and_then(|m| m.modified())
                                        .map(|m| match SystemTime::now().duration_since(m) {
                                            Ok(age) => age.as_secs() >= 10,
                                            Err(fut) => fut.duration().as_secs() > 60,
                                        })
                                        .unwrap_or(false);
                                    if still_stale {
                                        let _ = fs::remove_file(&claim);
                                    } else {
                                        let _ = fs::hard_link(&claim, &path);
                                        let _ = fs::remove_file(&claim);
                                    }
                                }
                            }
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "timed out acquiring approvals lock",
        ))
    }
}

impl Drop for ApprovalLock {
    fn drop(&mut self) {
        if let Ok(cur) = agentkit_core::fs::read_regular_bounded(&self.path, 256) {
            if cur == self.token {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// Record a blocked command so the human user can review and approve it via `agentshield approve <code>`.
pub fn record_pending_denial(
    home: &Path,
    command: &str,
    command_sha256: &str,
    cwd: &Path,
    rule_id: &str,
    title: &str,
) -> io::Result<String> {
    let _lock = ApprovalLock::acquire(home)?;
    let code = short_code_for(command_sha256, rule_id);
    let now = now_epoch_secs();
    let norm_cwd = normalize_lexical_path(cwd).display().to_string();
    let preview: String = command.chars().take(240).collect();

    let mut store = load_store(home);
    store.pending.retain(|p| p.code != code);
    store.pending.push(PendingDenial {
        code: code.clone(),
        command_sha256: command_sha256.to_string(),
        command_preview: preview,
        cwd: norm_cwd,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        created_at: now,
        expires_at: now + DEFAULT_TTL_SECS,
        first_approver: None,
    });
    if store.pending.len() > MAX_PENDING_ENTRIES {
        let drop_n = store.pending.len() - MAX_PENDING_ENTRIES;
        store.pending.drain(0..drop_n);
    }
    save_store(home, &store)?;
    Ok(code)
}

/// Atomically consume a matching single-use approval grant if valid and unexpired.
pub fn try_consume_approval(
    home: &Path,
    command_sha256: &str,
    cwd: &Path,
    rule_id: &str,
) -> Option<String> {
    let _lock = ApprovalLock::acquire(home).ok()?;
    let mut store = load_store(home);
    let norm_cwd = normalize_lexical_path(cwd).display().to_string();
    let now = now_epoch_secs();

    let pos = store.grants.iter().position(|g| {
        g.command_sha256 == command_sha256
            && g.cwd == norm_cwd
            && g.rule_id == rule_id
            && g.expires_at > now
    })?;

    let grant = store.grants.remove(pos);
    let _ = save_store(home, &store);
    Some(grant.code)
}

/// Detect whether the current process appears to be running inside an AI agent environment.
pub fn detect_agent_env() -> Option<&'static str> {
    for &var in AGENT_ENV_MARKERS {
        if let Ok(val) = std::env::var(var) {
            if !val.trim().is_empty() && val != "0" && !val.eq_ignore_ascii_case("false") {
                return Some(var);
            }
        }
    }
    None
}

/// Interactive human-only terminal approval flow.
/// Refuses non-TTY stdin/stderr and refuses execution from agent environments.
pub fn approve_interactive(
    home: &Path,
    code: &str,
    ttl_secs: u64,
) -> Result<ApprovedGrant, String> {
    if let Some(env_var) = detect_agent_env() {
        return Err(format!(
            "Refused: detected agent/automation environment variable '{env_var}'. Only a human operator in an interactive terminal may approve blocked commands."
        ));
    }
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(
            "Refused: interactive terminal (TTY) required. Agents and non-interactive pipes cannot self-approve blocked commands."
                .to_string(),
        );
    }

    let store = load_store(home);
    let code_norm = code.trim().to_ascii_lowercase();
    let Some(idx) = store
        .pending
        .iter()
        .position(|p| p.code.eq_ignore_ascii_case(&code_norm))
    else {
        return Err(format!(
            "No unexpired pending denial found for code '{code_norm}'."
        ));
    };

    let pending = store.pending[idx].clone();
    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    eprintln!("  AgentShield Single-Use Approval Review");
    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    eprintln!("  Code:    {}", pending.code);
    eprintln!("  Rule:    {} ({})", pending.rule_id, pending.title);
    eprintln!("  CWD:     {}", pending.cwd);
    eprintln!("  Command: {}", pending.command_preview);
    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    eprint!(
        "Type the exact code '{}' to grant ONE execution (expires in {}s): ",
        pending.code, ttl_secs
    );
    let _ = io::stderr().flush();

    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read confirmation: {e}"))?;
    if !line.trim().eq_ignore_ascii_case(&pending.code) {
        return Err("Confirmation code did not match. Command remains blocked.".to_string());
    }

    let _lock = ApprovalLock::acquire(home).map_err(|e| format!("failed to lock store: {e}"))?;
    let mut store = load_store(home);
    let Some(locked_idx) = store
        .pending
        .iter()
        .position(|p| p.code.eq_ignore_ascii_case(&code_norm))
    else {
        return Err(format!(
            "Pending denial for code '{code_norm}' expired or was already handled."
        ));
    };
    let locked_pending = store.pending.remove(locked_idx);
    let now = now_epoch_secs();
    let grant = ApprovedGrant {
        code: locked_pending.code,
        command_sha256: locked_pending.command_sha256,
        cwd: locked_pending.cwd,
        rule_id: locked_pending.rule_id,
        approved_at: now,
        expires_at: now + ttl_secs.min(3600),
    };
    store.grants.retain(|g| g.code != grant.code);
    store.grants.push(grant.clone());
    save_store(home, &store).map_err(|e| format!("failed to save approval grant: {e}"))?;
    Ok(grant)
}

/// Record a peer sign-off for two-person (dual-custody) approval workflows.
/// Requires two distinct reviewer identities (`reviewer_a != reviewer_b`).
pub fn apply_peer_signoff(
    home: &Path,
    code: &str,
    reviewer: &str,
    ttl_secs: u64,
) -> Result<Option<ApprovedGrant>, String> {
    let reviewer = reviewer.trim();
    if reviewer.is_empty() {
        return Err("reviewer identity cannot be empty".to_string());
    }
    let _lock = ApprovalLock::acquire(home).map_err(|e| format!("failed to lock store: {e}"))?;
    let mut store = load_store(home);
    let code_norm = code.trim().to_ascii_lowercase();
    let Some(idx) = store
        .pending
        .iter()
        .position(|p| p.code.eq_ignore_ascii_case(&code_norm))
    else {
        return Err(format!(
            "No unexpired pending denial found for code '{code_norm}'."
        ));
    };

    if let Some(first) = &store.pending[idx].first_approver {
        if first.eq_ignore_ascii_case(reviewer) {
            return Err(format!(
                "Two-person rule violation: reviewer '{reviewer}' already signed off; a second distinct reviewer is required."
            ));
        }
        let pending = store.pending.remove(idx);
        let now = now_epoch_secs();
        let grant = ApprovedGrant {
            code: pending.code,
            command_sha256: pending.command_sha256,
            cwd: pending.cwd,
            rule_id: pending.rule_id,
            approved_at: now,
            expires_at: now + ttl_secs.min(3600),
        };
        store.grants.retain(|g| g.code != grant.code);
        store.grants.push(grant.clone());
        save_store(home, &store).map_err(|e| format!("failed to save approval grant: {e}"))?;
        Ok(Some(grant))
    } else {
        store.pending[idx].first_approver = Some(reviewer.to_string());
        save_store(home, &store).map_err(|e| format!("failed to save first sign-off: {e}"))?;
        Ok(None)
    }
}

pub fn list_pending(home: &Path) -> Vec<PendingDenial> {
    load_store(home).pending
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_person_rule_requires_two_distinct_reviewers() {
        let tmp_home =
            std::env::temp_dir().join(format!("agentshield-2p-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_home);
        let cwd = PathBuf::from("/tmp/repo");
        let code = record_pending_denial(
            &tmp_home,
            "terraform destroy",
            "hash999",
            &cwd,
            "iac.terraform-destroy",
            "Terraform destroy",
        )
        .unwrap();

        // First reviewer records sign-off -> not yet granted
        assert!(
            apply_peer_signoff(&tmp_home, &code, "alice", 300)
                .unwrap()
                .is_none()
        );
        // Same reviewer cannot self-countersign
        assert!(apply_peer_signoff(&tmp_home, &code, "alice", 300).is_err());
        // Distinct second reviewer activates single-use grant
        let grant = apply_peer_signoff(&tmp_home, &code, "bob", 300)
            .unwrap()
            .expect("second reviewer must unlock grant");
        assert_eq!(grant.code, code);
        assert!(
            try_consume_approval(&tmp_home, "hash999", &cwd, "iac.terraform-destroy").is_some()
        );
        let _ = fs::remove_dir_all(&tmp_home);
    }

    #[test]
    fn approval_grant_is_cwd_bound_and_single_use() {
        let tmp_home =
            std::env::temp_dir().join(format!("agentshield-approval-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_home);
        let cwd1 = PathBuf::from("/workspace/repo-a");
        let cwd2 = PathBuf::from("/workspace/repo-b");
        let hash = "abc123";
        let rule = "git.reset-hard";

        let now = now_epoch_secs();
        let store = ApprovalStore {
            pending: Vec::new(),
            grants: vec![ApprovedGrant {
                code: "123456".to_string(),
                command_sha256: hash.to_string(),
                cwd: normalize_lexical_path(&cwd1).display().to_string(),
                rule_id: rule.to_string(),
                approved_at: now,
                expires_at: now + 300,
            }],
        };
        save_store(&tmp_home, &store).unwrap();

        // Wrong CWD MUST NOT match or consume
        assert!(try_consume_approval(&tmp_home, hash, &cwd2, rule).is_none());
        // Exact (hash, cwd, rule) succeeds ONCE
        assert_eq!(
            try_consume_approval(&tmp_home, hash, &cwd1, rule).as_deref(),
            Some("123456")
        );
        // Second execution MUST fail (single-use atomic consumption!)
        assert!(try_consume_approval(&tmp_home, hash, &cwd1, rule).is_none());

        let _ = fs::remove_dir_all(&tmp_home);
    }
}
