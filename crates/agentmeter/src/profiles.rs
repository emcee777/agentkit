//! Safe multi-profile auth & settings switcher for Claude, Codex, and Gemini.
//!
//! Snapshots allowlisted auth/settings files atomically (`write_atomic_mode(..., Some(0o600))`)
//! under `~/.config/agentmeter/profiles/<provider>/<name>/` so credentials never exist
//! transiently at `0644`. Enforces symlink rejection across parent directories, non-destructive
//! staging swaps, strict SHA-256 integrity verification on restore, and stale credential cleanup.
//! Never outputs raw credential contents, API keys, or OAuth tokens to stdout, stderr, or manifests.

use agentkit_core::fs::{config_dir_for, write_atomic_mode};
use agentkit_core::time_hash::{format_utc_rfc3339, now_epoch_secs, short_sha256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_PROFILE_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROFILE_NAME_LEN: usize = 64;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Supported agent providers for profile snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileProvider {
    Claude,
    Codex,
    Gemini,
}

impl ProfileProvider {
    pub fn all() -> &'static [ProfileProvider] {
        &[
            ProfileProvider::Claude,
            ProfileProvider::Codex,
            ProfileProvider::Gemini,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ProfileProvider::Claude => "claude",
            ProfileProvider::Codex => "codex",
            ProfileProvider::Gemini => "gemini",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(ProfileProvider::Claude),
            "codex" | "codex-cli" => Ok(ProfileProvider::Codex),
            "gemini" | "gemini-cli" => Ok(ProfileProvider::Gemini),
            other => Err(format!(
                "unsupported profile provider '{other}': expected one of claude, codex, gemini"
            )),
        }
    }

    /// Fixed allowlist of relative auth/settings file paths under `$HOME`.
    pub fn allowlisted_files(&self) -> &'static [&'static str] {
        match self {
            ProfileProvider::Claude => &[
                ".claude/.credentials.json",
                ".claude/settings.json",
                ".claude/settings.local.json",
                ".claude.json",
            ],
            ProfileProvider::Codex => &[".codex/auth.json", ".codex/config.toml"],
            ProfileProvider::Gemini => &[
                ".gemini/oauth_creds.json",
                ".gemini/google_accounts.json",
                ".gemini/settings.json",
            ],
        }
    }
}

/// Safe metadata entry for a single captured file (zero secret content).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileFileMeta {
    pub rel_path: String,
    pub sha256_short: String,
    pub size_bytes: u64,
}

/// Persisted snapshot manifest stored alongside captured files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileManifest {
    pub provider: ProfileProvider,
    pub name: String,
    pub saved_at: String,
    /// 64-character lowercase hex SHA-256 fingerprint over all captured files.
    pub fingerprint: String,
    pub file_count: usize,
    pub files: Vec<ProfileFileMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveRecord {
    provider: ProfileProvider,
    active_profile: String,
    fingerprint: String,
    switched_at: String,
}

/// Public summary of a stored profile (safe for stdout/JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub provider: ProfileProvider,
    pub name: String,
    pub fingerprint: String,
    pub file_count: usize,
    pub saved_at: String,
    pub active: bool,
    pub live_matches: bool,
}

/// Public live status for a provider (safe for stdout/JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderProfileStatus {
    pub provider: ProfileProvider,
    pub active_profile: Option<String>,
    pub live_fingerprint: Option<String>,
    pub live_file_count: usize,
    pub matched_profile: Option<String>,
    pub drifted: bool,
    pub saved_profile_count: usize,
}

/// Result of saving, activating, or deleting a profile (safe metadata only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileOpResult {
    pub action: String,
    pub provider: ProfileProvider,
    pub name: String,
    pub fingerprint: Option<String>,
    pub file_count: usize,
    pub active: bool,
}

/// Default profile store directory: `~/.config/agentmeter/profiles`.
pub fn default_profile_store(home: &Path) -> PathBuf {
    config_dir_for("agentmeter", home).join("profiles")
}

/// Validate a profile name against path traversal and unsafe characters.
pub fn validate_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_PROFILE_NAME_LEN {
        return Err(format!(
            "invalid profile name '{name}': must be 1..={MAX_PROFILE_NAME_LEN} characters"
        ));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "invalid profile name '{name}': must start with an ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(format!(
            "invalid profile name '{name}': only ASCII letters, digits, '-' and '_' are allowed"
        ));
    }
    Ok(())
}

/// Save a provider's live auth/settings files under `<store>/<provider>/<name>/`
/// via non-destructive staging and atomic `0600` creation.
pub fn save_profile(
    store: &Path,
    home: &Path,
    provider: ProfileProvider,
    name: &str,
) -> Result<ProfileOpResult, String> {
    validate_profile_name(name)?;

    let live_files = read_live_allowlisted_files(home, provider)?;
    if live_files.is_empty() {
        return Err(format!(
            "no auth or settings files found for provider '{}' under '{}'",
            provider.as_str(),
            home.display()
        ));
    }

    reject_symlink_ancestors(store)?;
    reject_if_symlink(store)?;
    ensure_owner_only_dir(store)?;

    let provider_dir = store.join(provider.as_str());
    reject_if_symlink(&provider_dir)?;
    ensure_owner_only_dir(&provider_dir)?;

    let profile_dir = provider_dir.join(name);
    reject_if_symlink(&profile_dir)?;
    ensure_owner_only_dir(&profile_dir)?;

    let files_dir = profile_dir.join("files");
    reject_if_symlink(&files_dir)?;

    let token = unique_stage_token();
    let staging_root = profile_dir.join(format!(".staging-{token}"));
    let staging_files = staging_root.join("files");
    ensure_owner_only_dir(&staging_root)?;
    ensure_owner_only_dir(&staging_files)?;

    let stage_result = (|| -> Result<ProfileManifest, String> {
        let fingerprint = compute_combined_fingerprint(&live_files);
        let mut file_metas = Vec::with_capacity(live_files.len());

        for (rel_path, bytes) in &live_files {
            if let Some(rel_parent) = Path::new(rel_path).parent() {
                if !rel_parent.as_os_str().is_empty() {
                    ensure_owner_only_dir_chain(&staging_files, rel_parent)?;
                }
            }
            let dest = staging_files.join(rel_path);
            write_atomic_mode(&dest, bytes, Some(0o600)).map_err(|e| {
                format!("failed to atomically write 0600 snapshot file '{rel_path}': {e}")
            })?;

            file_metas.push(ProfileFileMeta {
                rel_path: (*rel_path).to_string(),
                sha256_short: short_sha256(bytes, 64),
                size_bytes: bytes.len() as u64,
            });
        }

        Ok(ProfileManifest {
            provider,
            name: name.to_string(),
            saved_at: format_utc_rfc3339(now_epoch_secs()),
            fingerprint,
            file_count: file_metas.len(),
            files: file_metas,
        })
    })();

    let manifest = match stage_result {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging_root);
            return Err(e);
        }
    };

    let manifest_bytes = match serde_json::to_vec_pretty(&manifest) {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_dir_all(&staging_root);
            return Err(format!("failed to serialize profile manifest: {e}"));
        }
    };

    // Swap staged files into place non-destructively, rolling back if swap or manifest write fails.
    let backup_files = profile_dir.join(format!(".backup-{token}"));
    let had_existing_files = files_dir.exists();
    if had_existing_files {
        if let Err(e) = fs::rename(&files_dir, &backup_files) {
            let _ = fs::remove_dir_all(&staging_root);
            return Err(format!(
                "failed to back up previous snapshot directory: {e}"
            ));
        }
    }

    if let Err(e) = fs::rename(&staging_files, &files_dir) {
        if had_existing_files {
            let _ = fs::rename(&backup_files, &files_dir);
        }
        let _ = fs::remove_dir_all(&staging_root);
        return Err(format!("failed to commit staged snapshot directory: {e}"));
    }

    let manifest_path = profile_dir.join("manifest.json");
    if let Err(e) = write_atomic_mode(&manifest_path, &manifest_bytes, Some(0o600)) {
        // Restore previous files directory so the existing snapshot remains intact.
        let _ = fs::remove_dir_all(&files_dir);
        if had_existing_files {
            let _ = fs::rename(&backup_files, &files_dir);
        }
        let _ = fs::remove_dir_all(&staging_root);
        return Err(format!("failed to write 0600 profile manifest: {e}"));
    }

    let _ = fs::remove_dir_all(&staging_root);
    if had_existing_files {
        let _ = fs::remove_dir_all(&backup_files);
    }

    let active = read_active_record(store, provider)
        .map(|a| a.active_profile == name)
        .unwrap_or(false);

    Ok(ProfileOpResult {
        action: "save".to_string(),
        provider,
        name: name.to_string(),
        fingerprint: Some(manifest.fingerprint),
        file_count: manifest.file_count,
        active,
    })
}

/// Restore a saved profile's files atomically into `$HOME` with `0600` creation permissions,
/// verifying manifest & per-file SHA-256 integrity, rejecting symlinks on parent directories,
/// and removing stale allowlisted credentials not present in the target snapshot.
pub fn use_profile(
    store: &Path,
    home: &Path,
    provider: ProfileProvider,
    name: &str,
) -> Result<ProfileOpResult, String> {
    validate_profile_name(name)?;

    reject_if_symlink(store)?;
    let provider_dir = store.join(provider.as_str());
    reject_if_symlink(&provider_dir)?;
    let profile_dir = provider_dir.join(name);
    reject_if_symlink(&profile_dir)?;

    let manifest = read_manifest(&profile_dir)?;
    if manifest.provider != provider || manifest.name != name {
        return Err(format!(
            "profile manifest mismatch for '{}/{}'",
            provider.as_str(),
            name
        ));
    }
    if manifest.file_count != manifest.files.len() {
        return Err(format!(
            "profile manifest integrity failure for '{}/{}': file_count ({}) does not match files length ({})",
            provider.as_str(),
            name,
            manifest.file_count,
            manifest.files.len()
        ));
    }

    let allowlist = provider.allowlisted_files();
    let files_dir = profile_dir.join("files");
    reject_if_symlink(&files_dir)?;

    // Pre-read and verify EVERY snapshot file (allowlist, no symlinks, size, SHA-256, combined fingerprint)
    // before touching any live file in `$HOME`.
    let mut staged: Vec<(&'static str, Vec<u8>)> = Vec::with_capacity(manifest.files.len());
    let mut seen_paths: HashSet<&'static str> = HashSet::with_capacity(manifest.files.len());
    for meta in &manifest.files {
        let Some(&canonical_rel) = allowlist.iter().find(|&&p| p == meta.rel_path) else {
            return Err(format!(
                "refusing non-allowlisted file '{}' in profile manifest",
                meta.rel_path
            ));
        };
        if !seen_paths.insert(canonical_rel) {
            return Err(format!(
                "profile manifest contains duplicate file entry '{canonical_rel}'"
            ));
        }

        reject_symlinks_under(&files_dir, Path::new(canonical_rel))?;
        let src = files_dir.join(canonical_rel);
        let bytes = read_regular_bytes_bounded(&src, MAX_PROFILE_FILE_BYTES)?;

        if bytes.len() as u64 != meta.size_bytes {
            return Err(format!(
                "integrity check failed for snapshot file '{canonical_rel}': size mismatch (expected {} bytes, got {} bytes)",
                meta.size_bytes,
                bytes.len()
            ));
        }
        let expected_len = meta.sha256_short.len();
        let actual_hash = if expected_len == 64 {
            short_sha256(&bytes, 64)
        } else {
            short_sha256(&bytes, 8)
        };
        if actual_hash != meta.sha256_short {
            return Err(format!(
                "integrity check failed for snapshot file '{canonical_rel}': sha256 mismatch (expected {}, got {actual_hash})",
                meta.sha256_short
            ));
        }

        staged.push((canonical_rel, bytes));
    }

    if staged.is_empty() {
        return Err(format!(
            "profile '{}/{}' contains zero files",
            provider.as_str(),
            name
        ));
    }

    let verified_fp = compute_combined_fingerprint(&staged);
    if verified_fp != manifest.fingerprint {
        return Err(format!(
            "integrity check failed for profile '{}/{}': combined fingerprint mismatch (expected {}, got {verified_fp})",
            provider.as_str(),
            name,
            manifest.fingerprint
        ));
    }

    // Validate ALL live allowlisted paths & intermediate parent directories under `$HOME`
    // before mutating anything so a symlink at `$HOME/.codex` or `$HOME/.claude` fails cleanly.
    reject_if_symlink(home)?;
    for &rel_path in allowlist {
        reject_symlinks_under(home, Path::new(rel_path))?;
    }

    // Atomically write each restored file with `0600` creation permissions.
    for (rel_path, bytes) in &staged {
        if let Some(rel_parent) = Path::new(rel_path).parent() {
            if !rel_parent.as_os_str().is_empty() {
                ensure_live_parent_dirs(home, rel_parent)?;
            }
        }
        let live_dest = home.join(rel_path);
        write_atomic_mode(&live_dest, bytes, Some(0o600))
            .map_err(|e| format!("failed to restore '{rel_path}' with 0600 permissions: {e}"))?;
    }

    // Remove stale allowlisted live files not present in the target profile snapshot so old
    // credentials do not remain active alongside the switched profile.
    for &rel_path in allowlist {
        if seen_paths.contains(rel_path) {
            continue;
        }
        let stale_path = home.join(rel_path);
        match fs::symlink_metadata(&stale_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(format!(
                        "refusing to remove non-regular stale path '{}'",
                        stale_path.display()
                    ));
                }
                fs::remove_file(&stale_path)
                    .map_err(|e| format!("failed to remove stale credential '{rel_path}': {e}"))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!("cannot inspect stale credential '{rel_path}': {e}"));
            }
        }
    }

    let active_rec = ActiveRecord {
        provider,
        active_profile: name.to_string(),
        fingerprint: verified_fp.clone(),
        switched_at: format_utc_rfc3339(now_epoch_secs()),
    };
    let active_bytes = serde_json::to_vec_pretty(&active_rec)
        .map_err(|e| format!("failed to serialize active profile record: {e}"))?;
    let active_path = provider_dir.join("active.json");
    reject_if_symlink(&active_path)?;
    write_atomic_mode(&active_path, &active_bytes, Some(0o600))
        .map_err(|e| format!("failed to update 0600 active profile pointer: {e}"))?;

    Ok(ProfileOpResult {
        action: "use".to_string(),
        provider,
        name: name.to_string(),
        fingerprint: Some(verified_fp),
        file_count: staged.len(),
        active: true,
    })
}

/// Delete a saved profile snapshot (leaving live `$HOME` files untouched).
pub fn delete_profile(
    store: &Path,
    provider: ProfileProvider,
    name: &str,
) -> Result<ProfileOpResult, String> {
    validate_profile_name(name)?;
    reject_if_symlink(store)?;
    let provider_dir = store.join(provider.as_str());
    reject_if_symlink(&provider_dir)?;
    let profile_dir = provider_dir.join(name);
    reject_if_symlink(&profile_dir)?;

    if !profile_dir.exists() {
        return Err(format!(
            "profile '{}/{}' does not exist",
            provider.as_str(),
            name
        ));
    }

    let old_manifest = read_manifest(&profile_dir).ok();
    fs::remove_dir_all(&profile_dir).map_err(|e| {
        format!(
            "failed to delete profile '{}/{}': {e}",
            provider.as_str(),
            name
        )
    })?;

    if let Some(active) = read_active_record(store, provider) {
        if active.active_profile == name {
            let active_path = provider_dir.join("active.json");
            let _ = fs::remove_file(active_path);
        }
    }

    Ok(ProfileOpResult {
        action: "delete".to_string(),
        provider,
        name: name.to_string(),
        fingerprint: old_manifest.as_ref().map(|m| m.fingerprint.clone()),
        file_count: old_manifest.map(|m| m.file_count).unwrap_or(0),
        active: false,
    })
}

/// List saved profiles for one or all providers (safe metadata only).
pub fn list_profiles(
    store: &Path,
    home: &Path,
    provider_filter: Option<ProfileProvider>,
) -> Result<Vec<ProfileSummary>, String> {
    reject_if_symlink(store)?;

    let providers: Vec<ProfileProvider> = match provider_filter {
        Some(p) => vec![p],
        None => ProfileProvider::all().to_vec(),
    };

    let mut out = Vec::new();
    for provider in providers {
        let provider_dir = store.join(provider.as_str());
        if !provider_dir.exists() {
            continue;
        }
        reject_if_symlink(&provider_dir)?;

        let active_name = read_active_record(store, provider).map(|a| a.active_profile);
        let live_fp = compute_live_fingerprint(home, provider)?;

        let entries = fs::read_dir(&provider_dir)
            .map_err(|e| format!("failed to list profiles for '{}': {e}", provider.as_str()))?;
        let mut manifests = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.file_type().is_dir() {
                    if let Ok(m) = read_manifest(&path) {
                        manifests.push(m);
                    }
                }
            }
        }
        manifests.sort_by(|a, b| a.name.cmp(&b.name));

        for m in manifests {
            let active = active_name.as_deref() == Some(m.name.as_str());
            let live_matches = live_fp.as_deref() == Some(m.fingerprint.as_str());
            out.push(ProfileSummary {
                provider,
                name: m.name,
                fingerprint: m.fingerprint,
                file_count: m.file_count,
                saved_at: m.saved_at,
                active,
                live_matches,
            });
        }
    }

    Ok(out)
}

/// Inspect active and live fingerprint status for one or all providers (zero secret leakage).
pub fn profile_status(
    store: &Path,
    home: &Path,
    provider_filter: Option<ProfileProvider>,
) -> Result<Vec<ProviderProfileStatus>, String> {
    let providers: Vec<ProfileProvider> = match provider_filter {
        Some(p) => vec![p],
        None => ProfileProvider::all().to_vec(),
    };

    let mut results = Vec::with_capacity(providers.len());
    for provider in providers {
        let live_files = read_live_allowlisted_files(home, provider)?;
        let live_file_count = live_files.len();
        let live_fingerprint = if live_files.is_empty() {
            None
        } else {
            Some(compute_combined_fingerprint(&live_files))
        };

        let active_rec = read_active_record(store, provider);
        let saved = list_profiles(store, home, Some(provider))?;
        let matched_profile = live_fingerprint.as_ref().and_then(|fp| {
            saved
                .iter()
                .find(|s| &s.fingerprint == fp)
                .map(|s| s.name.clone())
        });

        let drifted = match (&active_rec, &live_fingerprint) {
            (Some(a), Some(live)) => a.fingerprint != *live,
            (Some(_), None) => true,
            (None, _) => false,
        };

        results.push(ProviderProfileStatus {
            provider,
            active_profile: active_rec.map(|a| a.active_profile),
            live_fingerprint,
            live_file_count,
            matched_profile,
            drifted,
            saved_profile_count: saved.len(),
        });
    }

    Ok(results)
}

/// Audit Unix file and directory permissions across the profile store, flagging any
/// symlink, any file looser than `0600`, or any directory looser than `0700`.
pub fn audit_store_permissions(store: &Path) -> Vec<String> {
    let mut insecure = Vec::new();
    if fs::symlink_metadata(store).is_err() {
        return insecure;
    }
    collect_insecure_entries(store, 0, &mut insecure);
    insecure.sort();
    insecure
}

fn collect_insecure_entries(path: &Path, depth: usize, out: &mut Vec<String>) {
    if depth > 8 {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        out.push(format!("{} (symlink)", path.display()));
        return;
    }
    if meta.file_type().is_file() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                out.push(format!(
                    "{} (mode {:04o}, expected 0600)",
                    path.display(),
                    mode
                ));
            }
        }
        return;
    }
    if meta.file_type().is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                out.push(format!(
                    "{} (directory mode {:04o}, expected 0700)",
                    path.display(),
                    mode
                ));
            }
        }
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                collect_insecure_entries(&entry.path(), depth + 1, out);
            }
        }
    }
}

fn read_live_allowlisted_files(
    home: &Path,
    provider: ProfileProvider,
) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    reject_if_symlink(home)?;
    let mut out = Vec::new();
    for &rel_path in provider.allowlisted_files() {
        reject_symlinks_under(home, Path::new(rel_path))?;
        let full = home.join(rel_path);
        match fs::symlink_metadata(&full) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(format!(
                        "refusing non-regular live file '{}' (symlink, directory, or device)",
                        full.display()
                    ));
                }
                let bytes = read_regular_bytes_bounded(&full, MAX_PROFILE_FILE_BYTES)?;
                out.push((rel_path, bytes));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(format!("cannot stat live file '{}': {e}", full.display()));
            }
        }
    }
    Ok(out)
}

fn compute_live_fingerprint(
    home: &Path,
    provider: ProfileProvider,
) -> Result<Option<String>, String> {
    let live = read_live_allowlisted_files(home, provider)?;
    if live.is_empty() {
        Ok(None)
    } else {
        Ok(Some(compute_combined_fingerprint(&live)))
    }
}

fn compute_combined_fingerprint(files: &[(&str, Vec<u8>)]) -> String {
    let mut sorted: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (*p, b.as_slice())).collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut hasher = Sha256::new();
    for (rel, bytes) in sorted {
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest.iter() {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn read_manifest(profile_dir: &Path) -> Result<ProfileManifest, String> {
    reject_if_symlink(profile_dir)?;
    let manifest_path = profile_dir.join("manifest.json");
    let bytes = read_regular_bytes_bounded(&manifest_path, 256 * 1024)?;
    serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "invalid profile manifest '{}': {e}",
            manifest_path.display()
        )
    })
}

fn read_active_record(store: &Path, provider: ProfileProvider) -> Option<ActiveRecord> {
    reject_if_symlink(store).ok()?;
    let provider_dir = store.join(provider.as_str());
    reject_if_symlink(&provider_dir).ok()?;
    let path = provider_dir.join("active.json");
    let bytes = read_regular_bytes_bounded(&path, 64 * 1024).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn read_regular_bytes_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular file '{}' (symlink, FIFO, directory, or device)",
            path.display()
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "file '{}' ({} bytes) exceeds maximum {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let f = File::open(path).map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let fd_meta = f
        .metadata()
        .map_err(|e| format!("cannot fstat '{}': {e}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular open file '{}' (symlink/FIFO race detected)",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeded {} byte limit while reading",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

fn reject_if_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(format!("refusing symlink path '{}'", path.display()))
            } else {
                Ok(())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat '{}': {e}", path.display())),
    }
}

/// Verify that neither `base` nor any existing component along `base/rel` is a symlink,
/// and that every existing intermediate parent component is a real directory.
fn reject_symlinks_under(base: &Path, rel: &Path) -> Result<(), String> {
    reject_if_symlink(base)?;
    let components: Vec<Component<'_>> = rel.components().collect();
    let mut cur = base.to_path_buf();
    for (idx, comp) in components.iter().enumerate() {
        match comp {
            Component::Normal(seg) => cur.push(seg),
            Component::CurDir => continue,
            _ => {
                return Err(format!(
                    "refusing non-relative path component in '{}'",
                    rel.display()
                ));
            }
        }
        let is_last = idx + 1 == components.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlink path component '{}'",
                        cur.display()
                    ));
                }
                if !is_last && !meta.file_type().is_dir() {
                    return Err(format!(
                        "expected directory at intermediate path '{}'",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(format!("cannot stat '{}': {e}", cur.display())),
        }
    }
    Ok(())
}

fn reject_symlink_ancestors(path: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => cur.push(".."),
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        #[cfg(target_os = "macos")]
                        if matches!(cur.to_str(), Some("/var") | Some("/tmp") | Some("/etc")) {
                            continue;
                        }
                        return Err(format!(
                            "refusing symlink ancestor directory '{}'",
                            cur.display()
                        ));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(format!(
                            "ancestor path component '{}' is not a directory",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn ensure_owner_only_dir(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlink directory '{}'", dir.display()));
            }
            if !meta.file_type().is_dir() {
                return Err(format!(
                    "expected directory at '{}', found non-directory",
                    dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut cur = PathBuf::new();
            for comp in dir.components() {
                match comp {
                    Component::Prefix(p) => cur.push(p.as_os_str()),
                    Component::RootDir => cur.push(Path::new("/")),
                    Component::CurDir => {}
                    Component::ParentDir => cur.push(".."),
                    Component::Normal(seg) => {
                        cur.push(seg);
                        if fs::symlink_metadata(&cur).is_err() {
                            fs::create_dir(&cur).map_err(|e| {
                                format!("cannot create directory '{}': {e}", cur.display())
                            })?;
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))
                                    .map_err(|e| {
                                        format!(
                                            "failed to set 0700 permissions on directory '{}': {e}",
                                            cur.display()
                                        )
                                    })?;
                            }
                        }
                    }
                }
            }
        }
        Err(e) => return Err(format!("cannot stat directory '{}': {e}", dir.display())),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "failed to set 0700 permissions on directory '{}': {e}",
                dir.display()
            )
        })?;
    }
    Ok(())
}

fn ensure_owner_only_dir_chain(base: &Path, rel_dir: &Path) -> Result<(), String> {
    reject_if_symlink(base)?;
    let mut cur = base.to_path_buf();
    for comp in rel_dir.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                ensure_owner_only_dir(&cur)?;
            }
            Component::CurDir => continue,
            _ => {
                return Err(format!(
                    "refusing non-relative directory component in '{}'",
                    rel_dir.display()
                ));
            }
        }
    }
    Ok(())
}

/// Create missing parent directories under `$HOME` (e.g., `.codex`, `.claude`, `.gemini`)
/// with `0700` permissions while rejecting any symlink component and without modifying `$HOME`.
fn ensure_live_parent_dirs(home: &Path, rel_dir: &Path) -> Result<(), String> {
    reject_if_symlink(home)?;
    let mut cur = home.to_path_buf();
    for comp in rel_dir.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!("refusing symlink directory '{}'", cur.display()));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(format!(
                                "expected directory at '{}', found non-directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&cur).map_err(|e| {
                            format!("cannot create directory '{}': {e}", cur.display())
                        })?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            fs::set_permissions(&cur, fs::Permissions::from_mode(0o700)).map_err(
                                |e| {
                                    format!(
                                        "failed to set 0700 permissions on directory '{}': {e}",
                                        cur.display()
                                    )
                                },
                            )?;
                        }
                    }
                    Err(e) => return Err(format!("cannot stat '{}': {e}", cur.display())),
                }
            }
            Component::CurDir => continue,
            _ => {
                return Err(format!(
                    "refusing non-relative directory component in '{}'",
                    rel_dir.display()
                ));
            }
        }
    }
    Ok(())
}

fn unique_stage_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{seq}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentmeter-profiles-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_unsafe_profile_names() {
        assert!(validate_profile_name("work-main_1").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../escape").is_err());
        assert!(validate_profile_name("a/b").is_err());
        assert!(validate_profile_name(".hidden").is_err());
        assert!(validate_profile_name("bad name").is_err());
    }

    #[test]
    fn save_switch_status_delete_and_owner_only_permissions() {
        let root = make_temp_dir("lifecycle");
        let home = root.join("home");
        let store = root.join("store");
        fs::create_dir_all(home.join(".codex")).unwrap();

        let secret_a = r#"{"OPENAI_API_KEY":"sk-synthetic-CANARY-ALPHA-1111"}"#;
        let secret_b = r#"{"OPENAI_API_KEY":"sk-synthetic-CANARY-BETA-2222"}"#;

        fs::write(home.join(".codex").join("auth.json"), secret_a).unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            "model = \"gpt-5-codex\"\n",
        )
        .unwrap();

        let saved_a = save_profile(&store, &home, ProfileProvider::Codex, "alpha").unwrap();
        assert_eq!(saved_a.file_count, 2);
        let fp_a = saved_a.fingerprint.clone().unwrap();
        assert_eq!(fp_a.len(), 64);

        // Overwrite live auth with beta and save profile beta
        fs::write(home.join(".codex").join("auth.json"), secret_b).unwrap();
        let saved_b = save_profile(&store, &home, ProfileProvider::Codex, "beta").unwrap();
        let fp_b = saved_b.fingerprint.clone().unwrap();
        assert_ne!(fp_a, fp_b);

        // Switch back to alpha
        let used = use_profile(&store, &home, ProfileProvider::Codex, "alpha").unwrap();
        assert!(used.active);
        assert_eq!(used.fingerprint.as_deref(), Some(fp_a.as_str()));

        // Verify live file contents restored cleanly
        let restored = fs::read_to_string(home.join(".codex").join("auth.json")).unwrap();
        assert_eq!(restored, secret_a);

        // Verify 0600 permissions on files and 0700 on store directories
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let snap_mode = fs::metadata(
                store
                    .join("codex")
                    .join("alpha")
                    .join("files")
                    .join(".codex")
                    .join("auth.json"),
            )
            .unwrap()
            .permissions()
            .mode()
                & 0o777;
            assert_eq!(snap_mode, 0o600);

            let live_mode = fs::metadata(home.join(".codex").join("auth.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(live_mode, 0o600);

            let dir_mode = fs::metadata(store.join("codex").join("alpha"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        // Permission audit passes cleanly (checks both files and directories)
        assert!(audit_store_permissions(&store).is_empty());

        // Verify no canary string ever leaks into list/status serialized JSON
        let listed = list_profiles(&store, &home, Some(ProfileProvider::Codex)).unwrap();
        let status = profile_status(&store, &home, Some(ProfileProvider::Codex)).unwrap();
        let serialized = format!(
            "{} {}",
            serde_json::to_string(&listed).unwrap(),
            serde_json::to_string(&status).unwrap()
        );
        assert!(!serialized.contains("CANARY"));
        assert!(!serialized.contains("sk-synthetic"));
        assert_eq!(status[0].active_profile.as_deref(), Some("alpha"));
        assert!(!status[0].drifted);

        // Delete beta and confirm only alpha remains
        delete_profile(&store, ProfileProvider::Codex, "beta").unwrap();
        let listed_after = list_profiles(&store, &home, Some(ProfileProvider::Codex)).unwrap();
        assert_eq!(listed_after.len(), 1);
        assert_eq!(listed_after[0].name, "alpha");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_tampered_manifest_and_tampered_snapshot_bytes() {
        let root = make_temp_dir("tampered");
        let home = root.join("home");
        let store = root.join("store");
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex").join("auth.json"), r#"{"k":"orig"}"#).unwrap();

        save_profile(&store, &home, ProfileProvider::Codex, "legit").unwrap();

        // 1. Tamper snapshot file contents with same length (tests sha256_short + combined fingerprint)
        let snap_auth = store
            .join("codex")
            .join("legit")
            .join("files")
            .join(".codex")
            .join("auth.json");
        fs::write(&snap_auth, r#"{"k":"evil"}"#).unwrap();
        let err = use_profile(&store, &home, ProfileProvider::Codex, "legit").unwrap_err();
        assert!(err.contains("sha256 mismatch"), "got: {err}");
        // Live file must remain untouched!
        assert_eq!(
            fs::read_to_string(home.join(".codex").join("auth.json")).unwrap(),
            r#"{"k":"orig"}"#
        );

        // 2. Restore bytes, then tamper manifest combined fingerprint
        fs::write(&snap_auth, r#"{"k":"orig"}"#).unwrap();
        let manifest_path = store.join("codex").join("legit").join("manifest.json");
        let mut manifest: ProfileManifest =
            serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
        manifest.fingerprint = "00000000".to_string();
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let err_fp = use_profile(&store, &home, ProfileProvider::Codex, "legit").unwrap_err();
        assert!(
            err_fp.contains("combined fingerprint mismatch"),
            "got: {err_fp}"
        );

        // 3. Tamper manifest to point outside provider allowlist
        manifest.files[0].rel_path = ".ssh/authorized_keys".to_string();
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let err_allow = use_profile(&store, &home, ProfileProvider::Codex, "legit").unwrap_err();
        assert!(err_allow.contains("non-allowlisted"), "got: {err_allow}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn use_profile_removes_stale_allowlisted_credentials() {
        let root = make_temp_dir("stale-cleanup");
        let home = root.join("home");
        let store = root.join("store");
        fs::create_dir_all(home.join(".codex")).unwrap();

        // Save "minimal" with ONLY auth.json
        fs::write(home.join(".codex").join("auth.json"), r#"{"acct":"min"}"#).unwrap();
        save_profile(&store, &home, ProfileProvider::Codex, "minimal").unwrap();

        // Now add config.toml and save "full"
        fs::write(home.join(".codex").join("auth.json"), r#"{"acct":"full"}"#).unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            "model = \"gpt-5-codex\"\n",
        )
        .unwrap();
        save_profile(&store, &home, ProfileProvider::Codex, "full").unwrap();

        // Switch back to "minimal": stale config.toml MUST be removed!
        use_profile(&store, &home, ProfileProvider::Codex, "minimal").unwrap();
        assert_eq!(
            fs::read_to_string(home.join(".codex").join("auth.json")).unwrap(),
            r#"{"acct":"min"}"#
        );
        assert!(
            !home.join(".codex").join("config.toml").exists(),
            "stale config.toml should have been removed on profile switch"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_parent_dirs_and_audits_directory_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let root = make_temp_dir("symlink-dir-audit");
        let home = root.join("home");
        let store = root.join("store");
        let outside = root.join("outside");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("auth.json"), r#"{"k":"outside"}"#).unwrap();

        // Symlink intermediate dir `$HOME/.codex -> outside`
        symlink(&outside, home.join(".codex")).unwrap();

        let save_err = save_profile(&store, &home, ProfileProvider::Codex, "bad").unwrap_err();
        assert!(save_err.contains("symlink"), "got: {save_err}");

        // Replace with real dir, save legitimately, then swap `$HOME/.codex` back to symlink before use
        fs::remove_file(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex").join("auth.json"), r#"{"k":"real"}"#).unwrap();
        save_profile(&store, &home, ProfileProvider::Codex, "good").unwrap();

        fs::remove_dir_all(home.join(".codex")).unwrap();
        symlink(&outside, home.join(".codex")).unwrap();
        let use_err = use_profile(&store, &home, ProfileProvider::Codex, "good").unwrap_err();
        assert!(use_err.contains("symlink"), "got: {use_err}");
        // Outside file must never have been overwritten!
        assert_eq!(
            fs::read_to_string(outside.join("auth.json")).unwrap(),
            r#"{"k":"outside"}"#
        );

        // Audit catches 0755 directory inside store!
        let prov_dir = store.join("codex");
        fs::set_permissions(&prov_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let findings = audit_store_permissions(&store);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("directory mode 0755, expected 0700")),
            "expected directory mode finding, got: {findings:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn non_destructive_save_preserves_existing_backup_on_error() {
        let root = make_temp_dir("non-destructive");
        let home = root.join("home");
        let store = root.join("store");
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex").join("auth.json"), r#"{"v":"good"}"#).unwrap();

        let saved = save_profile(&store, &home, ProfileProvider::Codex, "prod").unwrap();
        let orig_fp = saved.fingerprint.unwrap();

        // Remove live files so a subsequent re-save fails; existing backup must remain intact
        fs::remove_file(home.join(".codex").join("auth.json")).unwrap();
        assert!(save_profile(&store, &home, ProfileProvider::Codex, "prod").is_err());

        // Existing saved profile is still restorable with original fingerprint
        let restored = use_profile(&store, &home, ProfileProvider::Codex, "prod").unwrap();
        assert_eq!(restored.fingerprint.as_deref(), Some(orig_fp.as_str()));
        assert_eq!(
            fs::read_to_string(home.join(".codex").join("auth.json")).unwrap(),
            r#"{"v":"good"}"#
        );

        let _ = fs::remove_dir_all(&root);
    }
}
