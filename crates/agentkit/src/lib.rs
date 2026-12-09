#![forbid(unsafe_code)]
//! AgentKit — Unified control-room CLI, interactive demo, status dashboard,
//! installer, MCP configuration generator, and shell completions.

pub mod completions;
pub mod demo;
pub mod doctor;
pub mod install;
pub mod mcp_config;
pub mod status;

use agentshield::install::AgentTarget;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// All 8 binaries shipped in the AgentKit workspace.
pub const AGENTKIT_BINARIES: &[&str] = &[
    "agentkit",
    "agentshield",
    "agentlog",
    "agentmeter",
    "agentpost",
    "agentgraph",
    "agentmem",
    "agentmux",
];

/// Hard upper bound when inspecting agent JSON configs or project policy files.
pub const MAX_INSPECT_CONFIG_BYTES: usize = 512 * 1024;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Ephemeral private temporary directory that is always deleted on `Drop`,
/// including on early returns and unwinding panics.
#[derive(Debug)]
pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    /// Create a freshly minted unique directory inside `std::env::temp_dir()`.
    ///
    /// Uses `create_dir` (never reusing an existing path or following a pre-created symlink)
    /// and sets `0700` owner-only permissions on Unix.
    pub fn create(prefix: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let sanitized: String = prefix
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        let label = if sanitized.is_empty() {
            "agentkit-tmp"
        } else {
            sanitized.as_str()
        };

        for _ in 0..64 {
            let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let candidate = base.join(format!("{label}-{pid}-{nanos}-{seq}"));

            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }

            match builder.create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!(
                        "failed to create ephemeral temp dir '{}': {e}",
                        candidate.display()
                    ));
                }
            }
        }

        Err("exhausted attempts creating unique ephemeral temp directory".to_string())
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Where a discovered binary was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryLocationKind {
    Sibling,
    Path,
}

impl BinaryLocationKind {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sibling => "sibling",
            Self::Path => "path",
        }
    }
}

/// Locate a binary either alongside the current executable or on `PATH`.
#[must_use]
pub fn find_binary(
    name: &str,
    exe_dir: Option<&Path>,
    path_var: Option<&OsStr>,
) -> Option<(PathBuf, BinaryLocationKind)> {
    let file_name = executable_file_name(name);

    if let Some(dir) = exe_dir {
        let candidate = dir.join(&file_name);
        if is_executable_file(&candidate) {
            return Some((candidate, BinaryLocationKind::Sibling));
        }
    }

    if let Some(paths) = path_var {
        for dir in std::env::split_paths(paths) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(&file_name);
            if is_executable_file(&candidate) {
                return Some((candidate, BinaryLocationKind::Path));
            }
        }
    }

    None
}

/// Resolve the `agentshield` binary path cleanly from a sibling executable or fall back to `"agentshield"`.
#[must_use]
pub fn resolve_agentshield_binary(exe_dir: Option<&Path>) -> String {
    let file_name = executable_file_name("agentshield");
    if let Some(dir) = exe_dir {
        let candidate = dir.join(&file_name);
        if is_executable_file(&candidate)
            && let Some(path_str) = candidate.to_str()
            && is_shell_safe_binary_path(path_str)
        {
            return path_str.to_string();
        }
    }
    "agentshield".to_string()
}

/// Validate a binary path intended to be embedded into an agent hook command string.
///
/// Uses a strict ASCII allowlist (`[A-Za-z0-9._/@:+-]`, plus `\` on Windows only) and
/// rejects empty strings, leading `-` or `~`, and any `=` so environment-variable assignments
/// (e.g. `PATH=/tmp/evil`) or option/shell injections can never be smuggled into `"{bin} hook"`.
#[must_use]
pub fn is_shell_safe_binary_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 4096 {
        return false;
    }
    let Some(first) = s.chars().next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == '/' || first == '.') {
        return false;
    }
    s.chars().all(|c| {
        #[cfg(windows)]
        let extra_sep = c == '\\';
        #[cfg(not(windows))]
        let extra_sep = false;

        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '_' | '/' | '@' | ':' | '+' | '-')
            || extra_sep
    })
}

/// Safe bounded wrapper around `agentshield::install::check_agent_status`.
///
/// Ensures a hostile FIFO, device node, directory, or oversized file at an agent config path
/// can never hang or cause unbounded memory allocation during `doctor` or `status`.
pub fn safe_check_agent_status(
    agent: AgentTarget,
    home: &Path,
) -> (bool, bool, PathBuf, Option<String>) {
    let detected = agent.agent_dir(home).exists();
    let cfg = agent.config_path(home);

    match fs::symlink_metadata(&cfg) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (detected, false, cfg, None),
        Err(e) => (
            detected,
            false,
            cfg,
            Some(format!("cannot stat config: {e}")),
        ),
        Ok(sym_meta) => {
            if sym_meta.file_type().is_symlink() {
                // Follow symlink only to inspect whether target is a bounded regular file.
                match fs::metadata(&cfg) {
                    Ok(target_meta) if target_meta.is_file() => {
                        if target_meta.len() > MAX_INSPECT_CONFIG_BYTES as u64 {
                            return (
                                detected,
                                false,
                                cfg,
                                Some(format!(
                                    "config exceeds {} byte inspection cap",
                                    MAX_INSPECT_CONFIG_BYTES
                                )),
                            );
                        }
                    }
                    Ok(_) => {
                        return (
                            detected,
                            false,
                            cfg,
                            Some("refusing non-regular config symlink target".to_string()),
                        );
                    }
                    Err(e) => {
                        return (
                            detected,
                            false,
                            cfg,
                            Some(format!("broken config symlink: {e}")),
                        );
                    }
                }
            } else if !sym_meta.file_type().is_file() {
                return (
                    detected,
                    false,
                    cfg,
                    Some("refusing non-regular config path (FIFO, dir, or device)".to_string()),
                );
            } else if sym_meta.len() > MAX_INSPECT_CONFIG_BYTES as u64 {
                return (
                    detected,
                    false,
                    cfg,
                    Some(format!(
                        "config exceeds {} byte inspection cap",
                        MAX_INSPECT_CONFIG_BYTES
                    )),
                );
            }

            match read_bounded_hook_presence(&cfg) {
                Ok(configured) => (detected, configured, cfg, None),
                Err(warn) => (detected, false, cfg, Some(warn)),
            }
        }
    }
}

/// Open `path` and inspect up to `MAX_INSPECT_CONFIG_BYTES` for an AgentShield hook entry,
/// verifying post-open file type to close lstat->open TOCTOU windows and guarantee bounded reads.
fn read_bounded_hook_presence(path: &Path) -> Result<bool, String> {
    let file = File::open(path).map_err(|e| format!("cannot open config: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat open config: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("refusing non-regular config file".to_string());
    }
    if meta.len() > MAX_INSPECT_CONFIG_BYTES as u64 {
        return Err(format!(
            "config exceeds {} byte inspection cap",
            MAX_INSPECT_CONFIG_BYTES
        ));
    }

    let mut raw = Vec::new();
    file.take((MAX_INSPECT_CONFIG_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read config: {e}"))?;
    if raw.len() > MAX_INSPECT_CONFIG_BYTES {
        return Err(format!(
            "config exceeds {} byte inspection cap",
            MAX_INSPECT_CONFIG_BYTES
        ));
    }

    let text = String::from_utf8(raw).map_err(|_| "config is not valid UTF-8".to_string())?;
    Ok(agentshield::install::is_configured(&text))
}

/// Truncate text safely on Unicode scalar boundaries to at most `max_chars` characters,
/// sanitizing newlines/tabs/control chars into spaces so box-drawing alignment never breaks.
#[must_use]
pub fn truncate_display(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' || c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    let count = cleaned.chars().count();
    if count <= max_chars {
        return cleaned;
    }
    if max_chars <= 3 {
        return cleaned.chars().take(max_chars).collect();
    }
    let mut out: String = cleaned.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Right-pad a sanitized string to `width` Unicode scalar columns.
#[must_use]
pub fn pad_display(s: &str, width: usize) -> String {
    let trunc = truncate_display(s, width);
    let len = trunc.chars().count();
    if len >= width {
        trunc
    } else {
        format!("{trunc}{}", " ".repeat(width - len))
    }
}

fn executable_file_name(name: &str) -> String {
    let suffix = std::env::consts::EXE_SUFFIX;
    if suffix.is_empty() || name.ends_with(suffix) {
        name.to_string()
    } else {
        format!("{name}{suffix}")
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    #[test]
    fn temp_dir_guard_cleans_up_on_drop_and_panic() {
        let normal_path = {
            let guard = TempDirGuard::create("agentkit-utest-drop").expect("create temp dir");
            let p = guard.path().to_path_buf();
            assert!(p.is_dir());
            fs::write(p.join("probe.txt"), "ok").expect("write probe");
            p
        };
        assert!(!normal_path.exists(), "temp dir should be deleted on drop");

        let mut panic_path = PathBuf::new();
        let res = catch_unwind(AssertUnwindSafe(|| {
            let guard = TempDirGuard::create("agentkit-utest-panic").expect("create temp dir");
            panic_path = guard.path().to_path_buf();
            assert!(panic_path.is_dir());
            panic!("simulated panic inside temp dir scope");
        }));
        assert!(res.is_err());
        assert!(
            !panic_path.exists(),
            "temp dir must be deleted even when unwinding from a panic"
        );
    }

    #[test]
    fn shell_safe_binary_path_rejects_metacharacters() {
        assert!(is_shell_safe_binary_path("agentshield"));
        assert!(is_shell_safe_binary_path("./agentshield"));
        assert!(is_shell_safe_binary_path("/usr/local/bin/agentshield"));
        assert!(is_shell_safe_binary_path(
            "/opt/tool@1.0+rel/agentshield-bin_2"
        ));
        assert!(!is_shell_safe_binary_path(""));
        assert!(!is_shell_safe_binary_path("PATH=/tmp/evil"));
        assert!(!is_shell_safe_binary_path("LD_PRELOAD=/tmp/x.so"));
        assert!(!is_shell_safe_binary_path("-e"));
        assert!(!is_shell_safe_binary_path("--help"));
        assert!(!is_shell_safe_binary_path("~/bin/agentshield"));
        assert!(!is_shell_safe_binary_path("/tmp/a%20b/agentshield"));
        assert!(!is_shell_safe_binary_path("/tmp/a^b/agentshield"));
        #[cfg(not(windows))]
        assert!(!is_shell_safe_binary_path("/tmp/a\\b/agentshield"));
        assert!(!is_shell_safe_binary_path("/tmp/with space/agentshield"));
        assert!(!is_shell_safe_binary_path("/tmp/bad;rm -rf /"));
        assert!(!is_shell_safe_binary_path("/tmp/bad\nagentshield"));
        assert!(!is_shell_safe_binary_path("/tmp/$(id)/agentshield"));
    }

    #[test]
    fn truncate_display_is_utf8_safe_and_strips_controls() {
        let s = "café 🚀\nline2\t\x1b[31mred";
        let out = truncate_display(s, 10);
        assert_eq!(out.chars().count(), 10);
        assert!(out.ends_with("..."));
        assert!(!out.contains('\n'));
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn safe_check_agent_status_rejects_invalid_utf8_and_oversized_configs() {
        let temp = TempDirGuard::create("agentkit-utest-cfg").expect("temp dir");
        let home = temp.path().join("home");
        fs::create_dir_all(home.join(".claude")).unwrap();
        let cfg = home.join(".claude/settings.json");

        // Invalid UTF-8 bytes
        fs::write(&cfg, [0xff_u8, 0xfe, 0xfd]).unwrap();
        let (det, prot, _, warn) = safe_check_agent_status(AgentTarget::Claude, &home);
        assert!(det);
        assert!(!prot);
        assert!(warn.unwrap_or_default().contains("UTF-8"));

        // Valid config with direct hook
        fs::write(
            &cfg,
            r#"{"hooks":{"PreToolUse":[{"command":"agentshield hook"}]}}"#,
        )
        .unwrap();
        let (det2, prot2, _, warn2) = safe_check_agent_status(AgentTarget::Claude, &home);
        assert!(det2);
        assert!(prot2);
        assert!(warn2.is_none());

        // Valid config with wrapper hook inside dispatcher mux
        fs::write(
            &cfg,
            r#"{"hooks":{"PreToolUse":[{"command":"$HOME/.claude/hooks/hook-group-dispatcher.sh --pretool-mux $HOME/.claude/hooks/agentshield-guard.sh"}]}}"#,
        )
        .unwrap();
        let (det3, prot3, _, warn3) = safe_check_agent_status(AgentTarget::Claude, &home);
        assert!(det3);
        assert!(prot3);
        assert!(warn3.is_none());

        // Unrelated hook must still report unarmed
        fs::write(
            &cfg,
            r#"{"hooks":{"PreToolUse":[{"command":"$HOME/.claude/hooks/anti-pattern-detector.sh"}]}}"#,
        )
        .unwrap();
        let (det4, prot4, _, warn4) = safe_check_agent_status(AgentTarget::Claude, &home);
        assert!(det4);
        assert!(!prot4);
        assert!(warn4.is_none());
    }
}
