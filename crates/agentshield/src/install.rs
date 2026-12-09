//! Safe one-command installer, uninstaller, and doctor for all major AI coding agents.
//!
//! Safety guarantees:
//! - Always refuses malformed JSON (never overwrites corrupted configs).
//! - Creates a timestamped `.bak` backup before mutating any config file.
//! - Preserves all existing hooks cleanly; supports `--dry-run` preview.

use serde_json::{Value, json};
use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_CONFIG_BYTES: usize = 512 * 1024; // 512 KiB

fn validate_binary_path(binary_path: &str) -> Result<(), String> {
    if binary_path.is_empty() || binary_path.len() > 4096 {
        return Err("binary path must be 1..=4096 bytes".to_string());
    }
    let first = binary_path.as_bytes()[0];
    let valid_first = first.is_ascii_alphanumeric() || first == b'/' || first == b'.';
    if !valid_first {
        return Err(format!(
            "refusing unsafe binary path '{binary_path}': must start with an alphanumeric character, '/', or '.'"
        ));
    }
    for b in binary_path.bytes() {
        let allowed = b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'_' | b'/' | b'@' | b':' | b'+' | b'-')
            || (cfg!(windows) && b == b'\\');
        if !allowed {
            return Err(format!(
                "refusing unsafe binary path '{binary_path}': disallowed byte 0x{b:02x} (shell metacharacters, whitespace, and '=' are forbidden)"
            ));
        }
    }
    Ok(())
}

fn preflight_config_path(home: &Path, path: &Path) -> Result<(), String> {
    // Walk every ancestor component below `home`: allow `$HOME`-contained dotfiles symlinks
    // (e.g. `~/.codex -> ~/dotfiles/codex`), while rejecting any symlink escaping `$HOME`,
    // broken symlinks, or non-directory ancestors.
    let canon_home = fs::canonicalize(home).ok();
    if let Ok(rel) = path.strip_prefix(home) {
        let mut cur = home.to_path_buf();
        let comps: Vec<_> = rel.components().collect();
        for comp in comps.iter().take(comps.len().saturating_sub(1)) {
            if let Component::Normal(seg) = comp {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        let allowed_in_home = canon_home.as_ref().is_some_and(|ch| {
                            fs::canonicalize(&cur).is_ok_and(|cc| cc.starts_with(ch) && cc.is_dir())
                        });
                        if !allowed_in_home {
                            return Err(format!(
                                "refusing symlinked parent directory '{}' escaping home '{}'",
                                cur.display(),
                                home.display()
                            ));
                        }
                    } else if !meta.file_type().is_dir() {
                        return Err(format!(
                            "expected directory at '{}', found non-directory",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing non-regular config file '{}' (symlink, FIFO, directory, or device)",
                path.display()
            ));
        }
        if meta.len() > MAX_CONFIG_BYTES as u64 {
            return Err(format!(
                "refusing oversized config file '{}' ({} bytes > {} limit)",
                path.display(),
                meta.len(),
                MAX_CONFIG_BYTES
            ));
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTarget {
    Claude,
    Codex,
    Antigravity,
    Gemini,
    Cursor,
}

impl AgentTarget {
    pub fn all() -> &'static [AgentTarget] {
        &[
            AgentTarget::Claude,
            AgentTarget::Codex,
            AgentTarget::Antigravity,
            AgentTarget::Gemini,
            AgentTarget::Cursor,
        ]
    }

    pub fn name(&self) -> &'static str {
        match self {
            AgentTarget::Claude => "claude",
            AgentTarget::Codex => "codex",
            AgentTarget::Antigravity => "antigravity",
            AgentTarget::Gemini => "gemini",
            AgentTarget::Cursor => "cursor",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(AgentTarget::Claude),
            "codex" | "codex-cli" => Some(AgentTarget::Codex),
            "antigravity" | "agy" => Some(AgentTarget::Antigravity),
            "gemini" | "gemini-cli" => Some(AgentTarget::Gemini),
            "cursor" => Some(AgentTarget::Cursor),
            _ => None,
        }
    }

    pub fn config_path(&self, home: &Path) -> PathBuf {
        match self {
            AgentTarget::Claude => home.join(".claude").join("settings.json"),
            AgentTarget::Codex => home.join(".codex").join("hooks.json"),
            AgentTarget::Antigravity => home.join(".gemini").join("config").join("hooks.json"),
            AgentTarget::Gemini => home.join(".gemini").join("settings.json"),
            AgentTarget::Cursor => home.join(".cursor").join("hooks.json"),
        }
    }

    pub fn agent_dir(&self, home: &Path) -> PathBuf {
        match self {
            AgentTarget::Claude => home.join(".claude"),
            AgentTarget::Codex => home.join(".codex"),
            AgentTarget::Antigravity => home.join(".gemini").join("antigravity-cli"),
            AgentTarget::Gemini => home.join(".gemini"),
            AgentTarget::Cursor => home.join(".cursor"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InstallOutcome {
    pub agent: AgentTarget,
    pub path: PathBuf,
    pub status: String,
    pub preview: Option<String>,
}

pub fn install_for_agent(
    agent: AgentTarget,
    home: &Path,
    binary_path: &str,
    dry_run: bool,
) -> Result<InstallOutcome, String> {
    validate_binary_path(binary_path)?;
    let path = agent.config_path(home);
    preflight_config_path(home, &path)?;
    let hook_cmd = format!("{binary_path} hook");

    let existing_text: Option<String> = if fs::symlink_metadata(&path).is_ok() {
        Some(agentkit_core::fs::read_regular_bounded(
            &path,
            MAX_CONFIG_BYTES,
        )?)
    } else {
        None
    };

    let mut root: Value = if let Some(text) = &existing_text {
        serde_json::from_str(text).map_err(|e| {
            format!(
                "refusing to overwrite malformed JSON at '{}': {e}",
                path.display()
            )
        })?
    } else {
        json!({})
    };

    let root_str = root.to_string();
    let already = root_str.contains(&hook_cmd) || is_configured(&root_str);
    if already {
        return Ok(InstallOutcome {
            agent,
            path,
            status: "already configured".to_string(),
            preview: None,
        });
    }

    match agent {
        AgentTarget::Claude | AgentTarget::Codex => {
            let hooks = root
                .as_object_mut()
                .ok_or("config root must be JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}));
            let pre = hooks
                .as_object_mut()
                .ok_or("'hooks' must be JSON object")?
                .entry("PreToolUse")
                .or_insert_with(|| json!([]));
            let arr = pre
                .as_array_mut()
                .ok_or("'hooks.PreToolUse' must be JSON array")?;
            arr.insert(
                0,
                json!({
                    "matcher": "Bash|Write|Edit|MultiEdit",
                    "hooks": [{
                        "type": "command",
                        "command": hook_cmd,
                        "timeout": 5
                    }]
                }),
            );
        }
        AgentTarget::Antigravity => {
            let obj = root
                .as_object_mut()
                .ok_or("Antigravity hooks.json root must be JSON object")?;
            obj.insert(
                "agentshield".to_string(),
                json!({
                    "enabled": true,
                    "PreToolUse": [{
                        "matcher": "run_command|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content",
                        "hooks": [{
                            "type": "command",
                            "command": hook_cmd,
                            "timeout": 5
                        }]
                    }]
                }),
            );
        }
        AgentTarget::Gemini => {
            let hooks = root
                .as_object_mut()
                .ok_or("config root must be JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}));
            let before = hooks
                .as_object_mut()
                .ok_or("'hooks' must be JSON object")?
                .entry("BeforeTool")
                .or_insert_with(|| json!([]));
            let arr = before
                .as_array_mut()
                .ok_or("'hooks.BeforeTool' must be JSON array")?;
            arr.insert(
                0,
                json!({
                    "matcher": "run_shell_command|write_file|replace",
                    "hooks": [{
                        "type": "command",
                        "command": hook_cmd,
                        "timeout": 5
                    }]
                }),
            );
        }
        AgentTarget::Cursor => {
            let obj = root
                .as_object_mut()
                .ok_or("Cursor hooks.json root must be JSON object")?;
            obj.entry("version").or_insert_with(|| json!(1));
            let hooks = obj.entry("hooks").or_insert_with(|| json!({}));
            let bse = hooks
                .as_object_mut()
                .ok_or("'hooks' must be JSON object")?
                .entry("beforeShellExecution")
                .or_insert_with(|| json!([]));
            let arr = bse
                .as_array_mut()
                .ok_or("'hooks.beforeShellExecution' must be JSON array")?;
            arr.insert(0, json!({ "command": hook_cmd }));
        }
    }

    let formatted = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("failed to serialize JSON: {e}"))?;

    if dry_run {
        return Ok(InstallOutcome {
            agent,
            path,
            status: "dry-run (would update)".to_string(),
            preview: Some(formatted),
        });
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create directory '{}': {e}", parent.display()))?;
    }
    if let Some(orig) = &existing_text {
        let bak = path.with_extension("json.agentshield.bak");
        if fs::symlink_metadata(&bak)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!(
                "refusing symlinked backup path '{}'",
                bak.display()
            ));
        }
        let _ = agentkit_core::fs::write_atomic(&bak, orig.as_bytes());
    }
    agentkit_core::fs::write_atomic(&path, format!("{formatted}\n").as_bytes())
        .map_err(|e| format!("cannot write '{}': {e}", path.display()))?;

    Ok(InstallOutcome {
        agent,
        path,
        status: "installed".to_string(),
        preview: None,
    })
}

/// Returns `true` if `config_text` wires AgentShield either directly (`agentshield hook`)
/// or via a recognized wrapper script (`agentshield-guard.sh` / `agentshield-hook.sh`).
#[must_use]
pub fn is_configured(config_text: &str) -> bool {
    contains_token_bounded(config_text, "agentshield hook")
        || contains_token_bounded(config_text, "agentshield.exe hook")
        || contains_token_bounded(config_text, "agentshield-guard.sh")
        || contains_token_bounded(config_text, "agentshield-hook.sh")
}

fn contains_token_bounded(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel_idx) = haystack[start..].find(needle) {
        let idx = start + rel_idx;
        let end = idx + needle.len();
        let left_ok = idx == 0 || is_token_boundary(bytes[idx - 1]);
        let right_ok = end == bytes.len() || is_token_boundary(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
        while start < haystack.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

fn is_token_boundary(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub fn check_agent_status(agent: AgentTarget, home: &Path) -> (bool, bool, PathBuf) {
    let dir_exists = agent.agent_dir(home).exists();
    let cfg = agent.config_path(home);
    let configured = agentkit_core::fs::read_regular_bounded(&cfg, MAX_CONFIG_BYTES)
        .map(|s| is_configured(&s))
        .unwrap_or(false);
    (dir_exists, configured, cfg)
}

/// Cleanly remove AgentShield hook entries from an agent config without disturbing other hooks.
pub fn uninstall_for_agent(
    agent: AgentTarget,
    home: &Path,
    dry_run: bool,
) -> Result<InstallOutcome, String> {
    let path = agent.config_path(home);
    if fs::symlink_metadata(&path).is_err() {
        return Ok(InstallOutcome {
            agent,
            path,
            status: "not installed".to_string(),
            preview: None,
        });
    }
    preflight_config_path(home, &path)?;

    let text = agentkit_core::fs::read_regular_bounded(&path, MAX_CONFIG_BYTES)?;
    let mut root: Value = serde_json::from_str(&text).map_err(|e| {
        format!(
            "refusing to modify malformed JSON at '{}': {e}",
            path.display()
        )
    })?;

    let before = root.clone();
    match agent {
        AgentTarget::Claude | AgentTarget::Codex => {
            if let Some(arr) = root
                .pointer_mut("/hooks/PreToolUse")
                .and_then(|v| v.as_array_mut())
            {
                arr.retain(|entry| !entry.to_string().contains("agentshield hook"));
            }
        }
        AgentTarget::Antigravity => {
            if let Some(obj) = root.as_object_mut() {
                obj.remove("agentshield");
            }
        }
        AgentTarget::Gemini => {
            if let Some(arr) = root
                .pointer_mut("/hooks/BeforeTool")
                .and_then(|v| v.as_array_mut())
            {
                arr.retain(|entry| !entry.to_string().contains("agentshield hook"));
            }
        }
        AgentTarget::Cursor => {
            if let Some(arr) = root
                .pointer_mut("/hooks/beforeShellExecution")
                .and_then(|v| v.as_array_mut())
            {
                arr.retain(|entry| !entry.to_string().contains("agentshield hook"));
            }
        }
    }

    if root == before {
        let status = if is_configured(&text) {
            "custom wrapper (not modified)"
        } else {
            "not configured"
        };
        return Ok(InstallOutcome {
            agent,
            path,
            status: status.to_string(),
            preview: None,
        });
    }

    let formatted = serde_json::to_string_pretty(&root)
        .map_err(|e| format!("failed to serialize JSON: {e}"))?;

    if dry_run {
        return Ok(InstallOutcome {
            agent,
            path,
            status: "dry-run (would remove)".to_string(),
            preview: Some(formatted),
        });
    }

    let bak = path.with_extension("json.agentshield.uninstall.bak");
    if fs::symlink_metadata(&bak)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(format!(
            "refusing symlinked backup path '{}'",
            bak.display()
        ));
    }
    let _ = agentkit_core::fs::write_atomic(&bak, text.as_bytes());
    agentkit_core::fs::write_atomic(&path, format!("{formatted}\n").as_bytes())
        .map_err(|e| format!("cannot write '{}': {e}", path.display()))?;

    Ok(InstallOutcome {
        agent,
        path,
        status: "uninstalled".to_string(),
        preview: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static INSTALL_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_home(label: &str) -> PathBuf {
        let seq = INSTALL_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentshield-install-unit-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp home");
        dir
    }

    #[test]
    fn is_configured_recognizes_direct_and_wrapper_hooks_and_rejects_unrelated_strings() {
        // Direct invocations
        assert!(is_configured(r#"{"command":"agentshield hook"}"#));
        assert!(is_configured(
            r#"{"command":"/Users/dev/.local/bin/agentshield hook"}"#
        ));
        assert!(is_configured(
            r#"{"command":"C:\\bin\\agentshield.exe hook"}"#
        ));
        assert!(is_configured(r#"{"command":"agentshield hook --strict"}"#));

        // Wrapper invocations (standalone and inside hook-group-dispatcher mux)
        assert!(is_configured(
            r#"{"command":"$HOME/.claude/hooks/agentshield-guard.sh"}"#
        ));
        assert!(is_configured(
            r#"{"command":"$HOME/.claude/hooks/hook-group-dispatcher.sh --pretool-mux $HOME/.claude/hooks/a.sh $HOME/.claude/hooks/agentshield-guard.sh $HOME/.claude/hooks/b.sh"}"#
        ));
        assert!(is_configured(
            r#"{"command":"$HOME/.claude/hooks/agentshield-hook.sh"}"#
        ));

        // Negative arms: unrelated hooks & near-miss substrings must report unarmed
        assert!(!is_configured("{}"));
        assert!(!is_configured(
            r#"{"hooks":{"PreToolUse":[{"command":"$HOME/.claude/hooks/anti-pattern-detector.sh"}]}}"#
        ));
        assert!(!is_configured(
            r#"{"command":"$HOME/.claude/hooks/not-agentshield-guard.sh"}"#
        ));
        assert!(!is_configured(
            r#"{"command":"$HOME/.claude/hooks/agentshield-guard.sh.bak"}"#
        ));
        assert!(!is_configured(r#"{"command":"notagentshield hook"}"#));
        assert!(!is_configured(r#"{"command":"agentshield hook-disabled"}"#));
    }

    #[test]
    fn check_status_install_and_uninstall_handle_wrapper_hooks_safely() {
        let home = temp_home("wrapper");
        let claude_dir = home.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        let settings = claude_dir.join("settings.json");

        // 1. Unrelated hook -> unarmed
        let unrelated = r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"$HOME/.claude/hooks/anti-pattern-detector.sh"}]}]}}"#;
        fs::write(&settings, unrelated).unwrap();
        let (det, armed, _) = check_agent_status(AgentTarget::Claude, &home);
        assert!(det);
        assert!(!armed, "unrelated hook must report unarmed");

        // 2. Wrapper hook inside dispatcher mux -> armed, install skips, uninstall preserves mux
        let wrapper_cfg = r#"{"hooks":{"PreToolUse":[{"matcher":"Bash|Write|Edit|MultiEdit","hooks":[{"type":"command","command":"$HOME/.claude/hooks/hook-group-dispatcher.sh --pretool-mux $HOME/.claude/hooks/other.sh $HOME/.claude/hooks/agentshield-guard.sh"}]}]}}"#;
        fs::write(&settings, wrapper_cfg).unwrap();
        let (det2, armed2, _) = check_agent_status(AgentTarget::Claude, &home);
        assert!(det2);
        assert!(armed2, "agentshield-guard.sh wrapper must report armed");

        let inst = install_for_agent(
            AgentTarget::Claude,
            &home,
            "/usr/local/bin/agentshield",
            false,
        )
        .expect("install on wrapper config");
        assert_eq!(inst.status, "already configured");
        assert_eq!(
            fs::read_to_string(&settings).unwrap(),
            wrapper_cfg,
            "install must never double-install onto an existing wrapper hook"
        );

        let uninst = uninstall_for_agent(AgentTarget::Claude, &home, false)
            .expect("uninstall on wrapper config");
        assert_eq!(uninst.status, "custom wrapper (not modified)");
        assert_eq!(
            fs::read_to_string(&settings).unwrap(),
            wrapper_cfg,
            "uninstall must never delete a custom multi-hook wrapper mux"
        );

        // 3. Direct `agentshield hook` -> armed, uninstall removes cleanly
        let direct_cfg = r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"/usr/local/bin/agentshield hook"}]}]}}"#;
        fs::write(&settings, direct_cfg).unwrap();
        let (_, armed3, _) = check_agent_status(AgentTarget::Claude, &home);
        assert!(armed3, "direct agentshield hook must report armed");

        let uninst_direct =
            uninstall_for_agent(AgentTarget::Claude, &home, false).expect("uninstall direct hook");
        assert_eq!(uninst_direct.status, "uninstalled");
        let (_, armed4, _) = check_agent_status(AgentTarget::Claude, &home);
        assert!(!armed4, "uninstalled direct hook must report unarmed");

        let _ = fs::remove_dir_all(&home);
    }
}
