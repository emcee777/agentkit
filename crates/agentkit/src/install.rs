//! `agentkit install` & `agentkit uninstall` — Safe hook wiring delegating directly
//! to `agentshield::install::{install_for_agent, uninstall_for_agent}`.

use crate::{MAX_INSPECT_CONFIG_BYTES, is_shell_safe_binary_path, resolve_agentshield_binary};
use agentshield::install::{AgentTarget, InstallOutcome, install_for_agent, uninstall_for_agent};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Result of running install or uninstall across one or more target agents.
#[derive(Debug, Clone)]
pub struct HookBatchOutcome {
    pub binary_used: Option<String>,
    pub outcomes: Vec<InstallOutcome>,
    pub errors: Vec<(String, String)>,
    pub rendered: String,
}

impl HookBatchOutcome {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }
}

/// Install AgentShield hooks into one named coding agent or all detected agents.
pub fn run_install_with(
    agent: &str,
    dry_run: bool,
    binary_override: Option<&str>,
    home: &Path,
    exe_dir: Option<&Path>,
) -> Result<HookBatchOutcome, String> {
    let bin_path = match binary_override {
        Some(custom) => {
            if !is_shell_safe_binary_path(custom) {
                return Err(format!(
                    "refusing unsafe --binary path '{custom}': must be non-empty without whitespace, control characters, or shell metacharacters"
                ));
            }
            custom.to_string()
        }
        None => resolve_agentshield_binary(exe_dir),
    };

    let targets = resolve_targets(agent, home, true)?;
    let mut rendered = String::new();
    let mut outcomes = Vec::new();
    let mut errors = Vec::new();

    if targets.is_empty() {
        let _ = writeln!(
            rendered,
            "No supported coding agent directories detected under {}.",
            home.display()
        );
        let _ = writeln!(
            rendered,
            "Hint: pass --agent claude|codex|antigravity|gemini|cursor to target a specific agent."
        );
        return Ok(HookBatchOutcome {
            binary_used: Some(bin_path),
            outcomes,
            errors,
            rendered,
        });
    }

    for target in targets {
        if let Err(reason) = preflight_config_file(home, &target.config_path(home)) {
            let _ = writeln!(rendered, "  {:12} ERROR: {reason}", target.name());
            errors.push((target.name().to_string(), reason));
            continue;
        }

        match install_for_agent(target, home, &bin_path, dry_run) {
            Ok(out) => {
                let _ = writeln!(
                    rendered,
                    "  {:12} {:24} {}",
                    out.agent.name(),
                    out.status,
                    out.path.display()
                );
                if let Some(ref preview) = out.preview {
                    let _ = writeln!(
                        rendered,
                        "--- preview ({}) ---\n{}\n",
                        out.path.display(),
                        preview
                    );
                }
                outcomes.push(out);
            }
            Err(err) => {
                let _ = writeln!(rendered, "  {:12} ERROR: {err}", target.name());
                errors.push((target.name().to_string(), err));
            }
        }
    }

    Ok(HookBatchOutcome {
        binary_used: Some(bin_path),
        outcomes,
        errors,
        rendered,
    })
}

/// Remove AgentShield hooks cleanly from one named coding agent or all configured agents.
pub fn run_uninstall_with(
    agent: &str,
    dry_run: bool,
    home: &Path,
) -> Result<HookBatchOutcome, String> {
    let targets = resolve_targets(agent, home, false)?;
    let mut rendered = String::new();
    let mut outcomes = Vec::new();
    let mut errors = Vec::new();

    if targets.is_empty() {
        let _ = writeln!(
            rendered,
            "No existing coding agent hook configs found under {}.",
            home.display()
        );
        return Ok(HookBatchOutcome {
            binary_used: None,
            outcomes,
            errors,
            rendered,
        });
    }

    for target in targets {
        if let Err(reason) = preflight_config_file(home, &target.config_path(home)) {
            let _ = writeln!(rendered, "  {:12} ERROR: {reason}", target.name());
            errors.push((target.name().to_string(), reason));
            continue;
        }

        match uninstall_for_agent(target, home, dry_run) {
            Ok(out) => {
                let _ = writeln!(
                    rendered,
                    "  {:12} {:24} {}",
                    out.agent.name(),
                    out.status,
                    out.path.display()
                );
                if let Some(ref preview) = out.preview {
                    let _ = writeln!(
                        rendered,
                        "--- preview ({}) ---\n{}\n",
                        out.path.display(),
                        preview
                    );
                }
                outcomes.push(out);
            }
            Err(err) => {
                let _ = writeln!(rendered, "  {:12} ERROR: {err}", target.name());
                errors.push((target.name().to_string(), err));
            }
        }
    }

    Ok(HookBatchOutcome {
        binary_used: None,
        outcomes,
        errors,
        rendered,
    })
}

fn resolve_targets(
    agent: &str,
    home: &Path,
    for_install: bool,
) -> Result<Vec<AgentTarget>, String> {
    if agent.trim().eq_ignore_ascii_case("all") {
        let targets = AgentTarget::all()
            .iter()
            .copied()
            .filter(|t| {
                if for_install {
                    t.agent_dir(home).exists()
                } else {
                    t.config_path(home).exists()
                }
            })
            .collect();
        return Ok(targets);
    }

    AgentTarget::from_name(agent)
        .map(|t| vec![t])
        .ok_or_else(|| {
            format!(
                "unknown agent '{agent}'; expected one of: claude, codex, antigravity, gemini, cursor, all"
            )
        })
}

/// Defense-in-depth config preflight: walk every path component below `home` up to `path`,
/// refusing any symlink ancestor or leaf, non-directory ancestor, non-regular leaf (FIFO,
/// directory, device), or oversized config file before delegating to `agentshield::install`.
fn preflight_config_file(home: &Path, path: &Path) -> Result<(), String> {
    let rel = path.strip_prefix(home).map_err(|_| {
        format!(
            "refusing config path '{}' outside home '{}'",
            path.display(),
            home.display()
        )
    })?;

    let canon_home = fs::canonicalize(home).ok();
    let mut cursor = home.to_path_buf();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        cursor.push(comp);
        let is_leaf = idx + 1 == comps.len();

        match fs::symlink_metadata(&cursor) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("cannot stat '{}': {e}", cursor.display())),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if is_leaf {
                        return Err(format!(
                            "refusing non-regular symlink component '{}' in config path '{}'",
                            cursor.display(),
                            path.display()
                        ));
                    }
                    let allowed_in_home = canon_home.as_ref().is_some_and(|ch| {
                        fs::canonicalize(&cursor).is_ok_and(|cc| cc.starts_with(ch) && cc.is_dir())
                    });
                    if !allowed_in_home {
                        return Err(format!(
                            "refusing symlink ancestor '{}' escaping home '{}' in config path '{}'",
                            cursor.display(),
                            home.display(),
                            path.display()
                        ));
                    }
                    continue;
                }
                if is_leaf {
                    if !meta.file_type().is_file() {
                        return Err(format!(
                            "refusing non-regular config path '{}' (FIFO, directory, or device)",
                            cursor.display()
                        ));
                    }
                    if meta.len() > MAX_INSPECT_CONFIG_BYTES as u64 {
                        return Err(format!(
                            "refusing oversized config '{}' ({} bytes > {} byte limit)",
                            cursor.display(),
                            meta.len(),
                            MAX_INSPECT_CONFIG_BYTES
                        ));
                    }
                } else if !meta.file_type().is_dir() {
                    return Err(format!(
                        "refusing non-directory ancestor '{}' in config path '{}'",
                        cursor.display(),
                        path.display()
                    ));
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDirGuard;

    #[test]
    fn install_dry_run_previews_without_creating_files_and_roundtrips_install_uninstall() {
        let temp = TempDirGuard::create("agentkit-install-utest").expect("temp dir");
        let home = temp.path().join("home");
        fs::create_dir_all(home.join(".claude")).unwrap();

        // Dry run must NOT touch disk
        let dry = run_install_with("claude", true, None, &home, None).expect("dry-run install");
        assert!(!dry.has_errors());
        assert_eq!(dry.outcomes.len(), 1);
        assert!(dry.outcomes[0].status.contains("dry-run"));
        assert!(dry.outcomes[0].preview.is_some());
        assert!(!home.join(".claude/settings.json").exists());

        // Real install writes valid JSON with agentshield hook
        let applied = run_install_with("claude", false, None, &home, None).expect("apply install");
        assert!(!applied.has_errors());
        assert_eq!(applied.outcomes[0].status, "installed");
        let written = fs::read_to_string(home.join(".claude/settings.json")).unwrap();
        assert!(written.contains("agentshield hook"));

        // Dry-run uninstall previews removal without modifying file
        let dry_un = run_uninstall_with("claude", true, &home).expect("dry-run uninstall");
        assert!(!dry_un.has_errors());
        assert!(dry_un.outcomes[0].status.contains("dry-run"));
        assert!(
            fs::read_to_string(home.join(".claude/settings.json"))
                .unwrap()
                .contains("agentshield hook")
        );

        // Real uninstall removes hook cleanly
        let un = run_uninstall_with("claude", false, &home).expect("apply uninstall");
        assert!(!un.has_errors());
        assert_eq!(un.outcomes[0].status, "uninstalled");
        assert!(
            !fs::read_to_string(home.join(".claude/settings.json"))
                .unwrap()
                .contains("agentshield hook")
        );
    }

    #[test]
    fn install_rejects_unknown_agent_and_unsafe_binary() {
        let temp = TempDirGuard::create("agentkit-install-err").expect("temp dir");
        assert!(run_install_with("bogus-agent", true, None, temp.path(), None).is_err());
        for bad_bin in [
            "/tmp/bad;rm -rf /",
            "PATH=/tmp/evil",
            "LD_PRELOAD=/tmp/x.so",
            "-flag",
            "~/agentshield",
        ] {
            assert!(
                run_install_with("claude", true, Some(bad_bin), temp.path(), None).is_err(),
                "expected unsafe binary '{bad_bin}' to be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn install_refuses_symlink_config_target_and_symlink_ancestor_dir() {
        use std::os::unix::fs::symlink;

        let temp = TempDirGuard::create("agentkit-install-sym").expect("temp dir");
        let home = temp.path().join("home");
        fs::create_dir_all(home.join(".claude")).unwrap();
        let target = temp.path().join("outside.json");
        fs::write(&target, "{}").unwrap();
        symlink(&target, home.join(".claude/settings.json")).unwrap();

        let res = run_install_with("claude", false, None, &home, None).expect("batch result");
        assert!(res.has_errors());
        assert!(res.errors[0].1.contains("symlink"));
        assert_eq!(fs::read_to_string(&target).unwrap(), "{}");

        // Symlinked ancestor directory (~/.codex -> outside_dir) must also be refused.
        let outside_dir = temp.path().join("outside-codex");
        fs::create_dir_all(&outside_dir).unwrap();
        symlink(&outside_dir, home.join(".codex")).unwrap();

        let anc_res = run_install_with("codex", false, None, &home, None).expect("batch result");
        assert!(anc_res.has_errors());
        assert!(anc_res.errors[0].1.contains("symlink"));
        assert!(!outside_dir.join("hooks.json").exists());

        // Home-contained dotfiles symlink (~/.gemini -> ~/dotfiles/gemini) must succeed.
        let in_home_dir = home.join("dotfiles/gemini/config");
        fs::create_dir_all(&in_home_dir).unwrap();
        fs::write(in_home_dir.join("hooks.json"), "{}\n").unwrap();
        symlink(home.join("dotfiles/gemini"), home.join(".gemini")).unwrap();

        let dotfiles_res = run_install_with("antigravity", false, Some("agentshield"), &home, None)
            .expect("dotfiles batch");
        assert!(
            !dotfiles_res.has_errors(),
            "unexpected error for home-contained dotfiles symlink: {:?}",
            dotfiles_res.errors
        );
        assert_eq!(dotfiles_res.outcomes[0].status, "installed");
        assert!(
            fs::read_to_string(in_home_dir.join("hooks.json"))
                .unwrap()
                .contains("agentshield hook")
        );
    }
}
