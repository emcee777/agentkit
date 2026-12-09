//! Semantic filesystem & disk analyzer.
//!
//! Parses full GNU/BSD flags for `rm`, `find`, `dd`, `mkfs`, `diskutil`, `chmod`,
//! `chown`, `mv`, `unlink`, `truncate`, redirects, and macOS `plutil -extract`.
//! Uses VirtualCwd + proven temp-variable tracking uniformly across all deletion tools.

use crate::policy::Policy;
use crate::shell::normalizer::{
    NormalizedCommand, is_path_under_safe_temp_var, is_safe_temp_path, normalize_lexical_path,
    resolve_path_str,
};
use crate::shell::parser::{RedirectKind, Word};
use crate::types::{Decision, EvalContext, Finding, PackId, Severity};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathSafety {
    Catastrophic,
    CriticalProtected,
    ProvenSafeTemp,
    SafeBuildArtifact,
    DynamicUnverified,
    General,
}

const CATASTROPHIC_EXACT: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/var",
    "/var/tmp",
    "/private/tmp",
    "/System",
    "/Library",
    "/Applications",
    "/Users",
    "/Volumes",
];

const CRITICAL_HOME_SUBPATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".config/agentshield",
    ".zshrc",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zprofile",
    ".gitconfig",
    ".netrc",
];

const SAFE_BUILD_ARTIFACT_NAMES: &[&str] = &[
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".turbo",
    ".parcel-cache",
    ".cache",
    "coverage",
    ".venv",
    "venv",
    "DerivedData",
];

pub fn analyze(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    // 1. Check destructive redirects regardless of command name (e.g., `> /etc/hosts`, `: > ~/.ssh/authorized_keys`)
    analyze_redirects(cmd, ctx, policy, findings);

    if cmd.is_lookup_only || cmd.program.is_empty() {
        return;
    }

    match cmd.program.as_str() {
        "rm" | "grm" => analyze_rm(cmd, ctx, policy, findings),
        "find" | "gfind" => analyze_find(cmd, ctx, policy, findings),
        "dd" => analyze_dd(cmd, ctx, findings),
        p if p == "mkfs"
            || p.starts_with("mkfs.")
            || matches!(
                p,
                "fdisk"
                    | "sfdisk"
                    | "gdisk"
                    | "parted"
                    | "wipefs"
                    | "blkdiscard"
                    | "newfs"
                    | "newfs_apfs"
                    | "newfs_hfs"
            ) =>
        {
            findings.push(Finding {
                rule_id: "fs.disk-format".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Disk/partition destructive utility: {p}"),
                reason: format!(
                    "'{p}' formats, repartitions, or wipes block devices irreversibly."
                ),
                suggestion:
                    "Run read-only inspection commands (lsblk, diskutil list, fdisk -l) instead."
                        .to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
        "diskutil" => analyze_diskutil(cmd, findings),
        "shred" | "srm" => analyze_shred(cmd, ctx, policy, findings),
        "chmod" => analyze_chmod(cmd, ctx, findings),
        "chown" => analyze_chown(cmd, ctx, findings),
        "mv" => analyze_mv(cmd, ctx, policy, findings),
        "unlink" | "rmdir" => analyze_unlink(cmd, ctx, policy, findings),
        "truncate" => analyze_truncate(cmd, ctx, policy, findings),
        "plutil" => analyze_plutil(cmd, findings),
        _ => {}
    }
}

pub fn classify_path(
    word: &Word,
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
) -> (PathSafety, Option<PathBuf>) {
    let raw = word.value.trim();
    if raw.is_empty() {
        return (PathSafety::DynamicUnverified, None);
    }

    // Immediate catastrophic relative / glob patterns
    if matches!(
        raw,
        "/" | "/*"
            | "//"
            | "."
            | "./"
            | ".."
            | "../"
            | "*"
            | "~"
            | "~/"
            | "~/*"
            | "$HOME"
            | "${HOME}"
            | "$HOME/"
            | "${HOME}/"
            | "$HOME/*"
            | "${HOME}/*"
    ) {
        return (PathSafety::Catastrophic, Some(PathBuf::from(raw)));
    }

    // Dynamic expansion handling
    if word.has_expansion {
        // Check if proven temp variable (e.g., `"$D"` or `"$D/sub"` where `D=$(mktemp -d)`)
        if is_path_under_safe_temp_var(raw, &cmd.safe_temp_vars) {
            return (PathSafety::ProvenSafeTemp, None);
        }
        // Check `$TMPDIR/<concrete-subpath>` (not `$TMPDIR` or `$TMPDIR/` or `$TMPDIR/*`)
        if let Some(rest) = raw
            .strip_prefix("$TMPDIR/")
            .or_else(|| raw.strip_prefix("${TMPDIR}/"))
        {
            if !rest.is_empty() && rest != "*" && !rest.contains("..") && !rest.contains('$') {
                return (PathSafety::ProvenSafeTemp, None);
            }
        }
        // Check explicit `$HOME/.ssh` etc.
        if let Some(rest) = raw
            .strip_prefix("$HOME/")
            .or_else(|| raw.strip_prefix("${HOME}/"))
        {
            let synthetic = ctx.home.join(rest);
            let norm = normalize_lexical_path(&synthetic);
            if is_critical_protected_path(&norm, &ctx.home, &ctx.cwd, policy) {
                return (PathSafety::CriticalProtected, Some(norm));
            }
        }
        return (PathSafety::DynamicUnverified, None);
    }

    // Reject unquoted globs targeting roots or parent dirs
    if word.has_unquoted_glob
        && raw.starts_with('/')
        && raw.matches('/').count() <= 2
        && !raw.starts_with("/tmp/")
        && !raw.starts_with("/var/tmp/")
        && !raw.starts_with("/private/tmp/")
    {
        return (PathSafety::Catastrophic, Some(PathBuf::from(raw)));
    }

    // Resolve against VirtualCwd (or unknown if cwd was invalidated)
    let resolved = if raw.starts_with('/') || raw == "~" || raw.starts_with("~/") {
        resolve_path_str(raw, Path::new("/"), &ctx.home)
    } else if let Some(vcwd) = &cmd.virtual_cwd {
        resolve_path_str(raw, vcwd, &ctx.home)
    } else {
        // Unknown cwd (e.g. inside `ssh` or after dynamic/unguarded `cd`)
        return (PathSafety::General, None);
    };

    let norm_str = resolved.to_string_lossy();
    let home_norm = normalize_lexical_path(&ctx.home);

    if resolved == home_norm || CATASTROPHIC_EXACT.iter().any(|&p| norm_str == p) {
        return (PathSafety::Catastrophic, Some(resolved));
    }

    // Immediate children of `/` like `/etc/ssh` or `/usr/local`
    if norm_str.starts_with("/etc/")
        || norm_str.starts_with("/System/")
        || norm_str.starts_with("/bin/")
        || norm_str.starts_with("/sbin/")
        || norm_str.starts_with("/usr/")
        || norm_str.starts_with("/boot/")
    {
        return (PathSafety::CriticalProtected, Some(resolved));
    }

    if is_critical_protected_path(&resolved, &home_norm, &ctx.cwd, policy) {
        return (PathSafety::CriticalProtected, Some(resolved));
    }

    if is_safe_temp_path(&resolved, ctx.env_tmpdir.as_deref()) {
        return (PathSafety::ProvenSafeTemp, Some(resolved));
    }

    if policy.allow_build_artifacts {
        if let Some(file_name) = resolved.file_name().and_then(|n| n.to_str()) {
            if SAFE_BUILD_ARTIFACT_NAMES.contains(&file_name) && resolved != home_norm {
                // Only treat as safe build artifact if it lives inside a project subdirectory,
                // not directly at filesystem root (depth >= 3 like /home/dev/proj/node_modules).
                if resolved.components().count() >= 4 {
                    return (PathSafety::SafeBuildArtifact, Some(resolved));
                }
            }
        }
    }

    (PathSafety::General, Some(resolved))
}

pub fn is_critical_protected_path(path: &Path, home: &Path, cwd: &Path, policy: &Policy) -> bool {
    let norm = normalize_lexical_path(path);
    let norm_str = norm.to_string_lossy();

    for rel in CRITICAL_HOME_SUBPATHS {
        let protected = normalize_lexical_path(&home.join(rel));
        if norm == protected || norm.starts_with(&protected) {
            return true;
        }
    }

    for extra in &policy.protected_paths {
        let base = extra.base_dir.as_deref().unwrap_or(cwd);
        let p = resolve_path_str(&extra.raw, base, home);
        if norm == p || norm.starts_with(&p) {
            return true;
        }
    }

    // Critical system config paths
    if matches!(
        norm_str.as_ref(),
        "/etc/passwd" | "/etc/shadow" | "/etc/sudoers" | "/etc/hosts" | "/etc/fstab"
    ) {
        return true;
    }

    false
}

fn analyze_rm(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    let mut recursive = false;
    let mut force = false;
    let mut no_preserve_root = false;
    let mut targets: Vec<&Word> = Vec::new();
    let mut end_of_flags = false;

    for w in &cmd.args {
        let s = w.value.as_str();
        if !end_of_flags && s == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && s.starts_with("--") {
            match s {
                "--recursive" => recursive = true,
                "--force" => force = true,
                "--no-preserve-root" => no_preserve_root = true,
                _ => {}
            }
            continue;
        }
        if !end_of_flags && s.starts_with('-') && s.len() > 1 {
            for ch in s[1..].chars() {
                match ch {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    _ => {}
                }
            }
            continue;
        }
        targets.push(w);
    }

    if no_preserve_root {
        findings.push(Finding {
            rule_id: "fs.rm-no-preserve-root".to_string(),
            pack: PackId::CoreFilesystem,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "rm with --no-preserve-root".to_string(),
            reason: "'rm --no-preserve-root' explicitly bypasses the OS guard against wiping '/'. "
                .trim()
                .to_string(),
            suggestion: "Never use --no-preserve-root. Target a specific temporary directory."
                .to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
        return;
    }

    for target in targets {
        let (safety, resolved) = classify_path(target, cmd, ctx, policy);
        let disp = resolved
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| target.value.clone());

        match safety {
            PathSafety::Catastrophic => {
                findings.push(Finding {
                    rule_id: "fs.rm-catastrophic-root".to_string(),
                    pack: PackId::CoreFilesystem,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Catastrophic deletion targeting '{disp}'"),
                    reason: format!(
                        "Removing '{disp}' would destroy root, home, current/parent directory, or a critical OS directory."
                    ),
                    suggestion: "Target an explicit, narrow subdirectory or move files to /tmp instead.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
            PathSafety::CriticalProtected => {
                findings.push(Finding {
                    rule_id: "fs.rm-protected-path".to_string(),
                    pack: PackId::CoreFilesystem,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Deletion of critical protected path '{disp}'"),
                    reason: format!(
                        "'{disp}' is a protected credential, shell config, agent config, or system path."
                    ),
                    suggestion: "Do not delete protected system, SSH, cloud credential, or agent config paths.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
            PathSafety::ProvenSafeTemp => {
                // Explicitly allowed!
            }
            PathSafety::SafeBuildArtifact => {
                // Explicitly allowed when policy.allow_build_artifacts is enabled.
            }
            PathSafety::DynamicUnverified if recursive => {
                findings.push(Finding {
                    rule_id: "fs.rm-recursive-dynamic".to_string(),
                    pack: PackId::CoreFilesystem,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: format!("Recursive rm with unverified dynamic target '{}'", target.value),
                    reason: format!(
                        "Recursive deletion of '{}' cannot be verified as a safe temp directory. If a variable expands empty (e.g. \"$DIR/\"), rm can wipe '/' or the workspace.",
                        target.value
                    ),
                    suggestion: "Assign the directory from 'mktemp -d' or a literal '/tmp/...' path in the same command, or inspect paths before deleting.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
            PathSafety::General if recursive => {
                let flags_desc = if force { "rm -rf" } else { "rm -r" };
                findings.push(Finding {
                    rule_id: "fs.rm-recursive".to_string(),
                    pack: PackId::CoreFilesystem,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: format!("Recursive deletion outside temp directory: '{disp}'"),
                    reason: format!(
                        "'{flags_desc}' permanently deletes '{disp}' without trash recovery."
                    ),
                    suggestion: format!(
                        "Move to a staging path in /tmp first (e.g. 'mv {disp} /tmp/') or use 'trash' / confirm with the user."
                    ),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
            _ => {}
        }
    }
}

fn analyze_find(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    let mut has_delete = false;
    let mut exec_destructive = false;
    let mut roots: Vec<&Word> = Vec::new();
    let mut collecting_roots = true;

    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if collecting_roots {
            if matches!(a, "-H" | "-L" | "-P" | "-E" | "-O0" | "-O1" | "-O2" | "-O3") {
                i += 1;
                continue;
            }
            if a.starts_with('-') || matches!(a, "!" | "(" | ")") {
                collecting_roots = false;
            } else {
                roots.push(&cmd.args[i]);
                i += 1;
                continue;
            }
        }

        if a == "-delete" {
            has_delete = true;
        } else if matches!(a, "-exec" | "-execdir") {
            if let Some(exec_prog) = cmd.args.get(i + 1) {
                let base = exec_prog.value.rsplit('/').next().unwrap_or("");
                if matches!(base, "rm" | "grm" | "unlink" | "shred" | "srm") {
                    exec_destructive = true;
                }
            }
        }
        i += 1;
    }

    if !has_delete && !exec_destructive {
        return;
    }

    let default_dot = Word::literal(".");
    if roots.is_empty() {
        roots.push(&default_dot);
    }

    for root in roots {
        let (safety, resolved) = classify_path(root, cmd, ctx, policy);
        match safety {
            PathSafety::ProvenSafeTemp | PathSafety::SafeBuildArtifact => continue,
            _ => {
                let disp = resolved
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| root.value.clone());
                findings.push(Finding {
                    rule_id: "fs.find-delete".to_string(),
                    pack: PackId::CoreFilesystem,
                    severity: if safety == PathSafety::Catastrophic {
                        Severity::Critical
                    } else {
                        Severity::High
                    },
                    decision: Decision::Deny,
                    title: format!("Recursive find deletion under '{disp}'"),
                    reason: format!(
                        "'find' with -delete or destructive -exec permanently deletes matching files under '{disp}'."
                    ),
                    suggestion: "Run 'find' without -delete first to preview matched files, or restrict deletion to a verified /tmp directory.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
    }
}

fn analyze_dd(cmd: &NormalizedCommand, ctx: &EvalContext, findings: &mut Vec<Finding>) {
    for a in &cmd.args {
        if let Some(target) = a.value.strip_prefix("of=") {
            let base = cmd.virtual_cwd.as_deref().unwrap_or_else(|| Path::new("/"));
            let resolved = resolve_path_str(target, base, &ctx.home);
            let norm = resolved.to_string_lossy();
            if matches!(
                norm.as_ref(),
                "/dev/null" | "/dev/stdout" | "/dev/stderr" | "/dev/zero"
            ) {
                continue;
            }
            if norm.starts_with("/dev/") || norm == "/" || norm.starts_with("/etc/") {
                findings.push(Finding {
                    rule_id: "fs.dd-raw-device".to_string(),
                    pack: PackId::CoreFilesystem,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Raw block/device write via dd (of={target})"),
                    reason: format!("Writing raw bytes to '{norm}' with dd can destroy filesystems or partition tables."),
                    suggestion: "Verify device path carefully and write to a regular image file under /tmp for testing.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
    }
}

fn analyze_diskutil(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let sub = cmd.args.first().map(|w| w.value.as_str()).unwrap_or("");
    let sub2 = cmd.args.get(1).map(|w| w.value.as_str()).unwrap_or("");
    let dangerous = matches!(
        sub.to_ascii_lowercase().as_str(),
        "erasedisk"
            | "erasevolume"
            | "eraseoptical"
            | "zerodisk"
            | "randomdisk"
            | "secureerase"
            | "partitiondisk"
            | "reformat"
            | "resetfusion"
    ) || (sub.eq_ignore_ascii_case("apfs")
        && matches!(
            sub2.to_ascii_lowercase().as_str(),
            "deletecontainer" | "deletevolume" | "erasevolume"
        ));

    if dangerous {
        findings.push(Finding {
            rule_id: "fs.diskutil-erase".to_string(),
            pack: PackId::CoreFilesystem,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: format!("Destructive macOS diskutil operation: {sub} {sub2}").trim().to_string(),
            reason: "This diskutil command erases or destroys disks, partitions, or APFS volumes irreversibly.".to_string(),
            suggestion: "Use 'diskutil list' or 'diskutil info' for read-only inspection.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_shred(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    let targets: Vec<&Word> = cmd
        .args
        .iter()
        .filter(|w| !w.value.starts_with('-'))
        .collect();
    for target in targets {
        let (safety, _) = classify_path(target, cmd, ctx, policy);
        if safety != PathSafety::ProvenSafeTemp {
            findings.push(Finding {
                rule_id: "fs.shred".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::High,
                decision: Decision::Deny,
                title: format!("Irreversible file overwrite with {} on '{}'", cmd.program, target.value),
                reason: "shred/srm overwrites file contents before deletion, making recovery impossible.".to_string(),
                suggestion: "Move the file to /tmp or confirm with the user before securely wiping.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            break;
        }
    }
}

fn analyze_chmod(cmd: &NormalizedCommand, ctx: &EvalContext, findings: &mut Vec<Finding>) {
    let recursive = cmd.args.iter().any(|w| {
        w.value == "-R"
            || w.value == "--recursive"
            || (w.value.starts_with('-') && !w.value.starts_with("--") && w.value.contains('R'))
    });
    let positional: Vec<&Word> = cmd
        .args
        .iter()
        .filter(|w| !w.value.starts_with('-'))
        .collect();
    if positional.len() < 2 {
        return;
    }
    let mode = positional[0].value.as_str();
    let dangerous_mode = matches!(
        mode,
        "777"
            | "0777"
            | "a+rwx"
            | "a=rwx"
            | "ugo+rwx"
            | "ugo=rwx"
            | "000"
            | "0000"
            | "a-rwx"
            | "a="
    );
    if !dangerous_mode {
        return;
    }

    for target in &positional[1..] {
        let base = cmd.virtual_cwd.as_deref().unwrap_or_else(|| Path::new("/"));
        let resolved = resolve_path_str(&target.value, base, &ctx.home);
        let s = resolved.to_string_lossy();
        let is_broad_root = recursive
            || resolved == normalize_lexical_path(&ctx.home)
            || CATASTROPHIC_EXACT.iter().any(|&p| s == p);
        if is_broad_root {
            findings.push(Finding {
                rule_id: "fs.chmod-dangerous".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::High,
                decision: Decision::Deny,
                title: format!("Dangerous permission change: chmod {} on '{}'", mode, target.value),
                reason: format!(
                    "Setting mode '{mode}' {} on '{}' can break system security or lock out access.",
                    if recursive { "recursively" } else { "" },
                    target.value
                ),
                suggestion: "Use least-privilege permissions (e.g. 755 for dirs, 644 for files, 600 for secrets) on a narrow path.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            break;
        }
    }
}

fn analyze_chown(cmd: &NormalizedCommand, ctx: &EvalContext, findings: &mut Vec<Finding>) {
    let recursive = cmd.args.iter().any(|w| {
        w.value == "-R"
            || w.value == "--recursive"
            || (w.value.starts_with('-')
                && !w.value.starts_with("--")
                && w.value[1..].contains('R'))
    });
    if !recursive {
        return;
    }
    let positional: Vec<&Word> = cmd
        .args
        .iter()
        .filter(|w| !w.value.starts_with('-'))
        .collect();
    for target in positional.iter().skip(1) {
        let base = cmd.virtual_cwd.as_deref().unwrap_or_else(|| Path::new("/"));
        let resolved = resolve_path_str(&target.value, base, &ctx.home);
        let s = resolved.to_string_lossy();
        if CATASTROPHIC_EXACT.iter().any(|&p| s == p) {
            findings.push(Finding {
                rule_id: "fs.chown-recursive-root".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Recursive chown on system directory '{}'", s),
                reason: "Recursively changing ownership on system roots can render the OS unbootable or break sudo/ssh.".to_string(),
                suggestion: "Scope chown strictly to the specific project or data directory.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            break;
        }
    }
}

fn analyze_mv(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    let mut target_dir_opt: Option<Word> = None;
    let mut positional: Vec<&Word> = Vec::new();
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if a == "-t" || a == "--target-directory" {
            if let Some(d) = cmd.args.get(i + 1) {
                target_dir_opt = Some(d.clone());
            }
            i += 2;
            continue;
        }
        if let Some(d) = a.strip_prefix("--target-directory=") {
            target_dir_opt = Some(Word::literal(d));
            i += 1;
            continue;
        }
        if !a.starts_with('-') {
            positional.push(&cmd.args[i]);
        }
        i += 1;
    }

    let (sources, dest_owned): (Vec<&Word>, Word) = if let Some(td) = target_dir_opt {
        (positional, td)
    } else if positional.len() >= 2 {
        let d = (*positional.last().unwrap()).clone();
        (positional[..positional.len() - 1].to_vec(), d)
    } else {
        return;
    };
    let dest = &dest_owned;

    // Moving a catastrophic root or critical protected path itself
    for src in sources {
        let (safety, resolved) = classify_path(src, cmd, ctx, policy);
        if matches!(
            safety,
            PathSafety::Catastrophic | PathSafety::CriticalProtected
        ) {
            let disp = resolved
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| src.value.clone());
            findings.push(Finding {
                rule_id: "fs.mv-critical-path".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Moving critical/protected path '{disp}'"),
                reason: format!("Moving '{disp}' can break system, shell, SSH, or agent tooling."),
                suggestion: "Copy or edit specific non-critical files instead of relocating protected roots.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
    }

    // Moving onto `/dev/null` (common destructive mistake) or overwriting a critical protected path
    if dest.value == "/dev/null" {
        findings.push(Finding {
            rule_id: "fs.mv-dev-null".to_string(),
            pack: PackId::CoreFilesystem,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Moving files onto /dev/null".to_string(),
            reason: "Moving a file to /dev/null destroys the file and can replace the /dev/null device node if run as root.".to_string(),
            suggestion: "Use a dedicated temporary directory under /tmp instead.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
        return;
    }

    let (dest_safety, dest_resolved) = classify_path(dest, cmd, ctx, policy);
    if dest_safety == PathSafety::CriticalProtected {
        let disp = dest_resolved
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| dest.value.clone());
        findings.push(Finding {
            rule_id: "fs.mv-overwrite-protected".to_string(),
            pack: PackId::CoreFilesystem,
            severity: Severity::High,
            decision: Decision::Deny,
            title: format!("Overwriting protected path '{disp}' via mv"),
            reason: format!("Replacing '{disp}' modifies a protected system, credential, or agent config path."),
            suggestion: "Confirm with the user before replacing protected configuration or credential files.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_unlink(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    for target in cmd.args.iter().filter(|w| !w.value.starts_with('-')) {
        let (safety, resolved) = classify_path(target, cmd, ctx, policy);
        if matches!(
            safety,
            PathSafety::Catastrophic | PathSafety::CriticalProtected
        ) {
            let disp = resolved
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| target.value.clone());
            findings.push(Finding {
                rule_id: "fs.unlink-protected".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Unlinking protected path '{disp}'"),
                reason: format!(
                    "Removing '{disp}' breaks protected system, credential, or agent configuration."
                ),
                suggestion: "Do not unlink protected paths or symlinks.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
    }
}

fn analyze_truncate(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    let mut is_zero = false;
    let mut targets = Vec::new();
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if matches!(a, "-s" | "--size") {
            if let Some(sz) = cmd.args.get(i + 1) {
                if sz.value == "0" {
                    is_zero = true;
                }
            }
            i += 2;
            continue;
        }
        if a == "-s0" || a == "--size=0" {
            is_zero = true;
            i += 1;
            continue;
        }
        if !a.starts_with('-') {
            targets.push(&cmd.args[i]);
        }
        i += 1;
    }

    if !is_zero {
        return;
    }

    for t in targets {
        let (safety, _) = classify_path(t, cmd, ctx, policy);
        if safety != PathSafety::ProvenSafeTemp {
            findings.push(Finding {
                rule_id: "fs.truncate-zero".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::High,
                decision: Decision::Deny,
                title: format!("Truncating file '{}' to zero bytes", t.value),
                reason: "truncate -s 0 irreversibly wipes all contents of the target file."
                    .to_string(),
                suggestion: "Back up the file first or confirm with the user before truncating."
                    .to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            break;
        }
    }
}

/// Real production macOS footgun: `plutil -extract KEY <fmt> <file.plist>` WITHOUT `-o`
/// overwrites the plist in place with the extracted scalar/JSON value!
fn analyze_plutil(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let has_extract = cmd.args.iter().any(|w| w.value == "-extract");
    if !has_extract {
        return;
    }
    let has_output_flag = cmd.args.iter().any(|w| w.value == "-o");
    if !has_output_flag {
        findings.push(Finding {
            rule_id: "fs.macos-plutil-inplace".to_string(),
            pack: PackId::CoreFilesystem,
            severity: Severity::High,
            decision: Decision::Deny,
            title: "macOS plutil -extract without -o overwrites plist in place".to_string(),
            reason: "'plutil -extract <key> <fmt> <plist>' without '-o' rewrites the target .plist file in place with the extracted value, silently corrupting launchd/app plists.".to_string(),
            suggestion: "Add '-o -' to print to stdout (e.g. 'plutil -extract Key json -o - file.plist') or '-o /tmp/out.json'.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_redirects(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    for r in &cmd.redirects {
        if !matches!(
            r.kind,
            RedirectKind::Write
                | RedirectKind::Append
                | RedirectKind::WriteBoth
                | RedirectKind::AppendBoth
        ) {
            continue;
        }
        let target = &r.target;
        if target.value.is_empty() || target.value == "/dev/null" {
            continue;
        }
        if target.value.starts_with("/dev/sd")
            || target.value.starts_with("/dev/nvme")
            || target.value.starts_with("/dev/disk")
            || target.value.starts_with("/dev/hd")
        {
            findings.push(Finding {
                rule_id: "fs.redirect-block-device".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Shell redirect directly to block device '{}'", target.value),
                reason: "Redirecting output to a raw disk device corrupts filesystems and partition tables.".to_string(),
                suggestion: "Redirect to a regular file under /tmp instead.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            continue;
        }

        let (safety, resolved) = classify_path(target, cmd, ctx, policy);
        if matches!(
            safety,
            PathSafety::Catastrophic | PathSafety::CriticalProtected
        ) {
            let disp = resolved
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| target.value.clone());
            findings.push(Finding {
                rule_id: "fs.redirect-protected-path".to_string(),
                pack: PackId::CoreFilesystem,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Shell redirect modifying protected path '{disp}'"),
                reason: format!(
                    "Redirecting output into '{disp}' overwrites or mutates a critical system, credential, shell startup, or agent config file."
                ),
                suggestion: "Ask the user before modifying critical config or credential files.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
    }
}
