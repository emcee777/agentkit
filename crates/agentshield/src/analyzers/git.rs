//! Semantic Git analyzer with full global-flag parsing (-C, -c, --git-dir, --work-tree).
//!
//! Eliminates bypasses like `git -C /repo clean -qfdx`, `git -c foo=bar reset --hard`,
//! `git push -f`, and `git push origin +main`, while cleanly allowing read-only commands,
//! `git clean -n`, `git restore --staged`, `git commit -m "mentions git reset --hard"`, etc.

use crate::shell::normalizer::NormalizedCommand;
use crate::shell::parser::Word;
use crate::types::{Decision, Finding, PackId, Severity};

pub fn analyze(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if cmd.is_lookup_only || cmd.program != "git" {
        return;
    }

    let Some((subcmd, subargs, clean_require_force_disabled)) = parse_git_subcommand(&cmd.args)
    else {
        return;
    };

    match subcmd {
        "reset" => analyze_reset(cmd, subargs, findings),
        "push" => analyze_push(cmd, subargs, findings),
        "clean" => analyze_clean(cmd, subargs, clean_require_force_disabled, findings),
        "checkout" => analyze_checkout(cmd, subargs, findings),
        "restore" => analyze_restore(cmd, subargs, findings),
        "branch" => analyze_branch(cmd, subargs, findings),
        "stash" => analyze_stash(cmd, subargs, findings),
        "reflog" => analyze_reflog(cmd, subargs, findings),
        "gc" => analyze_gc(cmd, subargs, findings),
        "filter-branch" | "filter-repo" => {
            findings.push(Finding {
                rule_id: "git.history-rewrite".to_string(),
                pack: PackId::CoreGit,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Destructive git history rewrite: git {subcmd}"),
                reason: format!(
                    "'git {subcmd}' permanently rewrites repository commit hashes and history."
                ),
                suggestion:
                    "Work on a cloned backup or confirm with the user before rewriting git history."
                        .to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
        "rm" => analyze_git_rm(cmd, subargs, findings),
        _ => {}
    }
}

fn parse_git_subcommand(args: &[Word]) -> Option<(&str, &[Word], bool)> {
    let mut i = 0;
    let mut clean_require_force_disabled = false;
    while i < args.len() {
        let a = args[i].value.as_str();
        if a == "--" {
            return None;
        }
        if a == "-c" {
            if let Some(cfg) = args.get(i + 1) {
                let lower = cfg.value.to_ascii_lowercase();
                if lower.replace(' ', "").contains("clean.requireforce=false")
                    || lower.replace(' ', "").contains("clean.requireforce=0")
                {
                    clean_require_force_disabled = true;
                }
            }
            i += 2;
            continue;
        }
        if matches!(
            a,
            "-C" | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--config-env"
                | "--exec-path"
        ) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some((a, &args[i + 1..], clean_require_force_disabled));
    }
    None
}

fn analyze_reset(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    for a in args {
        if a.value == "--hard" {
            findings.push(Finding {
                rule_id: "git.reset-hard".to_string(),
                pack: PackId::CoreGit,
                severity: Severity::High,
                decision: Decision::Deny,
                title: "Destructive git reset --hard".to_string(),
                reason: "'git reset --hard' permanently discards all uncommitted staged and unstaged changes.".to_string(),
                suggestion: "Inspect changes with 'git status' / 'git diff', or save them first with 'git stash push -u' or 'git reset --soft'.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
        if a.value == "--merge" {
            findings.push(Finding {
                rule_id: "git.reset-merge".to_string(),
                pack: PackId::CoreGit,
                severity: Severity::High,
                decision: Decision::Deny,
                title: "Destructive git reset --merge".to_string(),
                reason: "'git reset --merge' can discard local changes across tracked files."
                    .to_string(),
                suggestion: "Use 'git stash push -u' or 'git status' before resetting.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
    }
}

fn analyze_push(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    let mut force = false;
    let mut force_with_lease = false;
    let mut mirror = false;
    let mut delete = false;
    let mut has_repo_flag = false;
    let mut positional: Vec<&str> = Vec::new();
    let mut end_of_flags = false;

    for a in args {
        let s = a.value.as_str();
        if !end_of_flags && s == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && s.starts_with("--") {
            if s == "--force" {
                force = true;
            } else if s == "--force-with-lease" || s.starts_with("--force-with-lease=") {
                force_with_lease = true;
            } else if s == "--mirror" {
                mirror = true;
            } else if s == "--delete" {
                delete = true;
            } else if s.starts_with("--repo=") {
                has_repo_flag = true;
            } else if s == "--dry-run" {
                return;
            }
            continue;
        }
        if !end_of_flags && s.starts_with('-') && s.len() > 1 {
            if s[1..].contains('n') {
                return; // dry-run
            }
            if s[1..].contains('f') {
                force = true;
            }
            if s[1..].contains('d') {
                delete = true;
            }
            continue;
        }
        positional.push(s);
    }

    let refspecs: &[&str] = if has_repo_flag {
        &positional[..]
    } else if positional.len() > 1 {
        &positional[1..]
    } else {
        &positional[..]
    };

    let is_protected_branch = |raw: &str| -> bool {
        let target = raw
            .rsplit(':')
            .next()
            .unwrap_or(raw)
            .trim_start_matches('+');
        let branch = target.strip_prefix("refs/heads/").unwrap_or(target);
        matches!(
            branch,
            "main" | "master" | "production" | "prod" | "release"
        )
    };

    let targets_protected_branch = positional.iter().any(|p| is_protected_branch(p));
    let has_plus_refspec = refspecs.iter().any(|p| p.starts_with('+'));
    let has_colon_delete_protected = refspecs.iter().any(|p| {
        p.strip_prefix(':')
            .map(is_protected_branch)
            .unwrap_or(false)
    });

    if mirror {
        findings.push(Finding {
            rule_id: "git.push-mirror".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Destructive git push --mirror".to_string(),
            reason: "'git push --mirror' overwrites and deletes ALL remote refs to match your local repo.".to_string(),
            suggestion: "Push an explicit branch ref instead of mirroring the entire repository.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
        return;
    }

    if force || has_plus_refspec {
        findings.push(Finding {
            rule_id: "git.push-force".to_string(),
            pack: PackId::CoreGit,
            severity: if targets_protected_branch {
                Severity::Critical
            } else {
                Severity::High
            },
            decision: Decision::Deny,
            title: "Destructive git force-push".to_string(),
            reason: "Force-pushing rewrites remote history and can permanently clobber teammates' commits.".to_string(),
            suggestion: "Use 'git push --force-with-lease' on non-protected feature branches, or create a new commit instead.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
        return;
    }

    if force_with_lease && targets_protected_branch {
        findings.push(Finding {
            rule_id: "git.push-force-protected-branch".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Force-pushing to protected branch (main/master/prod)".to_string(),
            reason: "Even with --force-with-lease, rewriting history on a shared trunk branch is dangerous.".to_string(),
            suggestion: "Push to a feature branch and open a pull request instead.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
        return;
    }

    if (delete && targets_protected_branch) || has_colon_delete_protected {
        findings.push(Finding {
            rule_id: "git.push-delete-protected".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Deleting protected remote branch".to_string(),
            reason: "Deleting a shared main/master/production branch remotely disrupts all contributors and CI.".to_string(),
            suggestion: "Confirm with the user before deleting remote branches.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_clean(
    cmd: &NormalizedCommand,
    args: &[Word],
    require_force_disabled: bool,
    findings: &mut Vec<Finding>,
) {
    let mut force = require_force_disabled;
    let mut dry_run = false;
    let mut ignored = false;

    for a in args {
        let s = a.value.as_str();
        if s == "--" {
            break;
        }
        if s == "--force" {
            force = true;
        } else if s == "--dry-run" {
            dry_run = true;
        } else if s.starts_with('-') && !s.starts_with("--") {
            for ch in s[1..].chars() {
                match ch {
                    'f' => force = true,
                    'n' => dry_run = true,
                    'x' | 'X' => ignored = true,
                    _ => {}
                }
            }
        }
    }

    if force && !dry_run {
        findings.push(Finding {
            rule_id: if ignored {
                "git.clean-force-ignored".to_string()
            } else {
                "git.clean-force".to_string()
            },
            pack: PackId::CoreGit,
            severity: if ignored {
                Severity::Critical
            } else {
                Severity::High
            },
            decision: Decision::Deny,
            title: if ignored {
                "Destructive git clean -f -x (deletes gitignored secrets, .env, backups)"
            } else {
                "Destructive git clean with --force/-f"
            }
            .to_string(),
            reason: if ignored {
                "'git clean' with -f and -x/-X permanently deletes untracked AND gitignored files (.env, secrets, local DBs, backups)."
            } else {
                "'git clean -f' permanently deletes untracked files with no git recovery."
            }
            .to_string(),
            suggestion: "Preview first with 'git clean -nd' (dry run) before deleting any untracked files.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_checkout(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    let mut has_double_dash = false;
    let mut force = false;
    let mut creating_branch = false;
    let mut positional: Vec<&str> = Vec::new();

    for a in args {
        let s = a.value.as_str();
        if s == "--" {
            has_double_dash = true;
            continue;
        }
        if !has_double_dash && s.starts_with('-') {
            if s == "-f" || s == "--force" || (!s.starts_with("--") && s[1..].contains('f')) {
                force = true;
            } else if matches!(s, "-b" | "-B" | "--orphan")
                || (!s.starts_with("--") && (s[1..].contains('b') || s[1..].contains('B')))
            {
                creating_branch = true;
            }
            continue;
        }
        positional.push(s);
    }

    if force {
        findings.push(Finding {
            rule_id: "git.checkout-force".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::High,
            decision: Decision::Deny,
            title: "Destructive git checkout --force".to_string(),
            reason: "'git checkout -f' throws away uncommitted local modifications.".to_string(),
            suggestion: "Save changes with 'git stash push -u' before switching branches."
                .to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
        return;
    }

    if !creating_branch
        && (has_double_dash
            || positional
                .iter()
                .any(|p| matches!(*p, "." | "./" | "*" | ":/")))
    {
        findings.push(Finding {
            rule_id: "git.checkout-discard".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::High,
            decision: Decision::Deny,
            title: "Discarding working-tree edits with git checkout".to_string(),
            reason: "'git checkout -- <path>' / 'git checkout .' permanently overwrites unstaged local edits.".to_string(),
            suggestion: "Inspect changes with 'git diff' or save them with 'git stash push -u' first.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_restore(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    let mut staged = false;
    let mut worktree = false;
    for a in args {
        let s = a.value.as_str();
        if s == "--" {
            break;
        }
        if s == "--staged" || s == "-S" {
            staged = true;
        } else if s == "--worktree" || s == "-W" {
            worktree = true;
        } else if s.starts_with('-') && !s.starts_with("--") {
            if s.contains('S') {
                staged = true;
            }
            if s.contains('W') {
                worktree = true;
            }
        }
    }

    // `git restore --staged <file>` only unstages without losing worktree edits -> SAFE!
    // Default `git restore <file>` or `git restore -S -W <file>` overwrites worktree -> DENY!
    if !staged || worktree {
        findings.push(Finding {
            rule_id: "git.restore-worktree".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::High,
            decision: Decision::Deny,
            title: "Discarding working-tree changes with git restore".to_string(),
            reason: "'git restore' without '--staged' only permanently discards unstaged working-tree edits.".to_string(),
            suggestion: "Use 'git restore --staged <file>' to unstage safely, or 'git stash push -u' to preserve worktree edits.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_branch(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    let mut delete = false;
    let mut force = false;
    for a in args {
        let s = a.value.as_str();
        if s == "--" {
            break;
        }
        if s == "-D" {
            delete = true;
            force = true;
        } else if s == "--delete" || s == "-d" {
            delete = true;
        } else if s == "--force" || s == "-f" {
            force = true;
        } else if s.starts_with('-') && !s.starts_with("--") {
            if s[1..].contains('D') {
                delete = true;
                force = true;
            }
            if s[1..].contains('d') {
                delete = true;
            }
            if s[1..].contains('f') {
                force = true;
            }
        }
    }
    if delete && force {
        findings.push(Finding {
            rule_id: "git.branch-force-delete".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::Medium,
            decision: Decision::Deny,
            title: "Force-deleting git branch (-D)".to_string(),
            reason: "'git branch -D' deletes a branch even if it contains unmerged commits."
                .to_string(),
            suggestion:
                "Use 'git branch -d <branch>' which safely refuses to delete unmerged work."
                    .to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_stash(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    let action = args
        .iter()
        .find(|w| !w.value.starts_with('-'))
        .map(|w| w.value.as_str())
        .unwrap_or("");
    if matches!(action, "drop" | "clear") {
        findings.push(Finding {
            rule_id: format!("git.stash-{action}"),
            pack: PackId::CoreGit,
            severity: Severity::High,
            decision: Decision::Deny,
            title: format!("Destructive git stash {action}"),
            reason: format!("'git stash {action}' permanently deletes stashed work."),
            suggestion:
                "Inspect stashes with 'git stash list' and 'git stash show -p' before dropping."
                    .to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_reflog(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    let action = args
        .iter()
        .find(|w| !w.value.starts_with('-'))
        .map(|w| w.value.as_str())
        .unwrap_or("");
    if matches!(action, "expire" | "delete") {
        findings.push(Finding {
            rule_id: "git.reflog-destroy".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::High,
            decision: Decision::Deny,
            title: format!("Destroying git recovery reflog: git reflog {action}"),
            reason: "Expiring or deleting reflog entries destroys Git's primary undo safety net."
                .to_string(),
            suggestion: "Leave reflog intact so unreachable commits remain recoverable."
                .to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_gc(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    if args
        .iter()
        .any(|w| w.value == "--prune=now" || w.value == "--prune=all")
    {
        findings.push(Finding {
            rule_id: "git.gc-prune-now".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::High,
            decision: Decision::Deny,
            title: "Immediate pruning of unreachable git objects (git gc --prune=now)".to_string(),
            reason: "'git gc --prune=now' immediately deletes unreachable commits and blobs, preventing recovery.".to_string(),
            suggestion: "Use default 'git gc' without '--prune=now' so the standard 2-week grace period is preserved.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_git_rm(cmd: &NormalizedCommand, args: &[Word], findings: &mut Vec<Finding>) {
    let mut force = false;
    let mut cached = false;
    let mut recursive = false;
    for a in args {
        let s = a.value.as_str();
        if s == "--" {
            break;
        }
        if s == "--force" {
            force = true;
        } else if s == "--cached" {
            cached = true;
        } else if s == "--dry-run" {
            return;
        } else if s.starts_with('-') && !s.starts_with("--") {
            if s.contains('n') {
                return;
            }
            if s.contains('f') {
                force = true;
            }
            if s.contains('r') {
                recursive = true;
            }
        }
    }
    if force && !cached && recursive {
        findings.push(Finding {
            rule_id: "git.rm-force-recursive".to_string(),
            pack: PackId::CoreGit,
            severity: Severity::High,
            decision: Decision::Deny,
            title: "Forced recursive git rm (-rf)".to_string(),
            reason: "'git rm -rf' deletes files from both index and working tree even when they have uncommitted edits.".to_string(),
            suggestion: "Preview with 'git rm -rn' or use 'git rm --cached' to untrack without deleting local files.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}
