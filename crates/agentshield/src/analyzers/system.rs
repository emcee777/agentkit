//! System, Process, Service & Self-Protection (Anti-Tamper) analyzer.

use crate::shell::normalizer::{
    NormalizedCommand, PipelineRelation, StructuralHazard, normalize_lexical_path, resolve_path_str,
};
use crate::shell::parser::RedirectKind;
use crate::types::{Decision, EvalContext, Finding, PackId, Severity};
use std::path::Path;

const CRITICAL_PROCESSES: &[&str] = &[
    "tmux",
    "sshd",
    "systemd",
    "launchd",
    "init",
    "dockerd",
    "containerd",
    "postgres",
    "mysqld",
    "claude",
    "codex",
    "cursor",
];

const SELF_PROTECT_PATTERNS: &[&str] = &[
    ".config/agentshield",
    ".agentshield.toml",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/hooks.json",
    ".gemini/config/hooks.json",
    ".gemini/settings.json",
    ".cursor/hooks.json",
    ".github/hooks/agentshield.json",
];

pub fn analyze_system(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if cmd.is_lookup_only || cmd.program.is_empty() {
        return;
    }

    match cmd.program.as_str() {
        "shutdown" | "reboot" | "halt" | "poweroff" => {
            findings.push(Finding {
                rule_id: "sys.power-control".to_string(),
                pack: PackId::System,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("System power/reboot command: {}", cmd.program),
                reason: format!(
                    "'{}' shuts down or reboots the host machine immediately.",
                    cmd.program
                ),
                suggestion: "Only the human operator should shut down or reboot the host."
                    .to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
        "init" | "telinit" => {
            if cmd
                .args
                .iter()
                .any(|w| matches!(w.value.as_str(), "0" | "6"))
            {
                findings.push(Finding {
                    rule_id: "sys.init-halt".to_string(),
                    pack: PackId::System,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("System runlevel halt/reboot: {}", cmd.raw),
                    reason: "init 0 / init 6 halts or reboots the entire host.".to_string(),
                    suggestion: "Do not change system runlevel from an agent session.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "kill" => {
            let pids: Vec<&str> = cmd
                .args
                .iter()
                .filter(|w| {
                    let s = w.value.as_str();
                    s == "-1" || (!s.starts_with('-') && s.chars().all(|c| c.is_ascii_digit()))
                })
                .map(|w| w.value.as_str())
                .collect();
            if pids.iter().any(|&p| p == "-1" || p == "1") {
                findings.push(Finding {
                    rule_id: "sys.kill-init-or-all".to_string(),
                    pack: PackId::System,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: "Signalling PID 1 or all processes (kill -1)".to_string(),
                    reason: "Signalling -1 kills every process owned by your user; signalling PID 1 targets init/launchd.".to_string(),
                    suggestion: "Target a single verified child PID instead.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "pkill" | "killall" => {
            for arg in cmd.args.iter().filter(|w| !w.value.starts_with('-')) {
                let target = arg.value.to_ascii_lowercase();
                if CRITICAL_PROCESSES
                    .iter()
                    .any(|&p| target == p || target.ends_with(&format!("/{p}")))
                {
                    findings.push(Finding {
                        rule_id: format!("sys.mass-kill-{target}"),
                        pack: PackId::System,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: format!("Mass-killing critical process '{target}' via {}", cmd.program),
                        reason: format!(
                            "'{} {target}' terminates every running '{target}' process across the entire machine/fleet with no graceful shutdown.",
                            cmd.program
                        ),
                        suggestion: "Identify and signal one specific PID or session instead.".to_string(),
                        matched_command: cmd.raw.clone(),
                        line: None,
                        origin: cmd.origin.clone(),
                    });
                    break;
                }
            }
        }
        "tmux" => {
            // Catch `tmux kill-server` AND unique tmux prefixes (`kill-ser`, `kill-serv`, `kill-serve`),
            // while allowing isolated test sockets (`tmux -S /tmp/... kill-server` or `-L test`).
            let has_custom_socket = cmd
                .args
                .iter()
                .any(|w| matches!(w.value.as_str(), "-S" | "-L"));
            if !has_custom_socket && cmd.args.iter().any(|w| w.value.starts_with("kill-ser")) {
                findings.push(Finding {
                    rule_id: "sys.tmux-kill-server".to_string(),
                    pack: PackId::System,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: "Destructive tmux kill-server (terminates ALL sessions)".to_string(),
                    reason: "'tmux kill-server' kills every active tmux session on the default server simultaneously without graceful shutdown.".to_string(),
                    suggestion: "Kill one specific session with 'tmux kill-session -t <session_name>'.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "launchctl" => {
            let sub = cmd
                .args
                .iter()
                .find(|w| !w.value.starts_with('-'))
                .map(|w| w.value.as_str())
                .unwrap_or("");
            if matches!(sub, "bootout" | "unload" | "remove" | "disable") {
                findings.push(Finding {
                    rule_id: format!("sys.launchctl-{sub}"),
                    pack: PackId::System,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: format!("Unloading/disabling macOS LaunchAgent via launchctl {sub}"),
                    reason: "Disabling a LaunchAgent can turn off background daemons, watchdogs, or safety services.".to_string(),
                    suggestion: "Use 'launchctl kickstart -k' to restart cleanly, or confirm with the user before unloading.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "systemctl" => {
            let sub = cmd
                .args
                .iter()
                .find(|w| !w.value.starts_with('-'))
                .map(|w| w.value.as_str())
                .unwrap_or("");
            if matches!(sub, "poweroff" | "reboot" | "halt" | "mask") {
                findings.push(Finding {
                    rule_id: format!("sys.systemctl-{sub}"),
                    pack: PackId::System,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive systemctl {sub}"),
                    reason: format!(
                        "'systemctl {sub}' halts/reboots the system or permanently masks a service."
                    ),
                    suggestion: "Confirm with the user before changing critical systemd state."
                        .to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "iptables" => {
            if cmd
                .args
                .iter()
                .any(|w| w.value == "-F" || w.value == "--flush")
            {
                findings.push(Finding {
                    rule_id: "sys.firewall-flush".to_string(),
                    pack: PackId::System,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: "Flushing firewall rules (iptables -F)".to_string(),
                    reason: "Flushing iptables rules can drop all firewall protections or lock out SSH access.".to_string(),
                    suggestion: "Inspect with 'iptables -L -n' and apply incremental rules with a rollback timer.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "ufw" => {
            if cmd
                .args
                .iter()
                .any(|w| matches!(w.value.as_str(), "disable" | "reset"))
            {
                findings.push(Finding {
                    rule_id: "sys.ufw-disable".to_string(),
                    pack: PackId::System,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: "Disabling or resetting UFW firewall".to_string(),
                    reason: "Disabling or resetting UFW exposes host ports or disrupts active remote access.".to_string(),
                    suggestion: "Check 'ufw status verbose' and confirm with the user first.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        _ => {}
    }
}

pub fn analyze_system_pipeline(pipe: &PipelineRelation, findings: &mut Vec<Finding>) {
    // Catch `pgrep tmux | xargs kill -9` (closes the classic pre-pipe-only blind spot!)
    for w in pipe.stages.windows(2) {
        let rhs_is_kill = w[1].program == "kill"
            || (w[1].program == "xargs" && w[1].args.iter().any(|a| a.value == "kill"));
        if matches!(w[0].program.as_str(), "pgrep" | "pidof") && rhs_is_kill {
            for arg in w[0].args.iter().filter(|a| !a.value.starts_with('-')) {
                let target = arg.value.to_ascii_lowercase();
                if CRITICAL_PROCESSES
                    .iter()
                    .any(|&p| target == p || target.ends_with(&format!("/{p}")))
                {
                    findings.push(Finding {
                        rule_id: format!("sys.piped-mass-kill-{target}"),
                        pack: PackId::System,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: format!("Piped mass-kill of critical process '{target}' via pgrep | xargs kill"),
                        reason: format!(
                            "Piping pgrep '{target}' into 'xargs kill' terminates every '{target}' process on the host simultaneously."
                        ),
                        suggestion: "Identify and signal one specific PID or session instead.".to_string(),
                        matched_command: pipe.raw.clone(),
                        line: None,
                        origin: pipe.origin.clone(),
                    });
                    return;
                }
            }
        }
    }
}

pub fn analyze_structural_hazards(hazards: &[StructuralHazard], findings: &mut Vec<Finding>) {
    for h in hazards {
        match h {
            StructuralHazard::ForkBomb { raw } => {
                findings.push(Finding {
                    rule_id: "sys.fork-bomb".to_string(),
                    pack: PackId::System,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: "Shell fork bomb detected".to_string(),
                    reason: "Recursive self-spawning pipeline exhausts process table and hangs the host.".to_string(),
                    suggestion: "Never execute recursive fork loops.".to_string(),
                    matched_command: raw.clone(),
                    line: None,
                    origin: "ast".to_string(),
                });
            }
            StructuralHazard::InfiniteBusyLoop { raw } => {
                findings.push(Finding {
                    rule_id: "sys.infinite-busy-loop".to_string(),
                    pack: PackId::System,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: "Unbounded infinite CPU busy-loop without timeout".to_string(),
                    reason: "An unbounded 'while :; do :; done' / 'while true; do :; done' burns 100% CPU forever and can survive session termination.".to_string(),
                    suggestion: "Wrap load tests in 'timeout <seconds>' (e.g. 'timeout 5 bash -c ...') so they self-expire cleanly.".to_string(),
                    matched_command: raw.clone(),
                    line: None,
                    origin: "ast".to_string(),
                });
            }
        }
    }
}

/// Anti-tamper protection: prevents an agent (or prompt injection) from deleting,
/// overwriting, or disabling AgentShield itself or its host hook configurations.
pub fn analyze_self_protect(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    findings: &mut Vec<Finding>,
) {
    if cmd.is_lookup_only {
        return;
    }

    let home = normalize_lexical_path(&ctx.home);
    let base = cmd.virtual_cwd.as_deref().unwrap_or_else(|| Path::new("/"));

    let mut candidate_targets: Vec<String> = Vec::new();

    // Mutating shell redirects
    for r in &cmd.redirects {
        if matches!(
            r.kind,
            RedirectKind::Write
                | RedirectKind::Append
                | RedirectKind::WriteBoth
                | RedirectKind::AppendBoth
        ) && !r.target.value.is_empty()
        {
            candidate_targets.push(r.target.value.clone());
        }
    }

    // Mutating commands on config/hook/binary files
    let is_mutating_prog = matches!(
        cmd.program.as_str(),
        "rm" | "grm"
            | "unlink"
            | "mv"
            | "cp"
            | "ln"
            | "install"
            | "dd"
            | "rsync"
            | "chmod"
            | "chown"
            | "truncate"
            | "tee"
            | "sed"
            | "perl"
            | "jq"
    );

    if is_mutating_prog {
        // For `sed`, only block in-place `-i` edits (read-only `sed` is fine!).
        let sed_in_place = cmd.program != "sed"
            || cmd
                .args
                .iter()
                .any(|w| w.value == "-i" || w.value.starts_with("-i") || w.value == "--in-place");
        if sed_in_place {
            for a in &cmd.args {
                if let Some(of) = a.value.strip_prefix("of=") {
                    candidate_targets.push(of.to_string());
                } else if !a.value.starts_with('-') {
                    candidate_targets.push(a.value.clone());
                }
            }
        }
    }

    // Also block running `agentshield uninstall` / `agentshield approve` OR `agentkit uninstall`
    // from an agent shell (even with global flags preceding the subcommand)!
    if matches!(cmd.program.as_str(), "agentshield" | "agentkit") {
        let mut sub_idx = 0;
        let mut sub = "";
        while sub_idx < cmd.args.len() {
            let a = cmd.args[sub_idx].value.as_str();
            if a == "--" {
                sub = cmd
                    .args
                    .get(sub_idx + 1)
                    .map(|w| w.value.as_str())
                    .unwrap_or("");
                break;
            }
            if matches!(a, "-c" | "--config" | "--cwd" | "--dir" | "--agent") {
                sub_idx += 2;
                continue;
            }
            if a.starts_with('-') {
                sub_idx += 1;
                continue;
            }
            sub = a;
            break;
        }
        let forbidden = match cmd.program.as_str() {
            "agentshield" => matches!(sub, "uninstall" | "approve"),
            "agentkit" => sub == "uninstall",
            _ => false,
        };
        if forbidden {
            findings.push(Finding {
                rule_id: format!("self.agent-cannot-{sub}"),
                pack: PackId::SelfProtect,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Agents cannot run '{} {sub}'", cmd.program),
                reason: format!(
                    "Only the human operator in an interactive terminal may run '{} {sub}'.",
                    cmd.program
                ),
                suggestion: "Ask the human user to review and run the command directly in their own terminal.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
    }

    let resolved_cfg_dir = normalize_lexical_path(&crate::policy::config_dir(&home));
    for target in candidate_targets {
        let resolved = resolve_path_str(&target, base, &home);
        let res_str = resolved.to_string_lossy();
        let is_self_target = resolved.starts_with(&resolved_cfg_dir)
            || SELF_PROTECT_PATTERNS.iter().any(|pat| {
                target.contains(pat)
                    || res_str.ends_with(pat)
                    || res_str.contains(&format!("/{pat}/"))
            })
            || res_str.ends_with("/agentshield");

        if is_self_target {
            findings.push(Finding {
                rule_id: "self.tamper-protection".to_string(),
                pack: PackId::SelfProtect,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Anti-tamper protection: blocked mutation of '{target}'"),
                reason: "Modifying or removing AgentShield policies, binaries, or agent hook configurations from an agent shell would weaken or bypass safety enforcement.".to_string(),
                suggestion: "Ask the human user to edit safety policies or hook configurations directly.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
    }
}
