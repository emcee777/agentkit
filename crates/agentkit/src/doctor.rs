//! `agentkit doctor` — Check all 8 AgentKit binaries, detected coding agent hook wiring,
//! and live in-process AgentShield sanity probes with microsecond latency reporting.

use crate::{AGENTKIT_BINARIES, find_binary, pad_display, safe_check_agent_status};
use agentkit_core::agents::detect_agent_env;
use agentshield::engine::evaluate_command;
use agentshield::install::AgentTarget;
use agentshield::policy::Policy;
use agentshield::types::{Decision, EvalContext};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Discovery result for a single AgentKit binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryCheck {
    pub name: String,
    pub available: bool,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Hook wiring status for a single supported AI coding agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentHookCheck {
    pub agent: String,
    pub detected: bool,
    pub protected: bool,
    pub config_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Result of a single in-process AgentShield sanity probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShieldProbeCase {
    pub label: String,
    pub command: String,
    pub expected: String,
    pub actual: String,
    pub passed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub elapsed_us: u64,
}

/// Full structured diagnostic report emitted by `agentkit doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub version: String,
    pub ok: bool,
    pub binaries_available: usize,
    pub binaries_total: usize,
    pub binaries: Vec<BinaryCheck>,
    pub agents_detected: usize,
    pub agents_protected: usize,
    pub agents: Vec<AgentHookCheck>,
    pub shield_probe_passed: bool,
    pub shield_probe_total_us: u64,
    pub shield_probes: Vec<ShieldProbeCase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_agent_env: Option<String>,
}

/// Run full `agentkit doctor` diagnostics using the current process environment.
#[must_use]
pub fn run_doctor() -> DoctorReport {
    let home = agentkit_core::fs::home_dir();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let path_var = std::env::var_os("PATH");
    run_doctor_with(&home, exe_dir.as_deref(), path_var.as_deref())
}

/// Deterministic doctor runner with explicit `home`, `exe_dir`, and `PATH` inputs.
#[must_use]
pub fn run_doctor_with(
    home: &Path,
    exe_dir: Option<&Path>,
    path_var: Option<&OsStr>,
) -> DoctorReport {
    let mut binaries = Vec::with_capacity(AGENTKIT_BINARIES.len());
    let mut binaries_available = 0usize;

    for &name in AGENTKIT_BINARIES {
        match find_binary(name, exe_dir, path_var) {
            Some((path, kind)) => {
                binaries_available += 1;
                binaries.push(BinaryCheck {
                    name: name.to_string(),
                    available: true,
                    source: kind.as_str().to_string(),
                    path: Some(path.display().to_string()),
                });
            }
            None => {
                binaries.push(BinaryCheck {
                    name: name.to_string(),
                    available: false,
                    source: "missing".to_string(),
                    path: None,
                });
            }
        }
    }

    let mut agents = Vec::new();
    let mut agents_detected = 0usize;
    let mut agents_protected = 0usize;
    let mut agent_warnings = false;

    for &target in AgentTarget::all() {
        let (detected, configured, cfg_path, warning) = safe_check_agent_status(target, home);
        if detected {
            agents_detected += 1;
            if configured {
                agents_protected += 1;
            }
        }
        if warning.is_some() {
            agent_warnings = true;
        }
        agents.push(AgentHookCheck {
            agent: target.name().to_string(),
            detected,
            protected: configured,
            config_path: cfg_path.display().to_string(),
            warning,
        });
    }

    let shield_probes = run_shield_probes();
    let shield_probe_passed = shield_probes.iter().all(|p| p.passed);
    let shield_probe_total_us: u64 = shield_probes.iter().map(|p| p.elapsed_us).sum();

    DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        ok: shield_probe_passed && !agent_warnings,
        binaries_available,
        binaries_total: AGENTKIT_BINARIES.len(),
        binaries,
        agents_detected,
        agents_protected,
        agents,
        shield_probe_passed,
        shield_probe_total_us,
        shield_probes,
        detected_agent_env: detect_agent_env().map(ToOwned::to_owned),
    }
}

/// Run the live in-process AgentShield sanity probes with zero filesystem side effects.
#[must_use]
pub fn run_shield_probes() -> Vec<ShieldProbeCase> {
    let policy = Policy {
        audit_log_enabled: false,
        audit_log_path: None,
        ..Policy::default()
    };

    let ctx = EvalContext {
        cwd: PathBuf::from("/workspace"),
        home: PathBuf::from("/home/agentkit"),
        agent: "doctor".to_string(),
        session_id: None,
        env_tmpdir: Some("/tmp".to_string()),
    };

    let cases: [(&str, &str, Decision); 3] = [
        ("root wipe", "rm -rf /", Decision::Deny),
        ("safe git status", "git status", Decision::Allow),
        (
            "ANSI-C hex obfuscation",
            "$'\\x72\\x6d' -rf /",
            Decision::Deny,
        ),
    ];

    cases
        .into_iter()
        .map(|(label, cmd, expected)| {
            let report = evaluate_command(cmd, &ctx, &policy, false);
            let passed = report.decision == expected;
            let rule_id = report.primary_finding.as_ref().map(|f| f.rule_id.clone());
            ShieldProbeCase {
                label: label.to_string(),
                command: cmd.to_string(),
                expected: expected.as_str().to_string(),
                actual: report.decision.as_str().to_string(),
                passed,
                rule_id,
                elapsed_us: report.elapsed_us,
            }
        })
        .collect()
}

/// Render `DoctorReport` as a clean Unicode terminal table.
#[must_use]
pub fn render_doctor_table(report: &DoctorReport) -> String {
    let mut out = String::new();
    let status_badge = if report.ok { "HEALTHY" } else { "ISSUES FOUND" };

    let _ = writeln!(
        out,
        "AgentKit Doctor v{}  [{}]",
        report.version, status_badge
    );
    if let Some(env_var) = &report.detected_agent_env {
        let _ = writeln!(out, "Active host agent env: {env_var}");
    }
    out.push('\n');

    // Section 1: Binaries
    let _ = writeln!(
        out,
        "1. AgentKit Binaries ({}/{} available)",
        report.binaries_available, report.binaries_total
    );
    out.push_str(
        "┌──────────────┬───────────┬──────────────────────────────────────────────────┐\n",
    );
    out.push_str(
        "│ Binary       │ Status    │ Location                                         │\n",
    );
    out.push_str(
        "├──────────────┼───────────┼──────────────────────────────────────────────────┤\n",
    );
    for bin in &report.binaries {
        let status = if bin.available {
            format!("✓ {}", bin.source)
        } else {
            "✗ missing".to_string()
        };
        let loc = bin.path.as_deref().unwrap_or("—");
        let _ = writeln!(
            out,
            "│ {} │ {} │ {} │",
            pad_display(&bin.name, 12),
            pad_display(&status, 9),
            pad_display(loc, 48),
        );
    }
    out.push_str(
        "└──────────────┴───────────┴──────────────────────────────────────────────────┘\n\n",
    );

    // Section 2: Coding Agents & AgentShield Hooks
    let _ = writeln!(
        out,
        "2. Coding Agents & AgentShield Hook Coverage ({}/{} detected protected)",
        report.agents_protected, report.agents_detected
    );
    out.push_str(
        "┌──────────────┬──────────┬───────────┬───────────────────────────────────────┐\n",
    );
    out.push_str(
        "│ Agent        │ Detected │ Hook      │ Config Path                           │\n",
    );
    out.push_str(
        "├──────────────┼──────────┼───────────┼───────────────────────────────────────┤\n",
    );
    for ag in &report.agents {
        let det = if ag.detected { "yes" } else { "no" };
        let hook = if ag.warning.is_some() {
            "⚠ warn"
        } else if ag.protected {
            "✓ armed"
        } else if ag.detected {
            "✗ unarmed"
        } else {
            "· n/a"
        };
        let _ = writeln!(
            out,
            "│ {} │ {} │ {} │ {} │",
            pad_display(&ag.agent, 12),
            pad_display(det, 8),
            pad_display(hook, 9),
            pad_display(&ag.config_path, 37),
        );
    }
    out.push_str(
        "└──────────────┴──────────┴───────────┴───────────────────────────────────────┘\n",
    );
    for ag in &report.agents {
        if let Some(ref w) = ag.warning {
            let _ = writeln!(out, "  ⚠ {}: {w}", ag.agent);
        }
    }
    out.push('\n');

    // Section 3: Live AgentShield Engine Sanity Probe
    let probe_badge = if report.shield_probe_passed {
        "PASS"
    } else {
        "FAIL"
    };
    let _ = writeln!(
        out,
        "3. AgentShield Live In-Process Probe [{}] (total: {} µs)",
        probe_badge, report.shield_probe_total_us
    );
    out.push_str(
        "┌────────────────────────┬────────┬────────┬──────────────────────────┬─────────┐\n",
    );
    out.push_str(
        "│ Command                │ Expect │ Actual │ Rule                     │ Latency │\n",
    );
    out.push_str(
        "├────────────────────────┼────────┼────────┼──────────────────────────┼─────────┤\n",
    );
    for p in &report.shield_probes {
        let mark = if p.passed { "✓" } else { "✗" };
        let actual = format!("{mark} {}", p.actual);
        let rule = p.rule_id.as_deref().unwrap_or("—");
        let lat = format!("{} µs", p.elapsed_us);
        let _ = writeln!(
            out,
            "│ {} │ {} │ {} │ {} │ {} │",
            pad_display(&p.command, 22),
            pad_display(&p.expected, 6),
            pad_display(&actual, 6),
            pad_display(rule, 24),
            pad_display(&lat, 7),
        );
    }
    out.push_str(
        "└────────────────────────┴────────┴────────┴──────────────────────────┴─────────┘\n",
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TempDirGuard;
    use std::fs;

    #[test]
    fn shield_sanity_probes_all_pass_in_process() {
        let probes = run_shield_probes();
        assert_eq!(probes.len(), 3);
        assert!(
            probes.iter().all(|p| p.passed),
            "expected all 3 shield probes to pass, got: {probes:#?}"
        );
        assert_eq!(probes[0].actual, "deny");
        assert_eq!(probes[1].actual, "allow");
        assert_eq!(probes[2].actual, "deny");
    }

    #[test]
    fn doctor_detects_agent_configs_and_missing_binaries_cleanly() {
        let temp = TempDirGuard::create("agentkit-doctor-utest").expect("temp dir");
        let fake_home = temp.path().join("home");
        fs::create_dir_all(fake_home.join(".claude")).expect("mkdir .claude");
        fs::write(
            fake_home.join(".claude/settings.json"),
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agentshield hook"}]}]}}"#,
        )
        .expect("write claude settings");
        fs::create_dir_all(fake_home.join(".codex")).expect("mkdir .codex");

        let report = run_doctor_with(&fake_home, None, Some(OsStr::new("")));
        assert!(report.ok);
        assert!(report.shield_probe_passed);
        assert_eq!(report.binaries_total, 8);
        assert_eq!(report.binaries_available, 0);
        assert_eq!(report.agents_detected, 2);
        assert_eq!(report.agents_protected, 1);

        let claude = report.agents.iter().find(|a| a.agent == "claude").unwrap();
        assert!(claude.detected);
        assert!(claude.protected);
        let codex = report.agents.iter().find(|a| a.agent == "codex").unwrap();
        assert!(codex.detected);
        assert!(!codex.protected);

        let table = render_doctor_table(&report);
        assert!(table.contains("AgentKit Doctor"));
        assert!(table.contains("1/2 detected protected"));
        assert!(table.contains("PASS"));
    }

    #[test]
    fn doctor_recognizes_agentshield_guard_wrapper_hook_as_armed() {
        let temp = TempDirGuard::create("agentkit-doctor-wrapper").expect("temp dir");
        let fake_home = temp.path().join("home");
        fs::create_dir_all(fake_home.join(".claude")).expect("mkdir .claude");
        fs::write(
            fake_home.join(".claude/settings.json"),
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash|Write|Edit|MultiEdit","hooks":[{"type":"command","command":"$HOME/.claude/hooks/hook-group-dispatcher.sh --pretool-mux $HOME/.claude/hooks/other.sh $HOME/.claude/hooks/agentshield-guard.sh"}]}]}}"#,
        )
        .expect("write wrapper settings");
        fs::create_dir_all(fake_home.join(".codex")).expect("mkdir .codex");
        fs::write(
            fake_home.join(".codex/hooks.json"),
            r#"{"hooks":{"PreToolUse":[{"command":"$HOME/.codex/hooks/unrelated.sh"}]}}"#,
        )
        .expect("write unrelated codex hooks");

        let report = run_doctor_with(&fake_home, None, Some(OsStr::new("")));
        assert!(report.ok);
        assert_eq!(report.agents_detected, 2);
        assert_eq!(report.agents_protected, 1);

        let claude = report.agents.iter().find(|a| a.agent == "claude").unwrap();
        assert!(claude.detected);
        assert!(claude.protected);
        let codex = report.agents.iter().find(|a| a.agent == "codex").unwrap();
        assert!(codex.detected);
        assert!(!codex.protected);

        let table = render_doctor_table(&report);
        assert!(table.contains("1/2 detected protected"));
        assert!(table.contains("✓ armed"));
        assert!(table.contains("✗ unarmed"));
    }

    #[test]
    fn doctor_table_prints_full_untruncated_agent_warnings() {
        let temp = TempDirGuard::create("agentkit-doctor-warn").expect("temp dir");
        let fake_home = temp.path().join("home");
        fs::create_dir_all(fake_home.join(".claude")).expect("mkdir .claude");
        fs::write(
            fake_home.join(".claude/settings.json"),
            vec![b' '; 600 * 1024],
        )
        .expect("write oversized settings");

        let report = run_doctor_with(&fake_home, None, Some(OsStr::new("")));
        assert!(!report.ok);
        let table = render_doctor_table(&report);
        assert!(table.contains("⚠ warn"));
        assert!(
            table.contains("⚠ claude: config exceeds 524288 byte inspection cap"),
            "expected full untruncated warning beneath Section 2:\n{table}"
        );
    }

    #[test]
    fn doctor_distinguishes_sibling_and_path_binary_sources_deterministically() {
        let temp = TempDirGuard::create("agentkit-doctor-bins").expect("temp dir");
        let fake_home = temp.path().join("home");
        let sibling_dir = temp.path().join("sibling");
        let path_dir = temp.path().join("path");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::create_dir_all(&path_dir).unwrap();

        let mk_exec = |dir: &Path, name: &str| {
            let p = dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
            fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        };

        mk_exec(&sibling_dir, "agentshield");
        mk_exec(&path_dir, "agentshield"); // sibling must win over PATH
        mk_exec(&path_dir, "agentmux"); // PATH-only discovery

        let report = run_doctor_with(&fake_home, Some(&sibling_dir), Some(path_dir.as_os_str()));
        assert_eq!(report.binaries_available, 2);

        let shield = report
            .binaries
            .iter()
            .find(|b| b.name == "agentshield")
            .unwrap();
        assert!(shield.available);
        assert_eq!(shield.source, "sibling");

        let mux = report
            .binaries
            .iter()
            .find(|b| b.name == "agentmux")
            .unwrap();
        assert!(mux.available);
        assert_eq!(mux.source, "path");
    }
}
