//! Core AgentShield evaluation engine.
//!
//! Orchestrates bounded O(n) parsing, normalization, recursive sub-shell/heredoc/base64
//! inspection, semantic analyzers, custom rules, allowlist checks, human approvals, and tracing.

use crate::analyzers;
use crate::approval;
use crate::policy::{EnforcementMode, Policy};
use crate::shell::normalizer::{NormalizedCommand, normalize_ast_with_timeout};
use crate::shell::parser::{RedirectKind, parse_shell};
use crate::shell::script_scan::{analyze_inline_script, extract_nested_shell_calls};
use crate::types::{Decision, EvalContext, EvalReport, Finding, PackId, Severity, TracedCommand};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Evaluate a shell command string end-to-end.
pub fn evaluate_command(
    command: &str,
    ctx: &EvalContext,
    policy: &Policy,
    consume_approval: bool,
) -> EvalReport {
    let t0 = Instant::now();
    let cmd_hash = sha256_hex(command);

    // 1. Fail-closed on invalid/corrupted policy files
    if let Some(err) = &policy.load_error {
        let finding = Finding {
            rule_id: "runtime.policy-load-error".to_string(),
            pack: PackId::Runtime,
            severity: Severity::Critical,
            decision: if policy.fail_closed {
                Decision::Deny
            } else {
                Decision::Warn
            },
            title: "Policy configuration load failure (fail-closed)".to_string(),
            reason: err.clone(),
            suggestion: "Fix the TOML syntax error in your AgentShield policy file and verify with 'agentshield doctor'.".to_string(),
            matched_command: command.to_string(),
            line: None,
            origin: "runtime".to_string(),
        };
        return EvalReport {
            decision: finding.decision,
            primary_finding: Some(finding.clone()),
            findings: vec![finding],
            traced_commands: Vec::new(),
            parse_warnings: Vec::new(),
            indeterminate: true,
            approved_by: None,
            approval_code: None,
            command_sha256: cmd_hash,
            elapsed_us: t0.elapsed().as_micros() as u64,
            policy_notes: policy.notes.clone(),
            metadata: BTreeMap::new(),
        };
    }

    let mut findings = Vec::new();
    let mut traced = Vec::new();
    let mut parse_warnings = Vec::new();
    let mut indeterminate = false;

    // 2. Recursive bounded shell analysis queue: (snippet, origin, cwd_override, in_timeout, depth)
    let mut queue: Vec<(String, String, Option<std::path::PathBuf>, bool, usize)> =
        vec![(command.to_string(), "command".to_string(), None, false, 0)];

    while let Some((snippet, origin, cwd_override, in_timeout, depth)) = queue.pop() {
        if depth > policy.limits.max_recursion_depth {
            indeterminate = true;
            parse_warnings.push(format!(
                "recursive shell expansion exceeded depth limit ({})",
                policy.limits.max_recursion_depth
            ));
            continue;
        }
        if snippet.trim().is_empty() {
            continue;
        }

        let parsed = parse_shell(&snippet, policy.limits);
        if parsed.indeterminate {
            indeterminate = true;
        }
        parse_warnings.extend(parsed.warnings);

        let mut sub_ctx = ctx.clone();
        if let Some(c) = cwd_override {
            sub_ctx.cwd = c;
        }

        // Queue command substitutions discovered inside unquoted heredocs (<<EOF)
        for sub in parsed.heredoc_substitutions {
            queue.push((
                sub,
                "heredoc-sub".to_string(),
                Some(sub_ctx.cwd.clone()),
                in_timeout,
                depth + 1,
            ));
        }

        let norm = normalize_ast_with_timeout(&parsed.ast, &sub_ctx, &origin, in_timeout);
        if norm.indeterminate {
            indeterminate = true;
        }
        parse_warnings.extend(norm.warnings);

        // Structural AST hazards (fork bombs, unbounded infinite busy-loops)
        analyzers::analyze_hazards(&norm.structural_hazards, policy, &mut findings);

        // Pipeline-level analyzers (curl|sh, cat ~/.ssh/id_rsa | nc)
        for pipe in &norm.pipelines {
            analyzers::analyze_pipeline(pipe, policy, &mut findings);
        }

        // Command-level analyzers + custom rules
        for cmd in &norm.commands {
            traced.push(to_trace(cmd));
            analyzers::analyze_command(cmd, &sub_ctx, policy, &mut findings);
            if policy.is_pack_enabled(PackId::Custom) {
                for rule in &policy.custom_rules {
                    if rule.matches_command(cmd) {
                        findings.push(rule.to_finding(cmd));
                    }
                }
            }
        }

        // Inline scripts (Python, Node/JS, Ruby, Perl, PowerShell, SQL)
        for script in &norm.inline_scripts {
            let script_findings = analyze_inline_script(script);
            for f in script_findings {
                if policy.is_pack_enabled(f.pack) {
                    findings.push(f);
                }
            }
            // Extract literal shell strings from `os.system(...)`, `subprocess.run(...)`, `execSync(...)`
            for nested_sh in extract_nested_shell_calls(script) {
                queue.push((
                    nested_sh,
                    format!("{}:shell-call", script.origin),
                    Some(sub_ctx.cwd.clone()),
                    in_timeout,
                    depth + 1,
                ));
            }
        }

        // Embedded shells (`bash -c`, `eval`, `ssh`, `cat <<EOF | sh`, `base64 -d | sh`, `$(...)`)
        for (emb_code, emb_origin, emb_cwd, emb_timeout) in norm.embedded_shells {
            queue.push((emb_code, emb_origin, emb_cwd, emb_timeout, depth + 1));
        }
    }

    // 3. Deduplicate & apply user-configured disabled_rules / allowlist
    let mut seen = HashSet::new();
    let mut filtered_findings = Vec::new();
    let mut policy_notes = policy.notes.clone();

    for f in findings {
        if policy.is_rule_disabled(&f.rule_id) {
            policy_notes.push(format!("suppressed disabled rule '{}'", f.rule_id));
            continue;
        }
        if let Some(reason) =
            policy.is_allowlisted(command, &f.matched_command, &f.rule_id, &ctx.cwd)
        {
            policy_notes.push(format!("allowlisted rule '{}' ({reason})", f.rule_id));
            continue;
        }
        let key = (f.rule_id.clone(), f.matched_command.clone());
        if seen.insert(key) {
            filtered_findings.push(f);
        }
    }

    // 4. Handle indeterminate parse/budget state (fail-closed by default!)
    if indeterminate
        && filtered_findings
            .iter()
            .all(|f| f.decision < Decision::Deny)
    {
        let decision = if policy.fail_closed {
            Decision::Deny
        } else {
            Decision::Warn
        };
        filtered_findings.push(Finding {
            rule_id: "runtime.indeterminate-analysis".to_string(),
            pack: PackId::Runtime,
            severity: Severity::High,
            decision,
            title: "Command analysis was incomplete or exceeded safety bounds".to_string(),
            reason: format!(
                "AgentShield could not safely finish analyzing this command ({}). Failing {} to prevent parser-bypass attacks.",
                parse_warnings.join("; "),
                if policy.fail_closed { "closed" } else { "open (warn)" }
            ),
            suggestion: "Simplify the command, avoid deeply nested or malformed quoting/substitutions, or inspect with 'agentshield explain'.".to_string(),
            matched_command: command.chars().take(160).collect(),
            line: None,
            origin: "runtime".to_string(),
        });
    }

    // 5. Sort findings by (decision DESC, severity DESC) so primary_finding is always the worst hit
    filtered_findings.sort_by(|a, b| {
        b.decision
            .cmp(&a.decision)
            .then_with(|| b.severity.cmp(&a.severity))
    });

    let primary_finding = filtered_findings.first().cloned();
    let mut final_decision = primary_finding
        .as_ref()
        .map(|f| f.decision)
        .unwrap_or(Decision::Allow);

    // 6. Check single-use human approval grant if blocked
    let mut approved_by = None;
    let mut approval_code = None;
    if final_decision == Decision::Deny {
        if let Some(pf) = &primary_finding {
            if consume_approval {
                if let Some(grant_id) =
                    approval::try_consume_approval(&ctx.home, &cmd_hash, &ctx.cwd, &pf.rule_id)
                {
                    final_decision = Decision::Allow;
                    approved_by = Some(grant_id);
                    policy_notes.push("allowed via single-use human terminal approval".to_string());
                } else if let Ok(code) = approval::record_pending_denial(
                    &ctx.home,
                    command,
                    &cmd_hash,
                    &ctx.cwd,
                    &pf.rule_id,
                    &pf.title,
                ) {
                    approval_code = Some(code);
                }
            } else {
                approval_code = Some(approval::short_code_for(&cmd_hash, &pf.rule_id));
            }
        }
    }

    // 7. Audit mode downgrades Deny/Ask to Warn while keeping full findings visible
    if policy.mode == EnforcementMode::Audit && final_decision >= Decision::Ask {
        policy_notes.push(format!(
            "audit mode active: downgraded '{}' to 'warn'",
            final_decision.as_str()
        ));
        final_decision = Decision::Warn;
    }

    EvalReport {
        decision: final_decision,
        findings: filtered_findings,
        primary_finding,
        traced_commands: traced,
        parse_warnings,
        indeterminate,
        approved_by,
        approval_code,
        command_sha256: cmd_hash,
        elapsed_us: t0.elapsed().as_micros() as u64,
        policy_notes,
        metadata: BTreeMap::new(),
    }
}

/// Evaluate a file write/edit tool invocation (Write, Edit, MultiEdit, write_file, edit_file).
pub fn evaluate_file_tool(
    file_path: &str,
    content: Option<&str>,
    ctx: &EvalContext,
    policy: &Policy,
) -> EvalReport {
    let t0 = Instant::now();
    let hash_input = format!("file:{file_path}");
    let cmd_hash = sha256_hex(&hash_input);

    // Fail-closed on invalid/corrupted policy files (matches evaluate_command!)
    if let Some(err) = &policy.load_error {
        let finding = Finding {
            rule_id: "runtime.policy-load-error".to_string(),
            pack: PackId::Runtime,
            severity: Severity::Critical,
            decision: if policy.fail_closed {
                Decision::Deny
            } else {
                Decision::Warn
            },
            title: "Policy configuration load failure (fail-closed)".to_string(),
            reason: err.clone(),
            suggestion: "Fix the TOML syntax error in your AgentShield policy file and verify with 'agentshield doctor'.".to_string(),
            matched_command: file_path.to_string(),
            line: None,
            origin: "runtime".to_string(),
        };
        return EvalReport {
            decision: finding.decision,
            primary_finding: Some(finding.clone()),
            findings: vec![finding],
            traced_commands: Vec::new(),
            parse_warnings: Vec::new(),
            indeterminate: true,
            approved_by: None,
            approval_code: None,
            command_sha256: cmd_hash,
            elapsed_us: t0.elapsed().as_micros() as u64,
            policy_notes: policy.notes.clone(),
            metadata: BTreeMap::new(),
        };
    }

    let mut findings = analyzers::tool_guard::analyze_file_write(file_path, content, ctx, policy);
    findings.retain(|f| !policy.is_rule_disabled(&f.rule_id));
    findings.sort_by(|a, b| {
        b.decision
            .cmp(&a.decision)
            .then_with(|| b.severity.cmp(&a.severity))
    });

    let primary_finding = findings.first().cloned();
    let mut final_decision = primary_finding
        .as_ref()
        .map(|f| f.decision)
        .unwrap_or(Decision::Allow);

    let mut policy_notes = policy.notes.clone();
    if policy.mode == EnforcementMode::Audit && final_decision >= Decision::Ask {
        policy_notes.push("audit mode active: downgraded file guard deny to warn".to_string());
        final_decision = Decision::Warn;
    }

    EvalReport {
        decision: final_decision,
        findings,
        primary_finding,
        traced_commands: Vec::new(),
        parse_warnings: Vec::new(),
        indeterminate: false,
        approved_by: None,
        approval_code: None,
        command_sha256: cmd_hash,
        elapsed_us: t0.elapsed().as_micros() as u64,
        policy_notes,
        metadata: BTreeMap::new(),
    }
}

fn to_trace(cmd: &NormalizedCommand) -> TracedCommand {
    TracedCommand {
        raw: cmd.raw.clone(),
        program: cmd.program.clone(),
        args: cmd.args.iter().map(|w| w.value.clone()).collect(),
        wrappers: cmd.wrappers.clone(),
        virtual_cwd: cmd.virtual_cwd.as_ref().map(|p| p.display().to_string()),
        origin: cmd.origin.clone(),
        safe_temp_vars: cmd.safe_temp_vars.iter().cloned().collect(),
        redirects: cmd
            .redirects
            .iter()
            .map(|r| {
                let op = match r.kind {
                    RedirectKind::Write => ">",
                    RedirectKind::Append => ">>",
                    RedirectKind::Read => "<",
                    RedirectKind::ReadWrite => "<>",
                    RedirectKind::HereString => "<<<",
                    RedirectKind::HereDoc => "<<",
                    RedirectKind::DupOut => ">&",
                    RedirectKind::DupIn => "<&",
                    RedirectKind::WriteBoth => "&>",
                    RedirectKind::AppendBoth => "&>>",
                };
                format!("{op} {}", r.target.value)
            })
            .collect(),
    }
}
