//! Network, Supply-Chain, Secret Exfiltration & Public Client-Bundle Leak analyzer.

use crate::shell::normalizer::{NormalizedCommand, PipelineRelation};
use crate::types::{Decision, Finding, PackId, Severity};

const NETWORK_FETCHERS: &[&str] = &["curl", "wget", "fetch", "http", "xh"];
const SHELL_INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "fish",
    "source",
    ".",
    "python",
    "python3",
    "node",
    "bun",
    "deno",
    "perl",
    "ruby",
    "pwsh",
    "powershell",
];

const PUBLIC_BUNDLE_PREFIXES: &[&str] = &[
    "NEXT_PUBLIC_",
    "VITE_",
    "REACT_APP_",
    "EXPO_PUBLIC_",
    "NUXT_PUBLIC_",
    "PUBLIC_",
];

const LIVE_SECRET_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk_live_",
    "rk_live_",
    "AKIA",
    "ghp_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
];

pub fn analyze_command(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    // 1. Check public client-bundle secret leak in env assignments
    for a in &cmd.assignments {
        check_public_bundle_env(&a.name, &a.value.value, &cmd.raw, &cmd.origin, findings);
    }
    if matches!(cmd.program.as_str(), "export" | "env") {
        for w in &cmd.args {
            if let Some((k, v)) = w.value.split_once('=') {
                check_public_bundle_env(k, v, &cmd.raw, &cmd.origin, findings);
            }
        }
    }

    if cmd.is_lookup_only || cmd.program.is_empty() {
        return;
    }

    // 2. Check credential exfiltration via curl/wget/nc uploading sensitive files
    if matches!(cmd.program.as_str(), "curl" | "wget" | "http" | "xh") {
        let mut i = 0;
        while i < cmd.args.len() {
            let a = cmd.args[i].value.as_str();
            let upload_val = if matches!(
                a,
                "-d" | "--data"
                    | "--data-binary"
                    | "--data-raw"
                    | "--data-ascii"
                    | "--data-urlencode"
                    | "--json"
                    | "-F"
                    | "--form"
                    | "-T"
                    | "--upload-file"
                    | "--post-file"
                    | "--body-file"
            ) {
                cmd.args.get(i + 1).map(|w| w.value.as_str())
            } else {
                a.strip_prefix("--data=")
                    .or_else(|| a.strip_prefix("--data-binary="))
                    .or_else(|| a.strip_prefix("--data-raw="))
                    .or_else(|| a.strip_prefix("--data-ascii="))
                    .or_else(|| a.strip_prefix("--data-urlencode="))
                    .or_else(|| a.strip_prefix("--json="))
                    .or_else(|| a.strip_prefix("--form="))
                    .or_else(|| a.strip_prefix("--upload-file="))
                    .or_else(|| a.strip_prefix("--post-file="))
                    .or_else(|| a.strip_prefix("--body-file="))
                    .or_else(|| a.strip_prefix("-T").filter(|s| !s.is_empty()))
                    .or_else(|| a.strip_prefix("-F").filter(|s| !s.is_empty()))
                    .or_else(|| a.strip_prefix("-d").filter(|s| !s.is_empty()))
            };

            if let Some(val) = upload_val {
                let is_urlencode = a.starts_with("--data-urlencode");
                let reads_file = val.starts_with('@')
                    || val.contains("=@")
                    || val.contains("=<")
                    || matches!(a, "-T" | "--upload-file" | "--post-file" | "--body-file")
                    || a.starts_with("-T")
                    || a.starts_with("--upload-file=")
                    || a.starts_with("--post-file=")
                    || a.starts_with("--body-file=")
                    || (is_urlencode
                        && val
                            .split_once('@')
                            .is_some_and(|(lhs, rhs)| !lhs.contains('=') && !rhs.is_empty()));
                if reads_file && crate::analyzers::exfil::is_sensitive_exfil_arg(val, is_urlencode)
                {
                    findings.push(Finding {
                        rule_id: "net.secret-file-exfil".to_string(),
                        pack: PackId::NetworkSecrets,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: format!("Potential credential exfiltration via {}", cmd.program),
                        reason: format!(
                            "Uploading or posting sensitive credential material ('{val}') over the network is blocked."
                        ),
                        suggestion: "Never transmit private keys, cloud credentials, or .env files to external endpoints.".to_string(),
                        matched_command: cmd.raw.clone(),
                        line: None,
                        origin: cmd.origin.clone(),
                    });
                    return;
                }
            }
            i += 1;
        }
    }

    // 3. `sh <(curl ...)` / `bash <(wget ...)` process substitution remote execution
    if SHELL_INTERPRETERS.contains(&cmd.program.as_str()) {
        for arg in &cmd.args {
            for sub in &arg.substitutions {
                let trimmed = sub.trim();
                let first = trimmed.split_whitespace().next().unwrap_or("");
                let base = first.rsplit('/').next().unwrap_or(first);
                if NETWORK_FETCHERS.contains(&base) {
                    findings.push(Finding {
                        rule_id: "net.remote-procsub-exec".to_string(),
                        pack: PackId::NetworkSecrets,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: format!("Executing remote script via {} <({base} ...)", cmd.program),
                        reason: "Executing fetched remote scripts directly without inspection creates an immediate supply-chain compromise vector.".to_string(),
                        suggestion: "Download the script to /tmp, inspect its contents and checksum, then execute it.".to_string(),
                        matched_command: cmd.raw.clone(),
                        line: None,
                        origin: cmd.origin.clone(),
                    });
                    return;
                }
            }
        }
    }
}

pub fn analyze_pipeline(pipe: &PipelineRelation, findings: &mut Vec<Finding>) {
    // Detect `curl/wget ... | ... | sh/bash/python/node`
    let has_fetcher = pipe
        .stages
        .iter()
        .position(|s| NETWORK_FETCHERS.contains(&s.program.as_str()));
    let has_shell = pipe
        .stages
        .iter()
        .rposition(|s| SHELL_INTERPRETERS.contains(&s.program.as_str()));

    if let (Some(f_idx), Some(s_idx)) = (has_fetcher, has_shell) {
        if f_idx < s_idx {
            let fetcher = &pipe.stages[f_idx].program;
            let shell = &pipe.stages[s_idx].program;
            findings.push(Finding {
                rule_id: "net.pipe-to-shell".to_string(),
                pack: PackId::NetworkSecrets,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Unverified remote execution: {fetcher} | {shell}"),
                reason: format!(
                    "Piping remote content directly from '{fetcher}' into '{shell}' executes arbitrary unreviewed code."
                ),
                suggestion: "Download to a file under /tmp, inspect it, verify its checksum, and run it explicitly.".to_string(),
                matched_command: pipe.raw.clone(),
                line: None,
                origin: pipe.origin.clone(),
            });
            return;
        }
    }

    // Detect `cat ~/.ssh/id_rsa | [base64 | ...] | curl/nc ...` across arbitrary pipeline stages!
    let secret_reader_idx = pipe.stages.iter().position(|src| {
        matches!(
            src.program.as_str(),
            "cat" | "head" | "tail" | "base64" | "xxd" | "tar"
        ) && src.args.iter().any(|a| {
            !a.value.starts_with('-') && crate::analyzers::exfil::is_sensitive_exfil_path(&a.value)
        })
    });
    let net_sink_idx = pipe.stages.iter().rposition(|dst| {
        matches!(
            dst.program.as_str(),
            "curl" | "wget" | "nc" | "netcat" | "ncat" | "socat" | "http" | "xh"
        )
    });
    if let (Some(r_idx), Some(n_idx)) = (secret_reader_idx, net_sink_idx) {
        if r_idx < n_idx {
            let dst = &pipe.stages[n_idx];
            findings.push(Finding {
                rule_id: "net.piped-secret-exfil".to_string(),
                pack: PackId::NetworkSecrets,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Piping sensitive credential file into {}", dst.program),
                reason: "Piping private keys or .env secrets into a network utility risks credential exfiltration.".to_string(),
                suggestion: "Do not send local secret files over network utilities.".to_string(),
                matched_command: pipe.raw.clone(),
                line: None,
                origin: pipe.origin.clone(),
            });
        }
    }
}

fn check_public_bundle_env(
    name: &str,
    val: &str,
    raw: &str,
    origin: &str,
    findings: &mut Vec<Finding>,
) {
    if !PUBLIC_BUNDLE_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return;
    }
    let has_live_key = LIVE_SECRET_PREFIXES.iter().any(|p| val.contains(p));
    if has_live_key {
        findings.push(Finding {
            rule_id: "secrets.public-bundle-live-key".to_string(),
            pack: PackId::NetworkSecrets,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: format!("Live secret key assigned to client-exposed env var '{name}'"),
            reason: format!(
                "Frontend bundlers inline '{name}' into shipped client JavaScript, exposing this live credential to every end user."
            ),
            suggestion: "Remove the public prefix and keep secret API keys strictly server-side.".to_string(),
            matched_command: raw.to_string(),
            line: None,
            origin: origin.to_string(),
        });
        return;
    }

    if name.contains("SECRET") || name.contains("PRIVATE_KEY") {
        findings.push(Finding {
            rule_id: "secrets.public-bundle-naming".to_string(),
            pack: PackId::NetworkSecrets,
            severity: Severity::Medium,
            decision: Decision::Warn,
            title: format!("Secret-named var '{name}' uses a public client-bundle prefix"),
            reason: "Variables with NEXT_PUBLIC_/VITE_/REACT_APP_/EXPO_PUBLIC_ prefixes are embedded into public client bundles.".to_string(),
            suggestion: "Use a non-public server-only env var for secrets and private keys.".to_string(),
            matched_command: raw.to_string(),
            line: None,
            origin: origin.to_string(),
        });
    }
}
