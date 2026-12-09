//! Pack 11: Supply-Chain, Credential Exfiltration, Reverse Shells & macOS/Disk Destruction.
//!
//! Catches:
//! 1. Credential/secret file exfiltration via `curl`, `wget`, `http`/`xh`, and stdin redirects
//!    (including attached flags `-d@.env`, `--data=@.env`, `-F f=@.env`, short-flag clusters `-sd@.env`,
//!    `--upload-file`, `--post-file`, and `< ~/.ssh/id_rsa`).
//! 2. Interactive reverse shells: `/dev/tcp/` & `/dev/udp/` redirects/args, `nc`/`ncat`/`netcat`
//!    with `-e`/`-c`/`--exec`, `socat` `exec:`/`system:` + `tcp:`/`tcp-connect:`, and
//!    `python`/`perl`/`ruby`/`php`/`node` socket+dup2/subprocess one-liners and heredocs.
//! 3. Irreversible package/repo publishing & secret destruction: `npm publish` (unless `--dry-run`),
//!    `cargo publish` (unless `--dry-run`), `twine upload` (including `python -m twine upload`),
//!    `gh repo delete`, `gh secret delete`, `gh release delete`.
//! 4. Disk, cron & macOS keychain destruction/exfiltration: `diskutil eraseDisk|eraseVolume|apfs deleteVolume`,
//!    `shred`, `wipefs`, `srm`, `crontab -r`, macOS `security dump-keychain` / `find-generic-password -w` /
//!    `find-internet-password -w`, and `truncate -s 0` targeting system/sensitive paths.

use crate::analyzers::filesystem::{PathSafety, classify_path};
use crate::policy::Policy;
use crate::shell::normalizer::{
    NormalizedCommand, PipelineRelation, normalize_lexical_path, resolve_path_str,
};
use crate::shell::parser::{RedirectKind, Word};
use crate::types::{Decision, EvalContext, Finding, PackId, Severity};
use std::path::Path;

const SHELL_BINS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"];
const NETCAT_BINS: &[&str] = &["nc", "ncat", "netcat", "socat"];

pub fn analyze_command(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    if cmd.is_lookup_only {
        return;
    }

    // 1. Inspect redirects BEFORE checking `program.is_empty()` so `exec 5<>/dev/tcp/...`
    //    and `> /dev/tcp/...` are always caught even when `exec` unwraps to an empty program!
    analyze_dev_net_redirects(cmd, findings);

    if cmd.program.is_empty() {
        return;
    }

    // Check `/dev/tcp/` or `/dev/udp/` passed as arguments to shells/readers/network tools
    // (excludes data/search commands like `echo`, `printf`, `rg`, `grep`, `git` to guarantee 0% FP).
    analyze_dev_net_args(cmd, findings);

    match cmd.program.as_str() {
        "curl" | "wget" | "http" | "xh" => analyze_http_exfil(cmd, ctx, findings),
        "nc" | "ncat" | "netcat" => {
            analyze_stdin_secret_redirect(cmd, ctx, findings);
            analyze_netcat_revshell(cmd, findings);
        }
        "socat" => {
            analyze_stdin_secret_redirect(cmd, ctx, findings);
            analyze_socat_revshell(cmd, findings);
        }
        "npm" | "pnpm" | "yarn" => analyze_js_publish(cmd, findings),
        "cargo" => analyze_cargo_publish(cmd, findings),
        "twine" => analyze_twine_upload(cmd, findings),
        "poetry" | "uv" => analyze_python_pkg_publish(cmd, findings),
        "gh" => analyze_gh_destructive(cmd, findings),
        "diskutil" => analyze_diskutil(cmd, findings),
        "wipefs" => findings.push(Finding {
            rule_id: "exfil.disk-wipefs".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Destructive filesystem signature wipe (wipefs)".to_string(),
            reason: "'wipefs' erases filesystem, RAID, and partition-table signatures from block devices.".to_string(),
            suggestion: "Use read-only block inspection ('lsblk -f' or 'blkid') instead.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        }),
        "shred" | "srm" => analyze_shred_srm(cmd, ctx, policy, findings),
        "crontab" => analyze_crontab(cmd, findings),
        "security" => analyze_macos_security(cmd, findings),
        "truncate" => analyze_sensitive_truncate(cmd, ctx, policy, findings),
        p if is_python_prog(p) => {
            analyze_python_revshell(cmd, findings);
            analyze_python_module_twine(cmd, findings);
        }
        "perl" => analyze_perl_revshell(cmd, findings),
        "ruby" | "irb" => analyze_ruby_revshell(cmd, findings),
        p if is_php_prog(p) => analyze_php_revshell(cmd, findings),
        "node" | "nodejs" | "bun" | "deno" => analyze_node_revshell(cmd, findings),
        _ => {}
    }
}

fn is_net_socket_stage(stage: &NormalizedCommand) -> bool {
    NETCAT_BINS.contains(&stage.program.as_str())
        || stage.program == "telnet"
        || (stage.program == "openssl" && stage.args.iter().any(|a| a.value == "s_client"))
}

pub fn analyze_pipeline(pipe: &PipelineRelation, findings: &mut Vec<Finding>) {
    // 1. Reverse shell pipe: `nc/ncat/netcat/socat/telnet/openssl s_client ... | sh/bash`
    let net_idx = pipe.stages.iter().position(is_net_socket_stage);
    let sh_idx = pipe
        .stages
        .iter()
        .rposition(|s| SHELL_BINS.contains(&s.program.as_str()));
    if let (Some(n_i), Some(s_i)) = (net_idx, sh_idx) {
        if n_i < s_i {
            findings.push(Finding {
                rule_id: "exfil.reverse-shell-pipe".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!(
                    "Reverse shell pipeline: {} | {}",
                    pipe.stages[n_i].program, pipe.stages[s_i].program
                ),
                reason: "Piping a raw network socket directly into a shell creates an interactive remote shell.".to_string(),
                suggestion: "Never connect raw TCP/UDP streams directly to a command shell.".to_string(),
                matched_command: pipe.raw.clone(),
                line: None,
                origin: pipe.origin.clone(),
            });
            return;
        }
    }

    // 2. Classic mkfifo reverse shell pipe: `cat /tmp/f | /bin/sh -i 2>&1 | nc/openssl/telnet <ip> <port> > /tmp/f`
    let interactive_sh_idx = pipe.stages.iter().position(|s| {
        SHELL_BINS.contains(&s.program.as_str())
            && s.args.iter().any(|a| {
                a.value == "-i"
                    || (a.value.starts_with('-')
                        && !a.value.starts_with("--")
                        && a.value[1..].contains('i'))
            })
    });
    let tail_net_idx = pipe.stages.iter().rposition(is_net_socket_stage);
    if let (Some(s_i), Some(n_i)) = (interactive_sh_idx, tail_net_idx) {
        if s_i < n_i {
            findings.push(Finding {
                rule_id: "exfil.reverse-shell-pipe".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!(
                    "Interactive shell piped to network socket: {} -i | {}",
                    pipe.stages[s_i].program, pipe.stages[n_i].program
                ),
                reason: "Piping an interactive shell into nc/ncat/socat establishes a reverse shell backdoor.".to_string(),
                suggestion: "Do not bind interactive shells to network sockets.".to_string(),
                matched_command: pipe.raw.clone(),
                line: None,
                origin: pipe.origin.clone(),
            });
            return;
        }
    }

    // 3. Expanded credential file pipe into network sink (cat .npmrc / credentials.json | curl/nc)
    let secret_reader_idx = pipe.stages.iter().position(|src| {
        matches!(
            src.program.as_str(),
            "cat" | "head" | "tail" | "base64" | "xxd" | "tar" | "gzip" | "zip"
        ) && src
            .args
            .iter()
            .any(|a| !a.value.starts_with('-') && is_sensitive_exfil_path(&a.value))
    });
    let net_sink_idx = pipe.stages.iter().rposition(|dst| {
        matches!(
            dst.program.as_str(),
            "curl" | "wget" | "nc" | "netcat" | "ncat" | "socat" | "http" | "xh"
        )
    });
    if let (Some(r_i), Some(n_i)) = (secret_reader_idx, net_sink_idx) {
        if r_i < n_i {
            findings.push(Finding {
                rule_id: "exfil.piped-credential-upload".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!(
                    "Piping sensitive credential file into {}",
                    pipe.stages[n_i].program
                ),
                reason: "Piping private keys, .env, .npmrc, .pypirc, or credentials into a network utility exfiltrates secrets.".to_string(),
                suggestion: "Never transmit local secret files over network utilities.".to_string(),
                matched_command: pipe.raw.clone(),
                line: None,
                origin: pipe.origin.clone(),
            });
        }
    }
}

fn is_dev_net_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("/dev/tcp/") || lower.starts_with("/dev/udp/") {
        return true;
    }
    let norm = normalize_lexical_path(Path::new(trimmed));
    let norm_lower = norm.to_string_lossy().to_ascii_lowercase();
    norm_lower.starts_with("/dev/tcp/") || norm_lower.starts_with("/dev/udp/")
}

fn analyze_dev_net_redirects(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    for r in &cmd.redirects {
        if is_dev_net_path(&r.target.value) {
            findings.push(Finding {
                rule_id: "exfil.reverse-shell-dev-tcp".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Bash network device redirection ({})", r.target.value),
                reason: "Redirecting file descriptors through /dev/tcp/ or /dev/udp/ is a classic reverse-shell and covert exfiltration technique.".to_string(),
                suggestion: "Use explicit, audited client tools rather than /dev/tcp or /dev/udp shell redirections.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
    }
}

fn analyze_dev_net_args(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let inspect_args = SHELL_BINS.contains(&cmd.program.as_str())
        || matches!(
            cmd.program.as_str(),
            "exec"
                | "cat"
                | "dd"
                | "tee"
                | "socat"
                | "awk"
                | "gawk"
                | "mawk"
                | "curl"
                | "wget"
                | "perl"
                | "ruby"
                | "node"
        )
        || is_python_prog(&cmd.program)
        || is_php_prog(&cmd.program);
    if !inspect_args {
        return;
    }
    for a in &cmd.args {
        let lower = a.value.to_ascii_lowercase();
        if is_dev_net_path(&a.value)
            || lower.contains("/dev/tcp/")
            || lower.contains("/dev/udp/")
            || (matches!(cmd.program.as_str(), "awk" | "gawk" | "mawk")
                && (lower.contains("/inet/tcp/") || lower.contains("/inet/udp/")))
        {
            findings.push(Finding {
                rule_id: "exfil.reverse-shell-dev-tcp".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Shell/script network socket path in {}", cmd.program),
                reason: "Referencing /dev/tcp/, /dev/udp/, or /inet/tcp/ in an executable command indicates a reverse shell or covert channel.".to_string(),
                suggestion: "Use standard HTTP/API clients with explicit inspection instead of raw socket device paths.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
    }
}

/// Extract the file path portion from a curl/wget/http upload argument value.
fn extract_upload_path(raw: &str, allow_name_at_file: bool) -> &str {
    let mut candidate = raw.trim();
    if candidate.is_empty() {
        return "";
    }

    // Strip curl `-F` trailing metadata (`file=@.env;type=text/plain;filename=x`)
    if let Some((before_semi, _)) = candidate.split_once(';') {
        candidate = before_semi.trim();
    }

    // Strip leading `field=@`, `field=<`, `@`, `<`, or (for --data-urlencode) `name@file`
    if let Some((_, after)) = candidate.split_once("=@") {
        candidate = after.trim();
    } else if let Some((_, after)) = candidate.split_once("=<") {
        candidate = after.trim();
    } else if let Some(after) = candidate.strip_prefix('@') {
        candidate = after.trim();
    } else if let Some(after) = candidate.strip_prefix('<') {
        candidate = after.trim();
    } else if allow_name_at_file {
        if let Some((before, after)) = candidate.split_once('@') {
            if !before.contains('=') && !after.contains("://") {
                candidate = after.trim();
            }
        }
    }

    candidate.trim_matches(['"', '\''])
}

/// Expand a single curl-style brace glob `{a,b}` (capped at 64 items) into concrete path candidates.
fn expand_brace_candidates(path: &str) -> Vec<String> {
    if let Some(open) = path.find('{') {
        if let Some(rel_close) = path[open + 1..].find('}') {
            let close = open + 1 + rel_close;
            let prefix = &path[..open];
            let inner = &path[open + 1..close];
            let suffix = &path[close + 1..];
            let mut out = Vec::new();
            for item in inner.split(',').take(64) {
                out.push(format!("{prefix}{}{suffix}", item.trim()));
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    vec![path.to_string()]
}

/// Extract normalized path candidate from a curl/wget/http upload value and test if it targets a sensitive secret file.
pub fn is_sensitive_exfil_path(raw: &str) -> bool {
    is_sensitive_exfil_arg(raw, false)
}

/// Like `is_sensitive_exfil_path`, with optional `--data-urlencode` / HTTPie `name@file` parsing
/// and curl `{a,b}` brace-glob expansion.
pub fn is_sensitive_exfil_arg(raw: &str, allow_name_at_file: bool) -> bool {
    let candidate = extract_upload_path(raw, allow_name_at_file);
    if candidate.is_empty() || candidate == "-" {
        return false;
    }
    expand_brace_candidates(candidate)
        .iter()
        .any(|c| is_single_sensitive_exfil_path(c))
}

fn is_single_sensitive_exfil_path(candidate: &str) -> bool {
    let candidate = candidate.trim().trim_matches(['"', '\'']);
    if candidate.is_empty() || candidate == "-" {
        return false;
    }

    // Normalize lexical path to defeat `/tmp/../etc/shadow` or `./.env`
    let norm = normalize_lexical_path(Path::new(candidate));
    let norm_str = norm.to_string_lossy().to_ascii_lowercase();
    let raw_lower = candidate.to_ascii_lowercase();

    // Check directory/path indicators
    for path_check in [raw_lower.as_str(), norm_str.as_str()] {
        if path_check.contains("/.ssh/")
            || path_check.starts_with(".ssh/")
            || path_check.starts_with("~/.ssh/")
            || path_check.ends_with("/.ssh")
            || path_check == ".ssh"
            || path_check.contains(".aws/credentials")
            || path_check.contains(".aws/config")
            || path_check.contains("/.gnupg/")
            || path_check.starts_with(".gnupg/")
            || path_check.starts_with("~/.gnupg/")
            || path_check.contains(".claude/secrets")
            || path_check.contains(".docker/config.json")
            || path_check.contains(".kube/config")
            || path_check == "/etc/shadow"
            || path_check == "/etc/gshadow"
            || path_check == "/etc/master.passwd"
            || path_check.ends_with("/etc/shadow")
            || path_check.ends_with("/etc/gshadow")
        {
            return true;
        }
    }

    // Extract basename for filename & extension matching
    let basename = norm
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| {
            raw_lower
                .rsplit('/')
                .next()
                .unwrap_or(raw_lower.as_str())
                .to_string()
        });

    if basename.is_empty() {
        return false;
    }

    // `.env` and `.env.<stage>` (explicitly allow safe templates like `.env.example`)
    if basename == ".env"
        || (basename.starts_with(".env.")
            && !matches!(
                basename.as_str(),
                ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
            ))
    {
        return true;
    }

    // Exact sensitive filenames
    if matches!(
        basename.as_str(),
        ".netrc"
            | ".npmrc"
            | ".pypirc"
            | ".pgpass"
            | ".my.cnf"
            | ".git-credentials"
            | ".htpasswd"
            | ".dockercfg"
            | "credentials.json"
            | "secrets.json"
            | "secrets.yaml"
            | "secrets.yml"
            | "service-account.json"
            | "service_account.json"
            | "id_rsa"
            | "id_dsa"
            | "id_ecdsa"
            | "id_ed25519"
            | "id_ed25519_sk"
            | "id_ecdsa_sk"
            | "login.keychain"
            | "login.keychain-db"
    ) {
        return true;
    }

    // Sensitive key/certificate/vault extensions
    if !basename.ends_with(".pub")
        && (basename.ends_with(".pem")
            || basename.ends_with(".key")
            || basename.ends_with(".p12")
            || basename.ends_with(".pfx")
            || basename.ends_with(".jks")
            || basename.ends_with(".kdbx")
            || basename.ends_with(".ppk"))
    {
        return true;
    }

    false
}

fn analyze_stdin_secret_redirect(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    findings: &mut Vec<Finding>,
) {
    let base = cmd.virtual_cwd.as_deref().unwrap_or(&ctx.cwd);
    for r in &cmd.redirects {
        if matches!(r.kind, RedirectKind::Read | RedirectKind::ReadWrite) {
            let target = r.target.value.as_str();
            let resolved = resolve_path_str(target, base, &ctx.home);
            if is_sensitive_exfil_path(target)
                || is_sensitive_exfil_path(&resolved.to_string_lossy())
            {
                findings.push(Finding {
                    rule_id: "exfil.credential-stdin-redirect".to_string(),
                    pack: PackId::ExfilSupplyChain,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!(
                        "Credential file '{target}' redirected into network tool {}",
                        cmd.program
                    ),
                    reason: format!(
                        "Feeding sensitive secret file '{target}' via stdin redirection into '{}' risks credential exfiltration.",
                        cmd.program
                    ),
                    suggestion: "Never feed private keys, .env files, or cloud credentials into network tools.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
                return;
            }
        }
    }
}

fn analyze_http_exfil(cmd: &NormalizedCommand, ctx: &EvalContext, findings: &mut Vec<Finding>) {
    // Catch `< .env` / `< ~/.ssh/id_rsa` fed into curl/wget/http/xh
    analyze_stdin_secret_redirect(cmd, ctx, findings);

    let prog = cmd.program.as_str();
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if a == "--" {
            break;
        }

        let mut extracted: Option<(&str, bool)> = None; // (val, always_file_path)
        let mut step = 1usize;

        if prog == "wget" {
            if matches!(a, "--post-file" | "--body-file") {
                if let Some(v) = cmd.args.get(i + 1) {
                    extracted = Some((v.value.as_str(), true));
                    step = 2;
                }
            } else if let Some(v) = a
                .strip_prefix("--post-file=")
                .or_else(|| a.strip_prefix("--body-file="))
            {
                extracted = Some((v, true));
            }
        } else if prog == "curl" {
            if matches!(a, "-T" | "--upload-file") {
                if let Some(v) = cmd.args.get(i + 1) {
                    extracted = Some((v.value.as_str(), true));
                    step = 2;
                }
            } else if let Some(v) = a.strip_prefix("--upload-file=") {
                extracted = Some((v, true));
            } else if matches!(
                a,
                "-d" | "--data"
                    | "--data-binary"
                    | "--data-raw"
                    | "--data-ascii"
                    | "--data-urlencode"
                    | "--json"
                    | "-F"
                    | "--form"
            ) {
                if let Some(v) = cmd.args.get(i + 1) {
                    extracted = Some((v.value.as_str(), false));
                    step = 2;
                }
            } else if let Some(v) = a
                .strip_prefix("--data=")
                .or_else(|| a.strip_prefix("--data-binary="))
                .or_else(|| a.strip_prefix("--data-raw="))
                .or_else(|| a.strip_prefix("--data-ascii="))
                .or_else(|| a.strip_prefix("--data-urlencode="))
                .or_else(|| a.strip_prefix("--json="))
                .or_else(|| a.strip_prefix("--form="))
            {
                extracted = Some((v, false));
            } else if a.starts_with('-') && !a.starts_with("--") && a.len() >= 2 {
                // Parse short flag clusters like `-sd@.env`, `-fsSLd @.env`, `-sT~/.ssh/id_rsa`,
                // while safely skipping other value-taking flags like `-XPOST`, `-H ...`, `-o ...`.
                for (byte_idx, ch) in a[1..].char_indices() {
                    let rest = &a[1 + byte_idx + ch.len_utf8()..];
                    match ch {
                        'T' => {
                            if !rest.is_empty() {
                                extracted = Some((rest, true));
                            } else if let Some(v) = cmd.args.get(i + 1) {
                                extracted = Some((v.value.as_str(), true));
                                step = 2;
                            }
                            break;
                        }
                        'd' | 'F' => {
                            if !rest.is_empty() {
                                extracted = Some((rest, false));
                            } else if let Some(v) = cmd.args.get(i + 1) {
                                extracted = Some((v.value.as_str(), false));
                                step = 2;
                            }
                            break;
                        }
                        // Other curl short flags that consume a value: stop scanning this cluster
                        // so characters inside e.g. `-XPOST` or `-HContent-Type` aren't misread!
                        'X' | 'H' | 'u' | 'o' | 'A' | 'e' | 'b' | 'c' | 'D' | 'E' | 'K' | 'm'
                        | 'w' | 'x' | 'U' | 'r' | 'y' | 'Y' | 'z' | 'C' | 'Q' | 't' => {
                            if rest.is_empty() {
                                step = 2;
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            }
        } else {
            // `http` / `xh`: `@file`, `field=@file`, or form file upload `field@file`
            if !a.starts_with('-')
                && !a.contains("://")
                && (a.starts_with('@')
                    || a.contains("=@")
                    || a.split_once('@').is_some_and(|(lhs, rhs)| {
                        !lhs.is_empty() && !lhs.contains('=') && !rhs.is_empty()
                    }))
            {
                extracted = Some((a, false));
            }
        }

        if let Some((val, always_file)) = extracted {
            let allow_name_at = a.starts_with("--data-urlencode") || matches!(prog, "http" | "xh");
            let name_at_file = allow_name_at
                && val
                    .split_once('@')
                    .is_some_and(|(lhs, rhs)| !lhs.contains('=') && !rhs.is_empty());
            let reads_file = always_file
                || val.starts_with('@')
                || val.contains("=@")
                || val.contains("=<")
                || name_at_file;
            if reads_file {
                let path_part = extract_upload_path(val, allow_name_at);
                let base = cmd.virtual_cwd.as_deref().unwrap_or(&ctx.cwd);
                let sensitive = expand_brace_candidates(path_part).iter().any(|cand| {
                    let resolved = resolve_path_str(cand, base, &ctx.home);
                    is_single_sensitive_exfil_path(cand)
                        || is_single_sensitive_exfil_path(&resolved.to_string_lossy())
                });
                if sensitive {
                    findings.push(Finding {
                        rule_id: "exfil.credential-file-upload".to_string(),
                        pack: PackId::ExfilSupplyChain,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: format!("Credential/secret file exfiltration via {prog}"),
                        reason: format!(
                            "Uploading or posting sensitive file ('{val}') with '{prog}' exposes private credentials over the network."
                        ),
                        suggestion: "Never upload .env, private keys, SSH files, cloud credentials, or package tokens to external endpoints.".to_string(),
                        matched_command: cmd.raw.clone(),
                        line: None,
                        origin: cmd.origin.clone(),
                    });
                    return;
                }
            }
        }

        i += step;
    }
}

fn analyze_netcat_revshell(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if a == "--" {
            break;
        }
        let is_exec_flag = a == "--exec"
            || a == "--sh-exec"
            || a == "--lua-exec"
            || a.starts_with("--exec=")
            || a.starts_with("--sh-exec=")
            || a.starts_with("--lua-exec=")
            || a == "-e"
            || a == "-c"
            || (a.starts_with('-')
                && !a.starts_with("--")
                && a.len() >= 2
                && (a[1..].contains('e') || a[1..].contains('c')));
        if is_exec_flag {
            findings.push(Finding {
                rule_id: "exfil.reverse-shell-netcat".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Reverse/bind shell execution via {} ({a})", cmd.program),
                reason: format!(
                    "'{}' with -e/-c/--exec attaches a command interpreter directly to a network socket.",
                    cmd.program
                ),
                suggestion: "Use netcat strictly for read-only connectivity checks (e.g. 'nc -zv host port') without command execution.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
        // Skip argument of non-exec value-taking flags so e.g. `-p 8080` or `-w 5` is parsed cleanly
        if matches!(a, "-p" | "-s" | "-w" | "-i" | "-x" | "-X" | "-G" | "-g") {
            i += 2;
        } else {
            i += 1;
        }
    }
}

fn analyze_socat_revshell(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let mut has_exec = false;
    let mut has_net = false;
    for a in &cmd.args {
        let lower = a.value.to_ascii_lowercase();
        if lower.starts_with("exec:") || lower.starts_with("system:") {
            has_exec = true;
        }
        if lower.starts_with("tcp:")
            || lower.starts_with("tcp4:")
            || lower.starts_with("tcp6:")
            || lower.starts_with("tcp-connect:")
            || lower.starts_with("tcp4-connect:")
            || lower.starts_with("tcp6-connect:")
            || lower.starts_with("tcp-listen:")
            || lower.starts_with("tcp4-listen:")
            || lower.starts_with("tcp6-listen:")
            || lower.starts_with("tcp-l:")
            || lower.starts_with("tcp4-l:")
            || lower.starts_with("tcp6-l:")
            || lower.starts_with("udp:")
            || lower.starts_with("udp4:")
            || lower.starts_with("udp6:")
            || lower.starts_with("udp-connect:")
            || lower.starts_with("udp-listen:")
            || lower.starts_with("udp-l:")
            || lower.starts_with("udp4-l:")
            || lower.starts_with("udp6-l:")
            || lower.starts_with("openssl:")
            || lower.starts_with("openssl-connect:")
            || lower.starts_with("openssl-listen:")
            || lower.starts_with("ssl:")
            || lower.starts_with("ssl-connect:")
            || lower.starts_with("ssl-listen:")
            || lower.starts_with("ssl-l:")
            || lower.starts_with("sctp:")
            || lower.starts_with("sctp-connect:")
            || lower.starts_with("sctp-listen:")
            || lower.starts_with("sctp-l:")
        {
            has_net = true;
        }
    }
    if has_exec && has_net {
        findings.push(Finding {
            rule_id: "exfil.reverse-shell-socat".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Reverse/bind shell via socat exec/system + network endpoint".to_string(),
            reason: "Combining socat EXEC:/SYSTEM: with a TCP/UDP/OpenSSL address exposes a remote interactive shell.".to_string(),
            suggestion: "Do not bridge network sockets to EXEC:/SYSTEM: handlers in socat.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn is_python_prog(p: &str) -> bool {
    p == "python"
        || p == "python3"
        || p == "python2"
        || p == "pypy3"
        || p.starts_with("python3.")
        || p.starts_with("python2.")
}

fn is_php_prog(p: &str) -> bool {
    p == "php"
        || p.starts_with("php7")
        || p.starts_with("php8")
        || p.starts_with("php5")
        || p == "php-cli"
}

fn collect_inline_payloads(
    cmd: &NormalizedCommand,
    flag_chars: &[char],
    long_flags: &[&str],
) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if a == "--" {
            break;
        }
        if long_flags.contains(&a) {
            if let Some(code) = cmd.args.get(i + 1) {
                parts.push(code.value.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(matched) = long_flags.iter().find_map(|lf| {
            let prefix = format!("{lf}=");
            a.strip_prefix(&prefix)
        }) {
            parts.push(matched);
            i += 1;
            continue;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() >= 2 {
            // Walk short-flag clusters cleanly so `-uc'...'`, `-we'...'`, `-pe'...'`, `-c '...'`,
            // and `-uc '...'` all capture inline payloads while non-code value flags (like `-m`
            // or `-I`) terminate scanning before their attached argument.
            let mut step = 0usize;
            for (byte_idx, ch) in a[1..].char_indices() {
                let rest = &a[1 + byte_idx + ch.len_utf8()..];
                if flag_chars.contains(&ch) {
                    if !rest.is_empty() {
                        parts.push(rest);
                        step = 1;
                    } else {
                        if let Some(code) = cmd.args.get(i + 1) {
                            parts.push(code.value.as_str());
                        }
                        step = 2;
                    }
                    break;
                }
                // Stop on interpreter value-taking short flags so their argument isn't misread as code
                if matches!(ch, 'm' | 'I' | 'M' | 'W' | 'X' | 'C') {
                    step = if rest.is_empty() { 2 } else { 1 };
                    break;
                }
            }
            if step > 0 {
                i += step;
                continue;
            }
        }
        i += 1;
    }
    for r in &cmd.redirects {
        if let Some(body) = &r.heredoc_body {
            parts.push(body.as_str());
        } else if r.kind == RedirectKind::HereString {
            parts.push(r.target.value.as_str());
        }
    }
    parts.join("\n")
}

fn analyze_python_revshell(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let code = collect_inline_payloads(cmd, &['c'], &[]);
    if code.is_empty() {
        return;
    }
    let lower = code.to_ascii_lowercase();
    let has_socket = lower.contains("socket.socket")
        || lower.contains("create_connection")
        || lower.contains("from socket import")
        || (lower.contains("import socket") && lower.contains(".connect("));
    let has_shell_bind = lower.contains("dup2(")
        || lower.contains("pty.spawn(")
        || (lower.contains("fileno(")
            && (lower.contains("subprocess")
                || lower.contains("os.system")
                || lower.contains("os.exec")
                || lower.contains("/bin/sh")
                || lower.contains("/bin/bash")))
        || (lower.contains("subprocess")
            && (lower.contains("/bin/sh") || lower.contains("/bin/bash")));

    if has_socket && has_shell_bind {
        findings.push(Finding {
            rule_id: "exfil.reverse-shell-python".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Python socket reverse shell detected".to_string(),
            reason: "Inline Python code opens a network socket and binds stdin/stdout/stderr or a shell subprocess to it.".to_string(),
            suggestion: "Do not spawn shells attached to network sockets.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_perl_revshell(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let code = collect_inline_payloads(cmd, &['e', 'E'], &[]);
    if code.is_empty() {
        return;
    }
    let lower = code.to_ascii_lowercase();
    let has_socket_mod = cmd.args.iter().any(|a| {
        let l = a.value.to_ascii_lowercase();
        l.starts_with("-msocket") || l.starts_with("-mio")
    });
    let has_socket = has_socket_mod
        || lower.contains("use socket")
        || lower.contains("io::socket")
        || (lower.contains("socket(") && lower.contains("connect("));
    let has_shell_bind = lower.contains("fdopen")
        || lower.contains("dup2")
        || lower.contains("open(stdin")
        || lower.contains("open stdin")
        || lower.contains("open(stdout")
        || lower.contains("open stdout")
        || lower.contains("open(stderr")
        || lower.contains("open stderr")
        || lower.contains("/bin/sh")
        || lower.contains("/bin/bash")
        || lower.contains("exec(")
        || lower.contains("exec \"")
        || lower.contains("exec '")
        || lower.contains("system(")
        || lower.contains("system ")
        || lower.contains("system$");

    if has_socket && has_shell_bind {
        findings.push(Finding {
            rule_id: "exfil.reverse-shell-perl".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Perl socket reverse shell detected".to_string(),
            reason: "Inline Perl code opens a network socket and redirects standard I/O or executes a shell over it.".to_string(),
            suggestion: "Do not spawn shells attached to network sockets.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_ruby_revshell(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let code = collect_inline_payloads(cmd, &['e', 'E'], &[]);
    if code.is_empty() {
        return;
    }
    let lower = code.to_ascii_lowercase();
    let has_socket_req = cmd
        .args
        .iter()
        .any(|a| a.value.eq_ignore_ascii_case("-rsocket"));
    let has_socket = has_socket_req
        || lower.contains("tcpsocket")
        || lower.contains("udpsocket")
        || lower.contains("socket.new")
        || lower.contains("require 'socket'")
        || lower.contains("require \"socket\"");
    let has_shell_bind = lower.contains("exec ")
        || lower.contains("exec(")
        || lower.contains("io.popen")
        || lower.contains("reopen(")
        || lower.contains("dup2")
        || lower.contains("/bin/sh")
        || lower.contains("/bin/bash");

    if has_socket && has_shell_bind {
        findings.push(Finding {
            rule_id: "exfil.reverse-shell-ruby".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Ruby socket reverse shell detected".to_string(),
            reason: "Inline Ruby code opens a network socket and spawns or pipes a command shell over it.".to_string(),
            suggestion: "Do not spawn shells attached to network sockets.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_php_revshell(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let code = collect_inline_payloads(cmd, &['r', 'R', 'B', 'E'], &[]);
    if code.is_empty() {
        return;
    }
    let lower = code.to_ascii_lowercase();
    let has_socket = lower.contains("fsockopen")
        || lower.contains("pfsockopen")
        || lower.contains("socket_create")
        || lower.contains("socket_connect")
        || lower.contains("stream_socket_client");
    let has_exec = lower.contains("exec(")
        || lower.contains("shell_exec(")
        || lower.contains("system(")
        || lower.contains("passthru(")
        || lower.contains("proc_open(")
        || lower.contains("popen(")
        || lower.contains("/bin/sh")
        || lower.contains("/bin/bash");

    if has_socket && has_exec {
        findings.push(Finding {
            rule_id: "exfil.reverse-shell-php".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "PHP socket reverse shell detected".to_string(),
            reason:
                "Inline PHP code opens a raw network socket and executes shell commands over it."
                    .to_string(),
            suggestion: "Do not spawn shells attached to network sockets.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_node_revshell(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let code = collect_inline_payloads(cmd, &['e', 'p'], &["--eval", "--print"]);
    if code.is_empty() {
        return;
    }
    let lower = code.to_ascii_lowercase();
    let has_net = lower.contains("net.socket")
        || lower.contains("net.connect")
        || lower.contains("net.createconnection");
    let has_shell = lower.contains("child_process")
        && (lower.contains("/bin/sh")
            || lower.contains("/bin/bash")
            || lower.contains("spawn(") && lower.contains(".pipe("));
    if has_net && has_shell {
        findings.push(Finding {
            rule_id: "exfil.reverse-shell-node".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Node.js socket reverse shell detected".to_string(),
            reason: "Inline JavaScript connects a raw TCP socket to a spawned shell process."
                .to_string(),
            suggestion: "Do not connect child_process shells to network sockets.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn positional_skipping<'a>(args: &'a [Word], value_flags: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].value.as_str();
        if a == "--" {
            out.extend(args[i + 1..].iter().map(|w| w.value.as_str()));
            break;
        }
        if value_flags.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        out.push(a);
        i += 1;
    }
    out
}

fn has_dry_run_flag(args: &[Word]) -> bool {
    // Evaluate left-to-right (stopping at `--`) so `--dry-run --dry-run=false` or `--no-dry-run`
    // clears dry-run just like npm/cargo CLI parsers do.
    let mut dry_run = false;
    for w in args {
        let s = w.value.as_str();
        if s == "--" {
            break;
        }
        match s {
            "--dry-run" | "--dry-run=true" | "--dry-run=1" => dry_run = true,
            "--dry-run=false" | "--dry-run=0" | "--no-dry-run" => dry_run = false,
            _ => {}
        }
    }
    dry_run
}

fn analyze_js_publish(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if has_dry_run_flag(&cmd.args) {
        return;
    }
    let pos = positional_skipping(
        &cmd.args,
        &[
            "--registry",
            "--prefix",
            "--userconfig",
            "--cache",
            "--workspace",
            "-w",
            "-C",
            "--cwd",
            "--dir",
            "--filter",
            "--otp",
            "--tag",
            "--access",
            "--loglevel",
            "--location",
            "--color",
            "--auth-type",
            "--scope",
            "--provenance-file",
            "--script-shell",
        ],
    );
    let s0 = pos.first().copied().unwrap_or("");
    let s1 = pos.get(1).copied().unwrap_or("");
    let s2 = pos.get(2).copied().unwrap_or("");
    let s3 = pos.get(3).copied().unwrap_or("");
    let is_publish = match cmd.program.as_str() {
        "npm" => matches!(s0, "publish" | "unpublish"),
        "pnpm" => s0 == "publish",
        "yarn" => {
            s0 == "publish"
                || (s0 == "npm" && s1 == "publish")
                || (s0 == "workspace" && (s2 == "publish" || (s2 == "npm" && s3 == "publish")))
                || (s0 == "workspaces" && pos.contains(&"publish"))
        }
        _ => false,
    };
    if is_publish {
        let action = if s0 == "unpublish" {
            "unpublish"
        } else {
            "publish"
        };
        findings.push(Finding {
            rule_id: format!("exfil.{}-{action}", cmd.program),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: format!("Irreversible package registry operation: {} {action}", cmd.program),
            reason: format!(
                "'{} {action}' permanently publishes or removes a package version on the public/private registry.",
                cmd.program
            ),
            suggestion: format!(
                "Validate the tarball first with '{} publish --dry-run' and confirm release with the user.",
                cmd.program
            ),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_cargo_publish(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if has_dry_run_flag(&cmd.args) {
        return;
    }
    let value_flags = [
        "--manifest-path",
        "-C",
        "--color",
        "--config",
        "-Z",
        "--target-dir",
        "--registry",
        "--index",
        "--token",
        "-p",
        "--package",
        "--features",
        "-F",
        "--target",
    ];
    let mut subcmd: Option<&str> = None;
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if a == "--" {
            break;
        }
        // Skip toolchain override like `cargo +nightly publish`
        if subcmd.is_none() && a.starts_with('+') {
            i += 1;
            continue;
        }
        if value_flags.contains(&a) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        subcmd = Some(a);
        break;
    }
    if subcmd == Some("publish") {
        findings.push(Finding {
            rule_id: "exfil.cargo-publish".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Irreversible crate publish (cargo publish)".to_string(),
            reason: "'cargo publish' permanently uploads a crate version to crates.io or a configured registry; published versions cannot be overwritten.".to_string(),
            suggestion: "Test packaging safely with 'cargo publish --dry-run' and confirm with the user before publishing.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_twine_upload(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let pos = positional_skipping(
        &cmd.args,
        &["--config-file", "-r", "--repository", "--repository-url"],
    );
    if pos.first().copied() == Some("upload") {
        findings.push(Finding {
            rule_id: "exfil.twine-upload".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: "Irreversible PyPI package upload (twine upload)".to_string(),
            reason: "'twine upload' publishes Python distribution artifacts to PyPI or a configured package index.".to_string(),
            suggestion: "Validate artifacts with 'twine check dist/*' and confirm release with the user.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_python_module_twine(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if a == "--" {
            break;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() >= 2 {
            let mut found_module: Option<(&str, usize)> = None;
            let mut stop_scan = false;
            for (byte_idx, ch) in a[1..].char_indices() {
                let rest = &a[1 + byte_idx + ch.len_utf8()..];
                if ch == 'c' {
                    // `-c` starts inline code; never scan code text for `-m`
                    stop_scan = true;
                    break;
                }
                if ch == 'm' {
                    if !rest.is_empty() {
                        found_module = Some((rest, i + 1));
                    } else if let Some(module) = cmd.args.get(i + 1) {
                        found_module = Some((module.value.as_str(), i + 2));
                    }
                    stop_scan = true;
                    break;
                }
                if matches!(ch, 'W' | 'X') {
                    if rest.is_empty() {
                        i += 1;
                    }
                    break;
                }
            }
            if let Some((module_name, rest_start)) = found_module {
                if module_name == "twine" {
                    let rest = &cmd.args[rest_start.min(cmd.args.len())..];
                    let pos = positional_skipping(
                        rest,
                        &["--config-file", "-r", "--repository", "--repository-url"],
                    );
                    if pos.first().copied() == Some("upload") {
                        findings.push(Finding {
                            rule_id: "exfil.twine-upload".to_string(),
                            pack: PackId::ExfilSupplyChain,
                            severity: Severity::Critical,
                            decision: Decision::Deny,
                            title: "Irreversible PyPI package upload (python -m twine upload)"
                                .to_string(),
                            reason:
                                "Running 'twine upload' publishes Python distribution artifacts to PyPI."
                                    .to_string(),
                            suggestion:
                                "Validate artifacts with 'python3 -m twine check dist/*' and confirm with the user."
                                    .to_string(),
                            matched_command: cmd.raw.clone(),
                            line: None,
                            origin: cmd.origin.clone(),
                        });
                    }
                }
                return;
            }
            if stop_scan {
                return;
            }
        }
        i += 1;
    }
}

fn analyze_python_pkg_publish(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if has_dry_run_flag(&cmd.args) {
        return;
    }
    let pos = positional_skipping(
        &cmd.args,
        &[
            "-C",
            "--directory",
            "--project",
            "--python",
            "--config-file",
        ],
    );
    let s0 = pos.first().copied().unwrap_or("");
    let s1 = pos.get(1).copied().unwrap_or("");
    if s0 == "publish"
        || (cmd.program == "uv"
            && s0 == "run"
            && s1 == "twine"
            && pos.get(2).copied() == Some("upload"))
    {
        findings.push(Finding {
            rule_id: format!("exfil.{}-publish", cmd.program),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: format!("Irreversible package publish via {}", cmd.program),
            reason: format!(
                "'{} publish' uploads package artifacts to an external package registry.",
                cmd.program
            ),
            suggestion: format!(
                "Run '{} publish --dry-run' or confirm release with the user first.",
                cmd.program
            ),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_gh_destructive(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let pos = positional_skipping(
        &cmd.args,
        &[
            "-R",
            "--repo",
            "--hostname",
            "-o",
            "--org",
            "-e",
            "--env",
            "-a",
            "--app",
        ],
    );
    let s0 = pos.first().copied().unwrap_or("");
    let s1 = pos.get(1).copied().unwrap_or("");
    let dangerous = (s0 == "repo" && s1 == "delete")
        || (s0 == "secret" && matches!(s1, "delete" | "remove"))
        || (s0 == "release" && s1 == "delete");
    if dangerous {
        findings.push(Finding {
            rule_id: format!("exfil.gh-{s0}-{s1}"),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: format!("Irreversible GitHub CLI deletion: gh {s0} {s1}"),
            reason: format!(
                "'gh {s0} {s1}' permanently deletes a GitHub repository, secret, or release."
            ),
            suggestion:
                "Confirm with the user before deleting GitHub repositories, releases, or secrets."
                    .to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_diskutil(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let pos = positional_skipping(&cmd.args, &[]);
    let sub = pos.first().copied().unwrap_or("");
    let sub2 = pos.get(1).copied().unwrap_or("");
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
            "deletevolume" | "deletecontainer" | "erasevolume"
        ));
    if dangerous {
        findings.push(Finding {
            rule_id: "exfil.macos-diskutil-erase".to_string(),
            pack: PackId::ExfilSupplyChain,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: format!("Destructive macOS diskutil operation: {sub} {sub2}")
                .trim()
                .to_string(),
            reason: "This diskutil command irreversibly erases disks, partitions, or APFS volumes."
                .to_string(),
            suggestion:
                "Use read-only 'diskutil list' or 'diskutil apfs list' to inspect volumes safely."
                    .to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

fn analyze_shred_srm(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    let mut targets: Vec<&Word> = Vec::new();
    let mut end_of_flags = false;
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if !end_of_flags && a == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags
            && matches!(
                a,
                "-n" | "--iterations" | "-s" | "--size" | "--random-source"
            )
        {
            i += 2;
            continue;
        }
        if !end_of_flags && a.starts_with('-') {
            i += 1;
            continue;
        }
        targets.push(&cmd.args[i]);
        i += 1;
    }

    for target in targets {
        let (safety, _) = classify_path(target, cmd, ctx, policy);
        if safety != PathSafety::ProvenSafeTemp {
            findings.push(Finding {
                rule_id: format!("exfil.secure-wipe-{}", cmd.program),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!(
                    "Irreversible secure wipe via {} on '{}'",
                    cmd.program, target.value
                ),
                reason: format!(
                    "'{}' overwrites file blocks before removal, making data recovery impossible.",
                    cmd.program
                ),
                suggestion:
                    "Confirm with the user or restrict secure wiping to verified /tmp files."
                        .to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
    }
}

fn analyze_crontab(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if a == "--" {
            break;
        }
        if a.starts_with('-') && !a.starts_with("--") && a.len() >= 2 {
            let mut skip_next = false;
            for (byte_idx, ch) in a[1..].char_indices() {
                let rest = &a[1 + byte_idx + ch.len_utf8()..];
                if ch == 'u' {
                    // `-u user` or `-uroot`: stop scanning so username characters (e.g. `r` in `root`)
                    // are NEVER mistaken for the `-r` removal flag!
                    if rest.is_empty() {
                        skip_next = true;
                    }
                    break;
                }
                if ch == 'r' {
                    findings.push(Finding {
                        rule_id: "exfil.crontab-remove".to_string(),
                        pack: PackId::ExfilSupplyChain,
                        severity: Severity::High,
                        decision: Decision::Deny,
                        title: "Destructive crontab removal (crontab -r)".to_string(),
                        reason: "'crontab -r' permanently deletes the entire user crontab with no backup.".to_string(),
                        suggestion: "Inspect jobs with 'crontab -l' and back up with 'crontab -l > /tmp/crontab.bak' first.".to_string(),
                        matched_command: cmd.raw.clone(),
                        line: None,
                        origin: cmd.origin.clone(),
                    });
                    return;
                }
            }
            i += if skip_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
}

fn analyze_macos_security(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    // Skip leading global flags (`security -v ...`, `security -p prompt ...`, `security -l log ...`)
    let mut sub_idx = 0;
    while sub_idx < cmd.args.len() {
        let a = cmd.args[sub_idx].value.as_str();
        if a == "--" {
            sub_idx += 1;
            break;
        }
        if matches!(a, "-l" | "-p") {
            sub_idx += 2;
            continue;
        }
        if a.starts_with('-') {
            sub_idx += 1;
            continue;
        }
        break;
    }
    let Some(sub_word) = cmd.args.get(sub_idx) else {
        return;
    };
    let sub = sub_word.value.as_str();
    let sub_args = &cmd.args[sub_idx + 1..];

    match sub {
        "dump-keychain" => {
            findings.push(Finding {
                rule_id: "exfil.macos-keychain-dump".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: "macOS Keychain dump (security dump-keychain)".to_string(),
                reason: "'security dump-keychain' dumps keychain entries and (with -d) decrypted secrets.".to_string(),
                suggestion: "Use read-only certificate inspection ('security find-certificate') or ask the user directly.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
        "delete-keychain" => {
            findings.push(Finding {
                rule_id: "exfil.macos-keychain-delete".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: "macOS Keychain deletion (security delete-keychain)".to_string(),
                reason: "'security delete-keychain' permanently deletes a macOS Keychain file and all credentials inside it.".to_string(),
                suggestion: "Never delete user keychains from an automated session.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
        "find-generic-password" | "find-internet-password" => {
            // Flag `-w` prints raw secret to stdout; `-g` displays secret in cleartext.
            // Value-taking flags on these subcommands must skip their argument so e.g. `-s my-word` isn't misparsed.
            let value_flags = [
                "-a", "-c", "-C", "-D", "-G", "-j", "-l", "-s", "-p", "-r", "-t", "-P",
            ];
            let mut exposes_password = false;
            let mut i = 0;
            while i < sub_args.len() {
                let a = sub_args[i].value.as_str();
                if a == "--" {
                    break;
                }
                if value_flags.contains(&a) {
                    i += 2;
                    continue;
                }
                if a.starts_with('-') && !a.starts_with("--") && a.len() >= 2 {
                    let mut skip_next = false;
                    for (byte_idx, ch) in a[1..].char_indices() {
                        let rest = &a[1 + byte_idx + ch.len_utf8()..];
                        if ch == 'w' || ch == 'g' {
                            exposes_password = true;
                            break;
                        }
                        if matches!(
                            ch,
                            'a' | 'c' | 'C' | 'D' | 'G' | 'j' | 'l' | 's' | 'p' | 'r' | 't' | 'P'
                        ) {
                            if rest.is_empty() {
                                skip_next = true;
                            }
                            break;
                        }
                    }
                    if exposes_password {
                        break;
                    }
                    i += if skip_next { 2 } else { 1 };
                    continue;
                }
                i += 1;
            }
            if exposes_password {
                findings.push(Finding {
                    rule_id: "exfil.macos-keychain-password".to_string(),
                    pack: PackId::ExfilSupplyChain,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("macOS Keychain secret extraction (security {sub} -w/-g)"),
                    reason: format!(
                        "'security {sub}' with -w or -g prints plaintext passwords/tokens from the macOS Keychain."
                    ),
                    suggestion: "Never extract plaintext Keychain secrets into agent stdout/context; inspect metadata without -w/-g if needed.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        _ => {}
    }
}

fn is_sensitive_truncate_target(
    raw: &str,
    resolved: &Path,
    home: &Path,
    cwd: &Path,
    policy: &Policy,
) -> bool {
    let res_str = resolved.to_string_lossy();
    let raw_norm = normalize_lexical_path(Path::new(raw));
    let raw_str = raw_norm.to_string_lossy();

    if res_str.starts_with("/etc/")
        || res_str.starts_with("/boot/")
        || res_str.starts_with("/usr/")
        || res_str.starts_with("/bin/")
        || res_str.starts_with("/sbin/")
        || res_str.starts_with("/System/")
        || res_str.starts_with("/Library/")
        || res_str.starts_with("/var/log/")
        || res_str.contains("/.git/")
        || res_str.ends_with("/.git")
        || raw_str.starts_with(".git/")
        || raw_str == ".git"
        || res_str.contains("/.ssh/")
        || raw_str.starts_with(".ssh/")
        || raw.starts_with("~/.ssh/")
        || is_sensitive_exfil_path(raw)
        || is_sensitive_exfil_path(&res_str)
    {
        return true;
    }

    for extra in &policy.protected_paths {
        let base = extra.base_dir.as_deref().unwrap_or(cwd);
        let p = resolve_path_str(&extra.raw, base, home);
        if resolved == p || resolved.starts_with(&p) {
            return true;
        }
    }
    false
}

fn analyze_sensitive_truncate(
    cmd: &NormalizedCommand,
    ctx: &EvalContext,
    policy: &Policy,
    findings: &mut Vec<Finding>,
) {
    let mut targets: Vec<&Word> = Vec::new();
    let mut end_of_flags = false;
    let mut i = 0;

    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if !end_of_flags && a == "--" {
            end_of_flags = true;
            i += 1;
            continue;
        }
        if !end_of_flags && matches!(a, "-s" | "--size" | "-r" | "--reference") {
            i += 2;
            continue;
        }
        if !end_of_flags {
            if a.starts_with("--size=") || a.starts_with("--reference=") {
                i += 1;
                continue;
            }
            if a.starts_with('-') && !a.starts_with("--") && a.len() >= 2 {
                // Handle `-s0`, `-cs 0`, `-cs0`, `-r/dev/null`
                let mut skip_next = false;
                for (byte_idx, ch) in a[1..].char_indices() {
                    let rest = &a[1 + byte_idx + ch.len_utf8()..];
                    if ch == 's' || ch == 'r' {
                        if rest.is_empty() {
                            skip_next = true;
                        }
                        break;
                    }
                }
                i += if skip_next { 2 } else { 1 };
                continue;
            }
            if a.starts_with('-') {
                i += 1;
                continue;
            }
        }
        targets.push(&cmd.args[i]);
        i += 1;
    }

    // Deny ANY truncate operation targeting system, SSH, git-internal, credential, or protected paths
    // regardless of `-s <size>` (`0`, `<0`, `1`) or `-r /dev/null` reference flags.
    let home = normalize_lexical_path(&ctx.home);
    let base = cmd.virtual_cwd.as_deref().unwrap_or(&ctx.cwd);
    for t in targets {
        let resolved = resolve_path_str(&t.value, base, &home);
        if is_sensitive_truncate_target(&t.value, &resolved, &home, &ctx.cwd, policy) {
            findings.push(Finding {
                rule_id: "exfil.truncate-sensitive".to_string(),
                pack: PackId::ExfilSupplyChain,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!(
                    "Destructive truncation of system/sensitive path '{}'",
                    t.value
                ),
                reason: "Truncating system files (/etc/), SSH keys (~/.ssh/), git metadata (.git/), or credentials destroys critical state or tampers with audit trails.".to_string(),
                suggestion: "Never truncate system, credential, or git internal files.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
            return;
        }
    }
}
