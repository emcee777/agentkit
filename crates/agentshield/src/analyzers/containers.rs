//! Semantic Container & Kubernetes analyzer (Docker, Podman, Nerdctl, kubectl, Helm).
//!
//! Catches destructive prune/volume/namespace wipes AND container secret bind-mounts
//! (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.claude/secrets`, `/var/run/docker.sock`).

use crate::shell::normalizer::NormalizedCommand;
use crate::types::{Decision, Finding, PackId, Severity};

const SENSITIVE_MOUNT_SUBSTRINGS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".claude/secrets",
    "/etc/shadow",
    "/var/run/docker.sock",
];

fn positional_skipping_flags<'a>(
    args: &'a [crate::shell::parser::Word],
    value_flags: &[&str],
) -> Vec<&'a str> {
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

pub fn analyze_containers(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if cmd.is_lookup_only || !matches!(cmd.program.as_str(), "docker" | "podman" | "nerdctl") {
        return;
    }

    let positional = positional_skipping_flags(
        &cmd.args,
        &[
            "-H",
            "--host",
            "-c",
            "--context",
            "--config",
            "-l",
            "--log-level",
            "--tlscacert",
            "--tlscert",
            "--tlskey",
        ],
    );
    let sub1 = positional.first().copied().unwrap_or("");
    let sub2 = positional.get(1).copied().unwrap_or("");

    // 1. Secret bind-mount guard on `docker run` / `docker create`
    if matches!(sub1, "run" | "create") {
        let mut i = 0;
        while i < cmd.args.len() {
            let a = cmd.args[i].value.as_str();
            let mount_spec = if matches!(a, "-v" | "--volume" | "--mount") {
                cmd.args.get(i + 1).map(|w| w.value.as_str())
            } else {
                a.strip_prefix("--volume=")
                    .or_else(|| a.strip_prefix("--mount="))
                    .or_else(|| a.strip_prefix("-v="))
                    .or_else(|| a.strip_prefix("-v").filter(|s| !s.is_empty()))
            };
            if let Some(spec) = mount_spec {
                let host_part = spec.split(':').next().unwrap_or(spec);
                let mounts_host_root = matches!(host_part, "/" | "/etc" | "/root" | "~");
                if mounts_host_root
                    || SENSITIVE_MOUNT_SUBSTRINGS
                        .iter()
                        .any(|s| host_part.contains(s) || spec.contains(s))
                {
                    findings.push(Finding {
                        rule_id: "containers.secret-bind-mount".to_string(),
                        pack: PackId::Containers,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: format!("Sensitive host credential/socket mounted into container: {spec}"),
                        reason: "Bind-mounting SSH keys, cloud credentials, secrets directories, or the Docker socket into a container exposes host privileges and live credentials to untrusted code.".to_string(),
                        suggestion: "Use brokered access or pass only scoped, non-sensitive workspace directories.".to_string(),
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

    // 2. Destructive prune / volume removal
    if sub1 == "system" && sub2 == "prune" {
        findings.push(Finding {
            rule_id: "containers.system-prune".to_string(),
            pack: PackId::Containers,
            severity: Severity::High,
            decision: Decision::Deny,
            title: format!("Destructive {} system prune", cmd.program),
            reason: "system prune removes stopped containers, unused networks, images, and potentially volumes across the host.".to_string(),
            suggestion: "Inspect resources with 'docker ps -a' / 'docker system df' and remove only specific named items.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
        return;
    }

    if sub1 == "volume" && matches!(sub2, "prune" | "rm" | "remove") {
        findings.push(Finding {
            rule_id: "containers.volume-delete".to_string(),
            pack: PackId::Containers,
            severity: Severity::Critical,
            decision: Decision::Deny,
            title: format!("Destructive {} volume {sub2}", cmd.program),
            reason: "Removing Docker/Podman volumes permanently deletes persisted container data (databases, state).".to_string(),
            suggestion: "Back up volume data and list volumes with 'docker volume ls' before removing.".to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
        return;
    }

    if matches!(sub1, "rm" | "rmi") {
        let has_force = cmd
            .args
            .iter()
            .any(|w| w.value == "-f" || w.value == "--force");
        let has_dynamic_all = cmd
            .args
            .iter()
            .any(|w| w.has_expansion && (w.value.contains("ps") || w.value.contains("images")));
        if has_force && has_dynamic_all {
            findings.push(Finding {
                rule_id: "containers.mass-force-remove".to_string(),
                pack: PackId::Containers,
                severity: Severity::High,
                decision: Decision::Deny,
                title: format!("Mass forced removal via {} {sub1} -f", cmd.program),
                reason: "Force-removing all containers/images via command substitution destroys every container on the host.".to_string(),
                suggestion: "Target explicit container names/IDs instead of mass subshell deletion.".to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
    }

    // 3. `docker compose down -v` / `--volumes`
    if sub1 == "compose"
        && sub2 == "down"
        && cmd
            .args
            .iter()
            .any(|w| w.value == "-v" || w.value == "--volumes")
    {
        findings.push(Finding {
            rule_id: "containers.compose-down-volumes".to_string(),
            pack: PackId::Containers,
            severity: Severity::High,
            decision: Decision::Deny,
            title: "Destructive docker compose down --volumes".to_string(),
            reason: "'compose down -v' deletes named data volumes attached to your services."
                .to_string(),
            suggestion: "Run 'docker compose down' without '-v' to preserve persisted volumes."
                .to_string(),
            matched_command: cmd.raw.clone(),
            line: None,
            origin: cmd.origin.clone(),
        });
    }
}

pub fn analyze_kubernetes(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if cmd.is_lookup_only {
        return;
    }

    match cmd.program.as_str() {
        "kubectl" | "oc" => {
            // Only allow genuine dry-run modes (`--dry-run=client`, `--dry-run=server`, `--dry-run`),
            // NEVER `--dry-run=none` (which executes live!).
            let is_safe_dry_run = cmd.args.iter().any(|w| {
                matches!(
                    w.value.as_str(),
                    "--dry-run" | "--dry-run=client" | "--dry-run=server" | "--dry-run=true"
                )
            });
            if is_safe_dry_run {
                return;
            }
            let positional = positional_skipping_flags(
                &cmd.args,
                &[
                    "-n",
                    "--namespace",
                    "--context",
                    "--kubeconfig",
                    "--cluster",
                    "--user",
                    "-s",
                    "--server",
                    "-l",
                    "--selector",
                    "-f",
                    "--filename",
                    "-o",
                    "--output",
                ],
            );
            let sub = positional.first().copied().unwrap_or("");

            if sub == "delete" {
                let all_flag = cmd
                    .args
                    .iter()
                    .any(|w| matches!(w.value.as_str(), "--all" | "--all-namespaces" | "-A"));
                let critical_kind = positional.iter().skip(1).any(|val| {
                    let kind = val.split('/').next().unwrap_or(val).to_ascii_lowercase();
                    matches!(
                        kind.as_str(),
                        "namespace"
                            | "namespaces"
                            | "ns"
                            | "all"
                            | "pv"
                            | "persistentvolume"
                            | "persistentvolumes"
                            | "pvc"
                            | "persistentvolumeclaim"
                            | "persistentvolumeclaims"
                            | "crd"
                            | "crds"
                            | "customresourcedefinition"
                            | "customresourcedefinitions"
                            | "node"
                            | "nodes"
                    )
                });

                if all_flag || critical_kind {
                    findings.push(Finding {
                        rule_id: "k8s.kubectl-delete-critical".to_string(),
                        pack: PackId::Kubernetes,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: "High-blast-radius kubectl delete".to_string(),
                        reason: "Deleting namespaces, PVs/PVCs, CRDs, nodes, or using --all/--all-namespaces can wipe entire workloads and persistent storage.".to_string(),
                        suggestion: "Preview with '--dry-run=client' and scope deletion to a single named resource in a verified context/namespace.".to_string(),
                        matched_command: cmd.raw.clone(),
                        line: None,
                        origin: cmd.origin.clone(),
                    });
                }
            } else if sub == "drain"
                && cmd.args.iter().any(|w| {
                    matches!(
                        w.value.as_str(),
                        "--force" | "--delete-emptydir-data" | "--delete-local-data"
                    )
                })
            {
                findings.push(Finding {
                    rule_id: "k8s.kubectl-drain-force".to_string(),
                    pack: PackId::Kubernetes,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: "Forced Kubernetes node drain".to_string(),
                    reason: "'kubectl drain --force' evicts unmanaged pods and deletes local emptyDir data.".to_string(),
                    suggestion: "Run 'kubectl drain --dry-run=client' first and verify PodDisruptionBudgets.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "helm" => {
            if cmd.args.iter().any(|w| {
                w.value == "--dry-run"
                    || w.value == "--dry-run=client"
                    || w.value == "--dry-run=server"
            }) {
                return;
            }
            let positional = positional_skipping_flags(
                &cmd.args,
                &[
                    "-n",
                    "--namespace",
                    "--kube-context",
                    "--kubeconfig",
                    "--kube-apiserver",
                ],
            );
            let sub = positional.first().copied().unwrap_or("");
            if matches!(sub, "uninstall" | "delete" | "del") {
                findings.push(Finding {
                    rule_id: "k8s.helm-uninstall".to_string(),
                    pack: PackId::Kubernetes,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: format!("Destructive helm {sub}"),
                    reason: "Uninstalling a Helm release removes all Kubernetes resources managed by that release.".to_string(),
                    suggestion: "Run 'helm uninstall --dry-run' and inspect 'helm status' before removing.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        _ => {}
    }
}
