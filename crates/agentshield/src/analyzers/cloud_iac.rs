//! Semantic Cloud & Infrastructure-as-Code analyzer:
//! Terraform, OpenTofu, Pulumi, AWS, GCP, Azure, Fly, Heroku, Vercel, Wrangler, Supabase, GitHub CLI.

use crate::shell::normalizer::NormalizedCommand;
use crate::types::{Decision, Finding, PackId, Severity};

pub fn analyze(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if cmd.is_lookup_only || cmd.program.is_empty() {
        return;
    }

    let value_flags: &[&str] = match cmd.program.as_str() {
        "aws" => &[
            "--profile",
            "--region",
            "--endpoint-url",
            "--output",
            "--color",
            "--ca-bundle",
        ],
        "gcloud" => &[
            "--project",
            "--account",
            "--configuration",
            "--zone",
            "--region",
            "--format",
            "--impersonate-service-account",
        ],
        "gh" => &["-R", "--repo", "--hostname"],
        "terraform" | "tofu" => &["-chdir"],
        _ => &[],
    };
    let mut positional: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < cmd.args.len() {
        let a = cmd.args[i].value.as_str();
        if a == "--" {
            positional.extend(cmd.args[i + 1..].iter().map(|w| w.value.as_str()));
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
        positional.push(a);
        i += 1;
    }
    let s0 = positional.first().copied().unwrap_or("");
    let s1 = positional.get(1).copied().unwrap_or("");
    let s2 = positional.get(2).copied().unwrap_or("");

    match cmd.program.as_str() {
        "terraform" | "tofu" => {
            if s0 == "destroy"
                || (s0 == "apply"
                    && cmd
                        .args
                        .iter()
                        .any(|w| w.value == "-destroy" || w.value == "--destroy"))
            {
                findings.push(Finding {
                    rule_id: "iac.terraform-destroy".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive {} destroy", cmd.program),
                    reason: "terraform/tofu destroy tears down all managed cloud infrastructure in the active workspace.".to_string(),
                    suggestion: format!("Run '{} plan -destroy' to inspect what would be destroyed first.", cmd.program),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            } else if s0 == "apply"
                && cmd
                    .args
                    .iter()
                    .any(|w| w.value == "-auto-approve" || w.value == "--auto-approve")
            {
                findings.push(Finding {
                    rule_id: "iac.terraform-auto-approve".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: format!("Unreviewed {} apply -auto-approve", cmd.program),
                    reason: "-auto-approve skips the interactive plan confirmation and can replace or delete production resources.".to_string(),
                    suggestion: format!("Run '{} plan -out=tfplan' and have the user review before applying.", cmd.program),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            } else if (s0 == "state" && s1 == "rm")
                || s0 == "force-unlock"
                || (s0 == "workspace" && s1 == "delete")
            {
                findings.push(Finding {
                    rule_id: "iac.terraform-state-mutation".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: format!("Destructive Terraform state operation: {} {s0} {s1}", cmd.program).trim().to_string(),
                    reason: "Mutating Terraform state or force-unlocking can orphan live cloud resources or corrupt shared state.".to_string(),
                    suggestion: "Back up state via 'terraform state pull > /tmp/state.json' and confirm with the user.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "pulumi" => {
            if s0 == "destroy" || (s0 == "stack" && s1 == "rm") {
                findings.push(Finding {
                    rule_id: "iac.pulumi-destroy".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive pulumi {s0} {s1}").trim().to_string(),
                    reason: "Destroys deployed cloud resources or removes stack state.".to_string(),
                    suggestion: "Run 'pulumi preview' first and confirm with the user.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "aws" => {
            if cmd
                .args
                .iter()
                .any(|w| w.value == "--dryrun" || w.value == "--dry-run")
            {
                return;
            }
            let dangerous = match (s0, s1) {
                ("s3", "rb") => cmd.args.iter().any(|w| w.value == "--force"),
                ("s3", "rm") => cmd.args.iter().any(|w| w.value == "--recursive"),
                ("ec2", "terminate-instances") => true,
                ("rds", "delete-db-instance" | "delete-db-cluster") => true,
                ("dynamodb", "delete-table") => true,
                ("cloudformation", "delete-stack") => true,
                ("eks", "delete-cluster") => true,
                ("iam", "delete-user" | "delete-role" | "delete-policy" | "delete-access-key") => {
                    true
                }
                ("secretsmanager", "delete-secret") => true,
                ("kms", "schedule-key-deletion") => true,
                ("route53", "delete-hosted-zone") => true,
                _ => false,
            };
            if dangerous {
                findings.push(Finding {
                    rule_id: format!("cloud.aws-{s0}-{s1}"),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive AWS CLI operation: aws {s0} {s1}"),
                    reason: "This AWS operation irreversibly deletes or terminates cloud resources or stored data.".to_string(),
                    suggestion: "Use '--dryrun' or read-only describe/list commands first and confirm with the user.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "gcloud" => {
            let dangerous = matches!(
                (s0, s1, s2),
                ("projects", "delete", _)
                    | ("compute", "instances", "delete")
                    | ("compute", "disks", "delete")
                    | ("sql", "instances", "delete")
                    | ("container", "clusters", "delete")
                    | ("storage", "rm", _)
                    | ("iam", "service-accounts", "delete")
            );
            if dangerous {
                findings.push(Finding {
                    rule_id: format!("cloud.gcloud-{s0}-{s1}"),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive GCP command: gcloud {s0} {s1} {s2}").trim().to_string(),
                    reason: "Deletes live GCP projects, instances, databases, clusters, or storage.".to_string(),
                    suggestion: "Verify active project ('gcloud config get-value project') and confirm with the user.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "gsutil" => {
            if s0 == "rb"
                || (s0 == "rm"
                    && cmd
                        .args
                        .iter()
                        .any(|w| matches!(w.value.as_str(), "-r" | "-R" | "-a")))
            {
                findings.push(Finding {
                    rule_id: "cloud.gsutil-delete".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive gsutil {s0}"),
                    reason: "Recursively removes GCS buckets or objects.".to_string(),
                    suggestion:
                        "List bucket contents with 'gsutil ls' and confirm before deleting."
                            .to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "az" => {
            let dangerous = matches!(
                (s0, s1, s2),
                ("group", "delete", _)
                    | ("vm", "delete", _)
                    | ("aks", "delete", _)
                    | ("sql", "db", "delete")
                    | ("sql", "server", "delete")
                    | ("storage", "account", "delete")
                    | ("storage", "blob", "delete-batch")
            );
            if dangerous {
                findings.push(Finding {
                    rule_id: format!("cloud.az-{s0}-{s1}"),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive Azure CLI command: az {s0} {s1} {s2}").trim().to_string(),
                    reason: "Irreversibly deletes Azure resource groups, VMs, clusters, databases, or storage.".to_string(),
                    suggestion: "Verify subscription ('az account show') and confirm with the user.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "fly" | "flyctl" => {
            if matches!(
                (s0, s1),
                ("apps", "destroy") | ("volumes", "destroy") | ("destroy", _)
            ) {
                findings.push(Finding {
                    rule_id: "cloud.fly-destroy".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive Fly.io operation: {} {s0} {s1}", cmd.program)
                        .trim()
                        .to_string(),
                    reason: "Permanently destroys a Fly.io app or persistent volume.".to_string(),
                    suggestion:
                        "Inspect with 'fly status' / 'fly volumes list' and confirm with the user."
                            .to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "heroku" => {
            if matches!(s0, "apps:destroy" | "destroy" | "pg:reset" | "pg:destroy") {
                findings.push(Finding {
                    rule_id: "cloud.heroku-destroy".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive Heroku command: heroku {s0}"),
                    reason: "Permanently destroys a Heroku app or wipes a Postgres database.".to_string(),
                    suggestion: "Create a backup with 'heroku pg:backups:capture' and confirm with the user.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "wrangler" => {
            let dangerous = matches!(
                (s0, s1, s2),
                ("r2", "bucket", "delete")
                    | ("d1", "delete", _)
                    | ("kv", "namespace", "delete")
                    | ("kv:namespace", "delete", _)
                    | ("delete", _, _)
            );
            if dangerous {
                findings.push(Finding {
                    rule_id: "cloud.wrangler-delete".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!(
                        "Destructive Cloudflare Wrangler command: wrangler {s0} {s1} {s2}"
                    )
                    .trim()
                    .to_string(),
                    reason:
                        "Deletes Cloudflare Workers, R2 buckets, D1 databases, or KV namespaces."
                            .to_string(),
                    suggestion:
                        "Confirm with the user before deleting Cloudflare production resources."
                            .to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "vercel" => {
            if matches!(s0, "rm" | "remove") || (s0 == "projects" && matches!(s1, "rm" | "remove"))
            {
                findings.push(Finding {
                    rule_id: "cloud.vercel-remove".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: format!("Destructive Vercel removal: vercel {s0} {s1}")
                        .trim()
                        .to_string(),
                    reason: "Removes Vercel deployments or projects.".to_string(),
                    suggestion: "Inspect deployments with 'vercel ls' and confirm with the user."
                        .to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "supabase" => {
            if (s0 == "db" && s1 == "reset") || (s0 == "projects" && s1 == "delete") {
                findings.push(Finding {
                    rule_id: "cloud.supabase-destructive".to_string(),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive Supabase command: supabase {s0} {s1}"),
                    reason: "Resets database state or deletes a Supabase project.".to_string(),
                    suggestion: "Verify target environment and confirm with the user first."
                        .to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "gh" => {
            if (s0 == "repo" && s1 == "delete")
                || (s0 == "secret" && matches!(s1, "delete" | "remove"))
            {
                findings.push(Finding {
                    rule_id: format!("cloud.gh-{s0}-{s1}"),
                    pack: PackId::CloudIac,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: format!("Destructive GitHub CLI operation: gh {s0} {s1}"),
                    reason: "Irreversibly deletes a GitHub repository or Actions secret."
                        .to_string(),
                    suggestion: "Confirm with the user before deleting repositories or secrets."
                        .to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        _ => {}
    }
}
