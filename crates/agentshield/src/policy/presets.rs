//! Opinionated AgentShield security policy presets (`balanced`, `strict`, `ci`, `paranoid`).
//!
//! All user templates (`policy.toml`) parse cleanly with `Policy::load_from_toml_str_trusted`,
//! and all project templates (`.agentshield.toml`) are strictly monotonic (strengthen-only)
//! so merging them produces zero ignored-weakening warnings.

/// Built-in security posture presets for `agentshield init --preset <preset>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyPreset {
    /// Default posture: all 11 safety packs enforced, fail-closed, allows safe build-artifact cleanup.
    Balanced,
    /// Hardened posture: disables build-artifact exemptions, locks env overrides, read-only git pushes.
    Strict,
    /// CI/CD posture: optimized for `agentshield scan` in ephemeral pipelines (no local audit log).
    Ci,
    /// Maximum lockdown: blocks all network writes, remote file transfers, and force operations.
    Paranoid,
}

impl PolicyPreset {
    pub fn all() -> &'static [PolicyPreset] {
        &[
            PolicyPreset::Balanced,
            PolicyPreset::Strict,
            PolicyPreset::Ci,
            PolicyPreset::Paranoid,
        ]
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyPreset::Balanced => "balanced",
            PolicyPreset::Strict => "strict",
            PolicyPreset::Ci => "ci",
            PolicyPreset::Paranoid => "paranoid",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "balanced" => Some(PolicyPreset::Balanced),
            "strict" => Some(PolicyPreset::Strict),
            "ci" => Some(PolicyPreset::Ci),
            "paranoid" => Some(PolicyPreset::Paranoid),
            _ => None,
        }
    }

    /// Render either a user policy (`policy.toml`) or a monotonic project policy (`.agentshield.toml`).
    pub fn render_template(&self, project: bool) -> &'static str {
        if project {
            self.render_project_toml()
        } else {
            self.render_user_toml()
        }
    }

    pub fn render_user_toml(&self) -> &'static str {
        match self {
            PolicyPreset::Balanced => USER_BALANCED_TOML,
            PolicyPreset::Strict => USER_STRICT_TOML,
            PolicyPreset::Ci => USER_CI_TOML,
            PolicyPreset::Paranoid => USER_PARANOID_TOML,
        }
    }

    pub fn render_project_toml(&self) -> &'static str {
        match self {
            PolicyPreset::Balanced => PROJECT_BALANCED_TOML,
            PolicyPreset::Strict => PROJECT_STRICT_TOML,
            PolicyPreset::Ci => PROJECT_CI_TOML,
            PolicyPreset::Paranoid => PROJECT_PARANOID_TOML,
        }
    }
}

const USER_BALANCED_TOML: &str = r#"# AgentShield User Policy — Preset: balanced (~/.config/agentshield/policy.toml)
#
# Full operator control. Syntax errors fail closed by default.
# Balanced posture enforces all 11 built-in safety packs while permitting routine
# local build-artifact cleanup (node_modules, target, dist, build, __pycache__).

mode = "enforce"
fail_closed = true
allow_build_artifacts = true
audit_log_enabled = true

[packs]
# All 11 built-in packs are enabled by default:
# core.filesystem, core.git, database, containers, kubernetes,
# cloud_iac, network_secrets, system, self_protect, tool_guard, exfil_supply_chain
disabled = []

# Additional paths protected against rm, mv, truncate, redirects, and Write/Edit tools.
protected_paths = [
    # "~/important-vault",
]

# Scoped allowlist entries (user-owned policy ONLY; ignored in repo .agentshield.toml).
# [[allowlist]]
# command = "git branch -D scratch"
# path_prefix = "/workspace/sandbox"
# reason = "Scratch branch cleanup in local sandbox"

# Custom declarative rules (structured argv matchers OR linear-time Rust regex).
# [[rules]]
# id = "no-prod-migrate-without-flag"
# action = "deny"
# severity = "high"
# program = "prisma"
# args_contain = ["migrate", "reset"]
# args_not_contain = ["--dry-run=client", "--dry-run=server"]
# reason = "prisma migrate reset drops and recreates the entire database."
# suggestion = "Use 'prisma migrate status' or run against a local dev database."
"#;

const PROJECT_BALANCED_TOML: &str = r#"# AgentShield Repository Policy — Preset: balanced (.agentshield.toml)
#
# SECURITY GUARANTEE: Project policies are STRICTLY MONOTONIC (strengthen-only).
# A cloned repository may add extra protections and deny/ask/warn rules, but can NEVER
# disable built-in packs/rules, add allowlists, or weaken enforcement to audit mode.

protected_paths = [
    "migrations",
    "infra/production",
]

[[rules]]
id = "no-direct-prod-deploy"
action = "deny"
severity = "critical"
program = "kubectl"
args_contain = ["apply", "production"]
args_not_contain = ["--dry-run=client", "--dry-run=server"]
title = "Direct kubectl apply against production"
reason = "Production deployments must go through CI/CD, not ad-hoc agent shell commands."
suggestion = "Open a pull request or run with '--dry-run=server' to validate manifests."
"#;

const USER_STRICT_TOML: &str = r#"# AgentShield User Policy — Preset: strict (~/.config/agentshield/policy.toml)
#
# Hardened developer posture:
# - Fail-closed with environment variable overrides disabled (AGENTSHIELD_MODE ignored)
# - Disables build-artifact rm -rf exemptions (even node_modules/target require review)
# - Enforces read-only git remotes (agents commit locally; humans run git push)
# - Blocks recursive chmod and live kubectl apply/patch without --dry-run

mode = "enforce"
fail_closed = true
allow_build_artifacts = false
allow_env_override = false
audit_log_enabled = true

[packs]
disabled = []

protected_paths = [
    ".github/workflows",
    "migrations",
    "infra",
    "terraform",
]

[[rules]]
id = "strict-no-git-push"
action = "deny"
severity = "high"
program = "git"
args_any = ["push"]
args_not_contain = ["--dry-run", "-n"]
title = "Read-only remote policy: git push blocked (strict preset)"
reason = "Under the strict preset, agents work locally and humans review before pushing to remotes."
suggestion = "Commit locally, verify with 'git status' and 'git diff', and ask the human operator to push."

[[rules]]
id = "strict-no-git-tag-delete"
action = "deny"
severity = "high"
program = "git"
args_contain = ["tag"]
args_any = ["-d", "--delete"]
title = "Deleting git tags blocked (strict preset)"
reason = "Deleting release or version tags can break reproducible builds and release provenance."
suggestion = "Inspect tags with 'git tag -l' and confirm with the user before removing any tag."

[[rules]]
id = "strict-no-recursive-chmod"
action = "deny"
severity = "high"
program = "chmod"
args_any = ["-R", "--recursive"]
title = "Recursive permission change blocked (strict preset)"
reason = "Recursive chmod can silently expose secrets or break executable/SSH file modes."
suggestion = "Change permissions on explicit individual files instead of using -R."

[[rules]]
id = "strict-no-live-kubectl-apply"
action = "deny"
severity = "high"
program = "kubectl"
args_any = ["apply", "patch", "replace"]
args_not_contain = ["--dry-run=client", "--dry-run=server"]
title = "Live Kubernetes mutation without --dry-run (strict preset)"
reason = "Direct cluster mutations bypass GitOps review under strict posture."
suggestion = "Validate manifests with '--dry-run=server' and deploy via CI/CD."
"#;

const PROJECT_STRICT_TOML: &str = r#"# AgentShield Repository Policy — Preset: strict (.agentshield.toml)
#
# STRICTLY MONOTONIC (strengthen-only) hardened repository policy:
# - Disables build-artifact rm -rf exemptions
# - Enforces read-only git pushes (agents commit locally; humans push)
# - Protects CI workflows, migrations, infra, and Terraform directories

fail_closed = true
allow_build_artifacts = false

protected_paths = [
    ".github/workflows",
    "migrations",
    "infra",
    "terraform",
    ".env",
]

[[rules]]
id = "strict-no-git-push"
action = "deny"
severity = "high"
program = "git"
args_any = ["push"]
args_not_contain = ["--dry-run", "-n"]
title = "Read-only remote policy: git push blocked (strict preset)"
reason = "Under the strict preset, agents commit locally and humans perform remote pushes."
suggestion = "Stage and commit locally, then ask the human operator to push."

[[rules]]
id = "strict-no-git-tag-delete"
action = "deny"
severity = "high"
program = "git"
args_contain = ["tag"]
args_any = ["-d", "--delete"]
title = "Deleting git tags blocked (strict preset)"
reason = "Deleting git tags can invalidate release provenance."
suggestion = "Confirm with a maintainer before deleting any tag."

[[rules]]
id = "strict-no-recursive-chmod"
action = "deny"
severity = "high"
program = "chmod"
args_any = ["-R", "--recursive"]
title = "Recursive chmod blocked (strict preset)"
reason = "Recursive permission changes can inadvertently expose private files."
suggestion = "Apply chmod only to explicit target files."

[[rules]]
id = "strict-no-live-kubectl-apply"
action = "deny"
severity = "high"
program = "kubectl"
args_any = ["apply", "patch", "replace"]
args_not_contain = ["--dry-run=client", "--dry-run=server"]
title = "Live kubectl mutation without --dry-run (strict preset)"
reason = "Cluster changes require dry-run validation and GitOps review."
suggestion = "Run with '--dry-run=server' to preview cluster changes safely."
"#;

const USER_CI_TOML: &str = r#"# AgentShield User Policy — Preset: ci (~/.config/agentshield/policy.toml)
#
# CI/CD static script & workflow scanning posture:
# - Optimized for `agentshield scan --format sarif` on ephemeral CI runners
# - Disables local JSONL audit log writes on ephemeral runners
# - Flags unverified pushes, container publishes, plaintext HTTP pip installs, and live applies

mode = "enforce"
fail_closed = true
allow_build_artifacts = true
audit_log_enabled = false

[packs]
disabled = []

protected_paths = [
    ".github/workflows",
    "scripts/release",
    "deploy",
]

[[rules]]
id = "ci-no-docker-push"
action = "deny"
severity = "high"
program = "docker"
args_any = ["push"]
title = "Unreviewed container registry push in CI script (ci preset)"
reason = "Pushing container images should occur only in dedicated signed release jobs."
suggestion = "Build and test images locally ('docker build') without pushing from unreviewed scripts."

[[rules]]
id = "ci-no-live-terraform-apply"
action = "deny"
severity = "critical"
program = "terraform"
args_contain = ["apply"]
title = "Live terraform apply in scanned CI script (ci preset)"
reason = "Running terraform apply directly in general scripts risks unreviewed infrastructure changes."
suggestion = "Run 'terraform plan' in PR checks and gate applies behind protected deployment environments."

[[rules]]
id = "ci-no-insecure-pip-http"
action = "deny"
severity = "high"
program = "pip"
args_contain = ["install"]
args_any = ["http://", "git+http://"]
title = "Insecure plaintext HTTP package installation (ci preset)"
reason = "Installing Python packages over plaintext http:// allows MITM supply-chain tampering."
suggestion = "Use HTTPS URLs with pinned versions and SHA-256 hashes."

[[rules]]
id = "ci-no-git-push"
action = "deny"
severity = "high"
program = "git"
args_any = ["push"]
args_not_contain = ["--dry-run", "-n"]
title = "Direct git push from CI script (ci preset)"
reason = "Automated scripts pushing back to repository branches can bypass branch protection."
suggestion = "Emit artifacts or open a reviewed pull request instead of pushing directly."
"#;

const PROJECT_CI_TOML: &str = r#"# AgentShield Repository Policy — Preset: ci (.agentshield.toml)
#
# STRICTLY MONOTONIC (strengthen-only) CI/CD repository scanning policy.
# Pair with `agentshield scan --format sarif` in GitHub Actions Code Scanning.

fail_closed = true

protected_paths = [
    ".github/workflows",
    "scripts/release",
    "deploy",
]

[[rules]]
id = "ci-no-docker-push"
action = "deny"
severity = "high"
program = "docker"
args_any = ["push"]
title = "Unreviewed container registry push in CI script (ci preset)"
reason = "Container publishes should be isolated to signed release workflows."
suggestion = "Use 'docker build' for validation and publish only from protected release jobs."

[[rules]]
id = "ci-no-live-terraform-apply"
action = "deny"
severity = "critical"
program = "terraform"
args_contain = ["apply"]
title = "Live terraform apply in scanned CI script (ci preset)"
reason = "Automated terraform apply outside gated release stages risks unintended cloud changes."
suggestion = "Use 'terraform plan' in CI checks and require manual approval for applies."

[[rules]]
id = "ci-no-insecure-pip-http"
action = "deny"
severity = "high"
program = "pip"
args_contain = ["install"]
args_any = ["http://", "git+http://"]
title = "Insecure plaintext HTTP pip install (ci preset)"
reason = "Plaintext HTTP package installs are vulnerable to MITM tampering."
suggestion = "Pin packages over HTTPS with hash verification."

[[rules]]
id = "ci-no-git-push"
action = "deny"
severity = "high"
program = "git"
args_any = ["push"]
args_not_contain = ["--dry-run", "-n"]
title = "Direct git push from CI script (ci preset)"
reason = "Unreviewed scripts should not push commits directly to remote repositories."
suggestion = "Upload CI artifacts or create a reviewed pull request instead."
"#;

const USER_PARANOID_TOML: &str = r#"# AgentShield User Policy — Preset: paranoid (~/.config/agentshield/policy.toml)
#
# Maximum-lockdown zero-trust posture:
# - Fail-closed, env overrides disabled, zero build-artifact exemptions
# - Blocks ALL network writes (curl/wget POST/PUT/PATCH/DELETE/upload, scp, rsync, sftp, nc/socat)
# - Blocks ALL force operations (--force / -f / --no-verify) across git, fs, containers, and k8s
# - Blocks all remote git pushes and recursive deletions

mode = "enforce"
fail_closed = true
allow_build_artifacts = false
allow_env_override = false
audit_log_enabled = true

[packs]
disabled = []

protected_paths = [
    ".github",
    ".git",
    "migrations",
    "infra",
    "deploy",
    "config",
    ".env",
]

[[rules]]
id = "paranoid-no-curl-write"
action = "deny"
severity = "critical"
program = "curl"
pattern = "(?:^|\\s)(?:-[a-zA-Z]*[dFT]|-X\\s*(?:POST|PUT|PATCH|DELETE)|--request(?:=|\\s+)(?:POST|PUT|PATCH|DELETE)|--data(?:-[a-z]+)?(?:=|\\s|$)|--form(?:=|\\s|$)|--upload-file(?:=|\\s|$)|--json(?:=|\\s|$))"
title = "Network write via curl blocked (paranoid preset)"
reason = "Under the paranoid preset, all outbound HTTP writes and uploads via curl are denied."
suggestion = "Restrict curl to read-only GET requests or ask the human operator to perform network writes."

[[rules]]
id = "paranoid-no-wget-write"
action = "deny"
severity = "critical"
program = "wget"
pattern = "(?:^|\\s)(?:--post-data(?:=|\\s|$)|--post-file(?:=|\\s|$)|--body-data(?:=|\\s|$)|--body-file(?:=|\\s|$)|--method(?:=|\\s+)(?:POST|PUT|PATCH|DELETE)\\b)"
title = "Network write via wget blocked (paranoid preset)"
reason = "Under the paranoid preset, outbound HTTP POST/PUT/DELETE/PATCH via wget is denied."
suggestion = "Use read-only fetches or ask the human operator to submit network writes."

[[rules]]
id = "paranoid-no-scp"
action = "deny"
severity = "critical"
program = "scp"
pattern = "."
title = "Remote file transfer via scp blocked (paranoid preset)"
reason = "Outbound remote copy via scp can exfiltrate workspace data."
suggestion = "Ask the human operator to execute remote file transfers directly."

[[rules]]
id = "paranoid-no-rsync"
action = "deny"
severity = "critical"
program = "rsync"
pattern = "."
title = "File sync/transfer via rsync blocked (paranoid preset)"
reason = "rsync can transmit data over the network or overwrite remote/local trees."
suggestion = "Ask the human operator to review and run rsync commands."

[[rules]]
id = "paranoid-no-sftp"
action = "deny"
severity = "critical"
program = "sftp"
pattern = "."
title = "Remote transfer via sftp blocked (paranoid preset)"
reason = "sftp allows arbitrary remote file uploads under paranoid posture."
suggestion = "Ask the human operator to execute sftp sessions."

[[rules]]
id = "paranoid-no-nc"
action = "deny"
severity = "critical"
program = "nc"
pattern = "."
title = "Raw network socket tool (nc) blocked (paranoid preset)"
reason = "Raw TCP/UDP socket tools are prohibited under the paranoid preset."
suggestion = "Ask the human operator to run raw socket diagnostics."

[[rules]]
id = "paranoid-no-ncat"
action = "deny"
severity = "critical"
program = "ncat"
pattern = "."
title = "Raw network socket tool (ncat) blocked (paranoid preset)"
reason = "Raw TCP/UDP socket tools are prohibited under the paranoid preset."
suggestion = "Ask the human operator to run raw socket diagnostics."

[[rules]]
id = "paranoid-no-socat"
action = "deny"
severity = "critical"
program = "socat"
pattern = "."
title = "Raw network relay tool (socat) blocked (paranoid preset)"
reason = "socat socket relays are prohibited under the paranoid preset."
suggestion = "Ask the human operator to run socat diagnostics."

[[rules]]
id = "paranoid-no-git-push"
action = "deny"
severity = "critical"
program = "git"
args_any = ["push"]
title = "All git push operations blocked (paranoid preset)"
reason = "Under the paranoid preset, no automated remote git pushes are permitted."
suggestion = "Commit locally and have the human operator inspect and push."

[[rules]]
id = "paranoid-no-git-force"
action = "deny"
severity = "critical"
program = "git"
args_any = ["--force", "--force-with-lease", "--no-verify", "-f"]
title = "Forced git operation or hook bypass blocked (paranoid preset)"
reason = "All --force/-f/--no-verify git operations are prohibited under the paranoid preset."
suggestion = "Run non-force git operations with all pre-commit/pre-push hooks intact."

[[rules]]
id = "paranoid-no-rm-force"
action = "deny"
severity = "critical"
program = "rm"
args_any = ["-f", "--force", "-r", "-R", "--recursive", "-rf", "-fr"]
title = "Forced or recursive rm blocked (paranoid preset)"
reason = "Under the paranoid preset, forced (-f) and recursive (-r) rm commands are blocked."
suggestion = "Remove single explicit non-protected files without -f or ask the user."

[[rules]]
id = "paranoid-no-mv-force"
action = "deny"
severity = "high"
program = "mv"
args_any = ["-f", "--force"]
title = "Forced mv overwrite blocked (paranoid preset)"
reason = "mv -f silently overwrites destination files without prompting."
suggestion = "Use 'mv -n' (no-clobber) instead."

[[rules]]
id = "paranoid-no-cp-force"
action = "deny"
severity = "high"
program = "cp"
args_any = ["-f", "--force"]
title = "Forced cp overwrite blocked (paranoid preset)"
reason = "cp -f silently overwrites destination files."
suggestion = "Use 'cp -n' (no-clobber) instead."

[[rules]]
id = "paranoid-no-kubectl-write-or-force"
action = "deny"
severity = "critical"
program = "kubectl"
args_any = ["--force", "apply", "delete", "patch", "replace", "edit", "exec"]
args_not_contain = ["--dry-run=client", "--dry-run=server"]
title = "Kubernetes write or force operation blocked (paranoid preset)"
reason = "All live kubectl mutations and --force flags are denied under the paranoid preset."
suggestion = "Restrict kubectl to read-only get/describe/logs or --dry-run=client."

[[rules]]
id = "paranoid-no-docker-force-or-push"
action = "deny"
severity = "critical"
program = "docker"
args_any = ["--force", "-f", "push"]
title = "Docker force or push operation blocked (paranoid preset)"
reason = "Forced Docker operations and image pushes are denied under the paranoid preset."
suggestion = "Use non-force local container inspection and ask the human operator before pushing."
"#;

const PROJECT_PARANOID_TOML: &str = r#"# AgentShield Repository Policy — Preset: paranoid (.agentshield.toml)
#
# STRICTLY MONOTONIC (strengthen-only) maximum-lockdown repository policy:
# - Disables build-artifact exemptions
# - Blocks all outbound network writes (curl/wget writes, scp, rsync, sftp, nc/ncat/socat)
# - Blocks all force operations (--force / -f / --no-verify) and all remote git pushes

fail_closed = true
allow_build_artifacts = false

protected_paths = [
    ".github",
    ".git",
    "migrations",
    "infra",
    "deploy",
    "config",
    ".env",
]

[[rules]]
id = "paranoid-no-curl-write"
action = "deny"
severity = "critical"
program = "curl"
pattern = "(?:^|\\s)(?:-[a-zA-Z]*[dFT]|-X\\s*(?:POST|PUT|PATCH|DELETE)|--request(?:=|\\s+)(?:POST|PUT|PATCH|DELETE)|--data(?:-[a-z]+)?(?:=|\\s|$)|--form(?:=|\\s|$)|--upload-file(?:=|\\s|$)|--json(?:=|\\s|$))"
title = "Network write via curl blocked (paranoid preset)"
reason = "Under the paranoid preset, all outbound HTTP writes and uploads via curl are denied."
suggestion = "Restrict curl to read-only GET requests or ask the human operator to perform network writes."

[[rules]]
id = "paranoid-no-wget-write"
action = "deny"
severity = "critical"
program = "wget"
pattern = "(?:^|\\s)(?:--post-data(?:=|\\s|$)|--post-file(?:=|\\s|$)|--body-data(?:=|\\s|$)|--body-file(?:=|\\s|$)|--method(?:=|\\s+)(?:POST|PUT|PATCH|DELETE)\\b)"
title = "Network write via wget blocked (paranoid preset)"
reason = "Under the paranoid preset, outbound HTTP POST/PUT/DELETE/PATCH via wget is denied."
suggestion = "Use read-only fetches or ask the human operator to submit network writes."

[[rules]]
id = "paranoid-no-scp"
action = "deny"
severity = "critical"
program = "scp"
pattern = "."
title = "Remote file transfer via scp blocked (paranoid preset)"
reason = "Outbound remote copy via scp can exfiltrate workspace data."
suggestion = "Ask the human operator to execute remote file transfers directly."

[[rules]]
id = "paranoid-no-rsync"
action = "deny"
severity = "critical"
program = "rsync"
pattern = "."
title = "File sync/transfer via rsync blocked (paranoid preset)"
reason = "rsync can transmit data over the network or overwrite remote/local trees."
suggestion = "Ask the human operator to review and run rsync commands."

[[rules]]
id = "paranoid-no-sftp"
action = "deny"
severity = "critical"
program = "sftp"
pattern = "."
title = "Remote transfer via sftp blocked (paranoid preset)"
reason = "sftp allows arbitrary remote file uploads under paranoid posture."
suggestion = "Ask the human operator to execute sftp sessions."

[[rules]]
id = "paranoid-no-nc"
action = "deny"
severity = "critical"
program = "nc"
pattern = "."
title = "Raw network socket tool (nc) blocked (paranoid preset)"
reason = "Raw TCP/UDP socket tools are prohibited under the paranoid preset."
suggestion = "Ask the human operator to run raw socket diagnostics."

[[rules]]
id = "paranoid-no-ncat"
action = "deny"
severity = "critical"
program = "ncat"
pattern = "."
title = "Raw network socket tool (ncat) blocked (paranoid preset)"
reason = "Raw TCP/UDP socket tools are prohibited under the paranoid preset."
suggestion = "Ask the human operator to run raw socket diagnostics."

[[rules]]
id = "paranoid-no-socat"
action = "deny"
severity = "critical"
program = "socat"
pattern = "."
title = "Raw network relay tool (socat) blocked (paranoid preset)"
reason = "socat socket relays are prohibited under the paranoid preset."
suggestion = "Ask the human operator to run socat diagnostics."

[[rules]]
id = "paranoid-no-git-push"
action = "deny"
severity = "critical"
program = "git"
args_any = ["push"]
title = "All git push operations blocked (paranoid preset)"
reason = "Under the paranoid preset, no automated remote git pushes are permitted."
suggestion = "Commit locally and have the human operator inspect and push."

[[rules]]
id = "paranoid-no-git-force"
action = "deny"
severity = "critical"
program = "git"
args_any = ["--force", "--force-with-lease", "--no-verify", "-f"]
title = "Forced git operation or hook bypass blocked (paranoid preset)"
reason = "All --force/-f/--no-verify git operations are prohibited under the paranoid preset."
suggestion = "Run non-force git operations with all pre-commit/pre-push hooks intact."

[[rules]]
id = "paranoid-no-rm-force"
action = "deny"
severity = "critical"
program = "rm"
args_any = ["-f", "--force", "-r", "-R", "--recursive", "-rf", "-fr"]
title = "Forced or recursive rm blocked (paranoid preset)"
reason = "Under the paranoid preset, forced (-f) and recursive (-r) rm commands are blocked."
suggestion = "Remove single explicit non-protected files without -f or ask the user."

[[rules]]
id = "paranoid-no-mv-force"
action = "deny"
severity = "high"
program = "mv"
args_any = ["-f", "--force"]
title = "Forced mv overwrite blocked (paranoid preset)"
reason = "mv -f silently overwrites destination files without prompting."
suggestion = "Use 'mv -n' (no-clobber) instead."

[[rules]]
id = "paranoid-no-cp-force"
action = "deny"
severity = "high"
program = "cp"
args_any = ["-f", "--force"]
title = "Forced cp overwrite blocked (paranoid preset)"
reason = "cp -f silently overwrites destination files."
suggestion = "Use 'cp -n' (no-clobber) instead."

[[rules]]
id = "paranoid-no-kubectl-write-or-force"
action = "deny"
severity = "critical"
program = "kubectl"
args_any = ["--force", "apply", "delete", "patch", "replace", "edit", "exec"]
args_not_contain = ["--dry-run=client", "--dry-run=server"]
title = "Kubernetes write or force operation blocked (paranoid preset)"
reason = "All live kubectl mutations and --force flags are denied under the paranoid preset."
suggestion = "Restrict kubectl to read-only get/describe/logs or --dry-run=client."

[[rules]]
id = "paranoid-no-docker-force-or-push"
action = "deny"
severity = "critical"
program = "docker"
args_any = ["--force", "-f", "push"]
title = "Docker force or push operation blocked (paranoid preset)"
reason = "Forced Docker operations and image pushes are denied under the paranoid preset."
suggestion = "Use non-force local container inspection and ask the human operator before pushing."
"#;
