# AgentKit Security Policy

Security is the primary design requirement of **AgentKit** (`https://github.com/emcee777/agentkit`). This policy covers all **9 workspace crates** and **8 standalone binaries** (`agentkit`, `agentshield`, `agentlog`, `agentmeter`, `agentpost`, `agentgraph`, `agentmem`, `agentmux`).

---

## 1. Reporting a Vulnerability

Please report security vulnerabilities, firewall bypasses, parser DoS inputs, command/flag injection issues, or credential-handling bugs **privately** using GitHub Private Vulnerability Reporting:

- **Primary channel:** [Open a Private Security Advisory on `emcee777/agentkit`](https://github.com/emcee777/agentkit/security/advisories/new)

### What to Include
1. Affected binary and version (`<tool> --version`) plus OS/architecture.
2. Minimal reproducible input (with any personal secrets or credentials redacted).
3. For `agentshield` bypasses or parser edge cases, include the output of:
   ```bash
   agentshield explain "<command>"
   ```
4. Expected decision vs. observed decision and impact assessment.

### Response & Patch SLAs

| Milestone | Target SLA |
|---|---|
| **Initial acknowledgment** | Within **72 hours** |
| **Triage & severity confirmation** | Within **5 business days** |
| **Critical severity patch** (e.g., command-guard bypass on default packs, credential exposure, command injection) | Within **30 days** |
| **High / Medium severity patch** | Within **90 days** |

We follow coordinated vulnerability disclosure and credit reporters in release advisories and `CHANGELOG.md` unless anonymity is requested.

---

## 2. Supported Versions

| Version | Security Updates |
|---|---|
| `1.0.x` | Supported |
| `< 1.0.0` | Unsupported (pre-release prototypes) |

---

## 3. Threat Model & Security Invariants

### What AgentKit Protects Against

AgentKit is designed to protect developers and autonomous AI coding agents running in interactive or YOLO/auto-approve workflows against:

1. **Catastrophic shell and file-edit mistakes** (recursive deletion, history-rewriting git force operations, SQL `DROP`/`TRUNCATE`/unscoped `DELETE`, destructive container/K8s/IaC actions, disk erasure, and accidental package publishing).
2. **Obfuscation and parser-differential bypasses** (ANSI-C hex/octal/Unicode escapes, quote splitting, wrapper chains, `base64 -d | sh`, heredoc substitutions, inline Python/Node/Ruby/Perl/PowerShell shell invocations, and `VirtualCwd` `;` vs `&&` traps).
3. **Parser denial-of-service / timeout fail-open attacks** (deeply nested `$(` / `$((` or pathological inputs designed to exceed hook timeouts).
4. **Untrusted repository tampering** (malicious `.agentshield.toml`, symlinks, FIFOs, or oversized config files attempting to weaken host policy).
5. **Prompt-injected self-approval and anti-tamper evasion** (agents attempting to self-approve denials, edit `~/.claude/settings.json` / `~/.codex/hooks.json` / `~/.gemini/config/hooks.json` / `~/.cursor/hooks.json`, or run `agentshield uninstall`).
6. **Secret exposure and exfiltration** (`curl`/`wget` uploads of `.env` or SSH/cloud keys, reverse shells, direct `Write`/`Edit` commits of live tokens, or transient `0644` credential permissions during profile switching).
7. **Multi-agent tool abuse** (symlink traversal in `agentlog`/`agentmem`, path-boundary escape in `agentpost` leases, MCP directory escape in `agentmem`, and shell/flag injection or unauthorized mutating MCP calls in `agentmux`).

### Honest Boundaries (Out of Scope)

AgentKit is a **user-space pre-execution safety layer and local developer tooling suite**, not an OS kernel sandbox:

- It does **not** replace OS containers, VMs, seccomp/AppArmor/Seatbelt sandboxes, network firewalls, or least-privilege IAM credentials.
- It cannot stop an attacker who already holds unrestricted shell access outside the agent hook boundary or compiles and runs arbitrary native executables.
- Pair AgentKit with least-privilege cloud credentials, containerized execution for untrusted repositories, and verified backups.

---

## 4. Workspace-Wide Security Controls

| Control | Enforcement |
|---|---|
| **Memory Safety** | `#![forbid(unsafe_code)]` verified by CI in every crate root (`9/9` crates); **0** C FFI libraries. |
| **Bounded Linear-Time Processing** | Hard input (`1 MiB`), recursion depth (`16`), command (`2,048`), heredoc (`256 KiB`), hook stdin (`2 MiB`), MCP line (`4 MiB`), and session-log (`16 MiB`) limits; zero backtracking regexes. |
| **Strict Trust Boundaries** | Project `.agentshield.toml` is strictly monotonic (strengthen-only); all policy, approval, and profile reads verify `symlink_metadata().is_file()`. |
| **Human-Only Overrides** | `agentshield approve` requires interactive TTY (`stdin` & `stderr`), rejects agent/CI environment markers, offers `--peer` two-person dual-custody sign-off, binds grants to `(command_sha256, cwd, rule_id)`, consumes grants atomically, and has no `--yes` flag. |
| **Credential & Lock Hygiene** | `write_atomic_mode(..., Some(0o600))` creates sensitive files at `0600` directly at `open()` time (`O_CREAT \| O_EXCL`); lockfiles verify ownership tokens on `Drop` and use atomic-rename stale recovery. |
| **Least-Privilege MCP & Tmux** | `agentmem mcp` enforces canonicalized directory allowlists; `agentmux` uses `Command::new("tmux")` argument arrays (zero `sh -c`), literal `send-keys -l` by default, and keeps mutating MCP tools disabled unless `--allow-send`/`--allow-spawn` are passed explicitly. |
| **Fail-Closed Defaults** | Corrupted TOML, exceeded parser bounds, and malformed hook JSON fail closed (`deny` / exit `2`) when `fail_closed = true` (default). |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/HOOK-PROTOCOLS.md](docs/HOOK-PROTOCOLS.md) for deep technical details.
