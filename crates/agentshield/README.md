# AgentShield

**A 2.4 MB, microsecond-latency, pure-Rust AST safety firewall for AI coding agents — even in YOLO mode.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](LICENSE-MIT)
[![Unsafe: Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](src/lib.rs)

AI coding agents (`Claude Code`, `Codex CLI`, `Antigravity CLI`, `Gemini CLI`, `Cursor`, `GitHub Copilot CLI`) are dramatically more productive in auto-approve / YOLO mode — until a hallucinated command runs `rm -rf ~`, `git -C repo clean -fdx`, `DROP TABLE users`, `terraform destroy`, or leaks `~/.ssh/id_rsa`.

**AgentShield** sits in front of your agent's shell **and** file-write tools (`PreToolUse` / `BeforeTool`), parses every command with a **strictly linear-time $O(n)$ pure-Rust POSIX/Bash AST compiler**, tracks virtual `cd` directories and `mktemp` proofs, inspects inline scripts/heredocs/base64 pipes, and blocks catastrophic mistakes in **~5 microseconds** — returning actionable safer alternatives so your agent immediately self-corrects.

---

## Why AgentShield?

| Dimension | AgentShield | Regex Hooks / `dcg` |
|---|---|---|
| **License** | **Pure `MIT OR Apache-2.0`** (true OSI open source, zero riders) | Custom non-OSI riders or brittle shell regexes |
| **Core Engine** | **Bounded $O(n)$ pure-Rust POSIX/Bash AST + Semantic Analyzers** | Regex-first + backtracking (`fancy-regex`) + C tree-sitter patches |
| **Memory Safety** | **`#![forbid(unsafe_code)]`**, zero C FFI | Vendored C grammars & native memory-safety surface |
| **Codebase & Binary** | **2.4 MB** static binary, **7 direct crates**, **358 KiB** clean `src/` | 70 MB repo, 40+ crates, 10+ MB `src/` (2.96 MB single-file evaluator) |
| **Evaluation Latency** | **5.29 µs p50 / 43.79 µs p99** (9,000-eval release benchmark) | Sub-millisecond typical, exponential hang advisories on nested `$(` |
| **Multi-Tool Guard** | **Shell (`Bash` / `run_command`) + Direct File Tools (`Write` / `Edit`)** | Shell only |
| **Obfuscation Resistance** | Full ANSI-C (`$'\x72\x6d'`), quote-splitting (`r''m`), wrapper chains, variable indirection, base64 pipes, heredocs | Whack-a-mole patches per bypass |
| **Zero-FP Dataflow** | Tracks `VirtualCwd` across `cd /tmp/... &&` and `mktemp` temp-var proofs uniformly across `rm` & `find -delete`; isolates quoted heredocs (`<<'EOF'`) | Separate per-tool regexes; quote/backtick leaks across heredocs |
| **Untrusted Repo Safety** | `.agentshield.toml` is **strictly monotonic** (strengthen-only; never weakens host policy) | Historically vulnerable to repo config weakening |
| **Human-Only Overrides** | Requires interactive TTY + refuses agent env markers + **no `--yes` flag** | Non-interactive self-approval footguns |
| **Anti-Self-Tamper** | Protects `~/.config/agentshield`, hook configs, and `agentshield uninstall/approve` | Often unprotected |

---

## Quick Start

### 1. Build & Install

```bash
cargo build --release
cp target/release/agentshield ~/.local/bin/agentshield
```

### 2. Preview & Wire Into Your Agents

```bash
# Preview exact config edits without touching any file
agentshield install --dry-run --agent all

# Install into all detected agents (creates .bak backups, preserves existing hooks)
agentshield install --agent all

# Verify installation, policy syntax, and live self-test probes
agentshield doctor
```

Supported out of the box (auto-detected on stdin):
- **Claude Code** (`~/.claude/settings.json` — `PreToolUse` on `Bash|Write|Edit|MultiEdit`)
- **Codex CLI** (`~/.codex/hooks.json` — strict 3-field `hookSpecificOutput`, exit 0, zero unknown keys)
- **Antigravity CLI (`agy`)** (`~/.gemini/config/hooks.json` — strict camelCase protojson `decision`/`reason`)
- **Gemini CLI** (`~/.gemini/settings.json` — `BeforeTool`)
- **Cursor** (`~/.cursor/hooks.json` — `beforeShellExecution` snake_case)
- **GitHub Copilot CLI / VS Code** (`preToolUse`)

---

## See How It Thinks (`agentshield explain`)

```text
$ agentshield explain "sudo env PATH=/bin \$'\x72\x6d' -rf /"
════════════════════════════════════════════════════════════
  AgentShield Explain
════════════════════════════════════════════════════════════
  Decision:      DENY
  Elapsed:       69 µs
  Indeterminate: false

  Parsed & Normalized Commands (1):
    1. (command) rm ["-rf", "/"] [wrappers: sudo -> env]

  Findings (1):
    - [DENY | CRITICAL | fs.rm-catastrophic-root] Catastrophic deletion targeting '/'
      Reason:     Removing '/' would destroy root, home, current/parent directory, or a critical OS directory.
      Suggestion: Target an explicit, narrow subdirectory or move files to /tmp instead.
════════════════════════════════════════════════════════════
```

```text
$ agentshield explain "echo 'cm0gLXJmIC8=' | base64 -d | sh"
  Parsed & Normalized Commands (4):
    1. (command) echo ["cm0gLXJmIC8="]
    2. (command) base64 ["-d"]
    3. (command) sh []
    4. (base64-pipe:sh) rm ["-rf", "/"]
  Decision: DENY [CRITICAL | fs.rm-catastrophic-root]
```

---

## Built-In Protection Packs

All 11 built-in semantic packs are active by default and individually configurable in `~/.config/agentshield/policy.toml`:

1. **`core.filesystem`** — Flag-aware `rm` & `find -delete`/`-exec` (with `VirtualCwd` & `mktemp` temp-dir proofs), `dd of=/dev/...`, `mkfs*`/`fdisk`/`diskutil erase*`, `chmod -R 777`/`000`, `chown -R /`, `shred`, `truncate -s 0`, destructive redirects, critical dotfiles (`~/.ssh`, `~/.aws`, `~/.gnupg`), and macOS `plutil -extract ... <plist>` without `-o`.
2. **`core.git`** — Global-flag-aware (`-C`, `-c`, `--git-dir`) `reset --hard/--merge`, `push --force/-f/+refspec/:main/--mirror`, `clean -f/-x` (dry-run `-n` allowed), `checkout -- .`, `restore` (allows `--staged`), `branch -D`, `stash drop/clear`, `reflog expire`, `gc --prune=now`, `filter-branch/repo`.
3. **`database`** — Comment- and string-literal-aware SQL analyzer for `psql`/`mysql`/`sqlite3`/`duckdb`/`clickhouse-client` (`DROP DATABASE/SCHEMA/TABLE`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`), `dropdb`, `redis-cli FLUSHALL/FLUSHDB`, `mongosh dropDatabase()`.
4. **`containers`** — `docker`/`podman`/`nerdctl` `system prune`, `volume rm/prune`, `compose down -v`, mass `rm -f $(docker ps -aq)`, and **credential/host-root bind-mount guards** (`-v ~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `/var/run/docker.sock`, `-v /:/host`).
5. **`kubernetes`** — `kubectl`/`oc` `delete namespace/all/pv/pvc/crd/node`, `--all`/`-A`, `drain --force`, `helm uninstall` (allows `--dry-run`).
6. **`cloud_iac`** — `terraform`/`tofu destroy`, `apply -auto-approve`, `state rm`, `pulumi destroy`, destructive `aws` / `gcloud` / `gsutil` / `az` / `flyctl` / `heroku` / `wrangler` / `vercel` / `supabase` / `gh repo delete`.
7. **`network_secrets`** — Pipe-to-shell (`curl|wget ... | bash`, `bash <(curl ...)`), credential file exfiltration (`curl -d @~/.ssh/id_rsa`, `cat ~/.aws/credentials | nc`), and client-bundle secret leaks (`NEXT_PUBLIC_*`/`VITE_*` live API keys).
8. **`system`** — `shutdown`/`reboot`/`halt`, `kill -9 -1/1`, `pkill`/`killall` critical daemons & `pgrep tmux | xargs kill`, `tmux kill-server` (including `kill-ser`), `launchctl bootout/unload`, `iptables -F`/`ufw disable`, fork bombs (`:(){ :|:& };:`), and unbounded CPU busy-loops (`while :; do :; done` without `timeout`).
9. **`self_protect`** — Anti-tamper protection blocking agents from deleting/editing AgentShield configs, binaries, or agent hook files (`~/.claude/settings.json`, `~/.codex/hooks.json`, `~/.gemini/config/hooks.json`, `~/.cursor/hooks.json`), or running `agentshield uninstall`/`approve`.
10. **`tool_guard`** — Direct `Write`/`Edit` protection blocking overwrites of SSH/cloud/system/hook files and catching hardcoded live private keys & API tokens (`sk-ant-...`, `sk_live_...`, `AKIA...`, `ghp_...`, PEM private keys).
11. **`exfil_supply_chain`** — Credential file upload exfiltration (`curl`, `wget`, `http`/`xh`, stdin redirects), reverse shells (`/dev/tcp`, `nc`/`ncat`/`netcat`, `socat`, `openssl s_client`/`telnet` pipes, Python/Perl/Ruby/PHP/Node), irreversible publishes (`npm`/`cargo publish`, `twine upload`, `gh repo|secret|release delete`), disk/cron wipers (`diskutil`, `shred`, `wipefs`, `srm`, `crontab -r`), macOS Keychain dumps (`security dump-keychain`/`find-*-password -w|-g`), and sensitive `truncate`.

---

## CLI Reference

```bash
agentshield hook                             # PreToolUse / BeforeTool stdin JSON hook
agentshield check "<cmd>"                    # Exit 0 (allow/warn) or 2 (deny/ask)
agentshield explain "<cmd>" [--json]         # Full AST, VirtualCwd, temp-var proof & findings
agentshield approve [code] [--list]          # Human-only interactive TTY single-use override
agentshield install [--agent all] [--dry-run]# Safe backup-and-merge installer
agentshield init [--project] [--preset balanced|strict|ci|paranoid] # Generate policy preset
agentshield doctor                           # Verify configs, policy, and live self-tests
agentshield scan [paths...] [--format sarif] # CI scanner for .sh, Dockerfile, Makefile, GH Actions
agentshield audit [--stats] [--since 7d] [--format table|json] # View log or forensic analytics
agentshield packs                            # Show enabled/disabled safety packs
agentshield bench [--corpus] [--iterations 500] # Run 220+ case security corpus or latency bench
```

---

## Configuration

- **User policy:** `~/.config/agentshield/policy.toml` (or `AGENTSHIELD_CONFIG=/path/to/policy.toml`) — see [examples/policy.toml](examples/policy.toml).
- **Project policy:** `.agentshield.toml` (auto-discovered up to git root) — **strictly monotonic (strengthen-only)**; see [examples/.agentshield.toml](examples/.agentshield.toml).
- **Security architecture & threat model:** see [SECURITY.md](SECURITY.md).

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option. No riders, no restrictions.
