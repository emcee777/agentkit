# AgentShield Security Model & Threat Architecture

## Purpose & Honest Boundaries

AgentShield is a **deterministic, sub-millisecond pre-execution safety firewall** for AI coding agents running in autonomous / YOLO modes (Claude Code, Codex CLI, Antigravity CLI, Gemini CLI, Cursor, GitHub Copilot CLI).

- **What it protects against:** Accidental destructive actions, hallucinated commands, flag-cluster footguns, prompt-injection-induced data loss, credential exfiltration, and hook tampering across both shell (`Bash` / `run_command`) and direct file-write (`Write` / `Edit`) tools.
- **What it is NOT:** A replacement for OS-level sandboxing, containers, or least-privilege IAM. Defense in depth pairs AgentShield with OS/container isolation and verified backups.

## Structural Security Invariants

AgentShield was designed from first principles to eliminate entire vulnerability classes seen in regex-based command guards:

| Security Invariant | How AgentShield Enforces It | Eliminated Vulnerability Class |
|---|---|---|
| **Strictly linear-time $O(n)$ parsing** | Bounded recursive-descent shell parser with monotonic byte cursor, hard caps on input size (1 MiB), nesting depth (16), command count (2,048), and heredoc size (256 KiB). Zero backtracking (`regex` crate only, no `fancy-regex`). | Exponential `$(` / `$((` hang -> hook-timeout fail-open bypass (e.g. GHSA-4cfr-w3v5-w5j5) |
| **Memory-safe pure Rust (`#![forbid(unsafe_code)]`)** | Zero `unsafe` blocks, zero C FFI, zero vendored C tree-sitter grammars. | Native parser memory-corruption / glibc crashes |
| **Real shell word decoding before matching** | Decodes single quotes, double quotes, backslashes, quote-splitting (`r''m`), and full ANSI-C quoting (`$'\x72\x6d'`, `$'\162\155'`, `$'\u0072\u006d'`) into canonical `argv` before any analyzer runs. | Executable obfuscation bypasses (e.g. GHSA-qrvv-jghm-vhph) |
| **Strictly monotonic project configs** | Auto-discovered `.agentshield.toml` files can ONLY strengthen policy (add packs, protected paths, or deny/ask/warn rules). Weakening directives (`disabled_packs`, `disabled_rules`, `allowlist`, `mode = "audit"`, `fail_closed = false`, `action = "allow"`) are ignored and audited. Symlinks, FIFOs, and oversized files are rejected via `symlink_metadata()`. | Untrusted cloned repo silently weakening host policy (e.g. GHSA-4h58-8v93-p2cx) |
| **Un-bypassable human-only approvals** | No `--yes` flag exists on `agentshield approve`. Granting a single-use approval requires a real interactive TTY (`stdin().is_terminal() && stderr().is_terminal()`), refuses execution when agent env markers are present, binds grants via SHA-256 to `(command, cwd, rule_id)`, expires in 5 minutes, and consumes atomically. | Non-interactive agent self-approval |
| **Anti-self-tamper protection** | Built-in `self_protect` pack blocks agents from deleting/editing `~/.config/agentshield`, hook configs (`~/.claude/settings.json`, `~/.codex/hooks.json`, `~/.gemini/config/hooks.json`, `~/.cursor/hooks.json`), or invoking `agentshield uninstall` / `agentshield approve`. | Prompt-injected agent disabling its own guard |
| **Fail-closed on errors** | Corrupted policy TOML, exceeded parser bounds, and malformed hook envelopes fail closed (`deny`) by default. | Silent fail-open degradation |

## Reporting a Vulnerability or Bypass

If you discover a bypass, false positive, or parser edge case:
1. Run `agentshield explain "<command>"` to capture the full AST trace and decision.
2. Open a security advisory or issue with the minimal reproducer (redacting any secrets), expected decision, and observed trace.
