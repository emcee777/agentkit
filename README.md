# AgentKit

**The pure-Rust, zero-unsafe, genuinely open-source (`MIT OR Apache-2.0`) tooling suite for AI coding agents.**

[![CI](https://github.com/emcee777/agentkit/actions/workflows/ci.yml/badge.svg)](https://github.com/emcee777/agentkit/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](LICENSE-MIT)
[![Unsafe: Forbidden](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](crates/agentkit-core/src/lib.rs)

Eight cohesive, ultra-lean standalone binaries (**13 MB combined** across all 8 tools — every binary `< 2.9 MB`!) engineered to work seamlessly across **Claude Code**, **Codex CLI**, **Antigravity CLI**, **Gemini CLI**, **Cursor**, and **GitHub Copilot CLI** — with **zero C FFI**, **zero `unsafe` code**, **zero corporate license riders**, and **zero cloud dependencies**.

---

## Why AgentKit?

Autonomous coding agents running in YOLO / auto-approve mode need real engineering infrastructure — a sub-millisecond safety firewall, cross-agent session search & resume, spend guardrails, multi-agent coordination, task DAGs, procedural memory, and tmux swarm supervision. Today that ecosystem is fragmented across 10+ multi-hundred-MB repositories encumbered by non-OSI custom license riders, C tree-sitter FFI, and regex whack-a-mole.

AgentKit replaces that entire stack with **one auditable 9-crate pure-Rust Cargo workspace** (`7` external workspace crates total, `#![forbid(unsafe_code)]` enforced in all 17 crate roots, `232` automated tests, `0` warnings):

- **`agentshield` evaluates commands in `5.96 µs` p50 / `25.38 µs` p99** across 9,000 evaluations.
- **230-case built-in security corpus (`agentshield bench --corpus`):** **`157/157` (100.0%) attack catch rate**, **`0/73` (0.0%) false-positive rate**.
- **True OSI dual license (`MIT OR Apache-2.0`):** Adopt, embed, benchmark, fork, and ship anywhere — zero entity restrictions, zero riders.

---

## The 8 Tools

| Binary | Size | What It Does | Key Capabilities |
|---|---:|---|---|
| **`agentkit`** | `2.8 MB` | **Unified Control-Room CLI** | `doctor` (8-binary + 5-agent health & live probe), zero-side-effect interactive `demo`, box-drawing project `status` dashboard, `install`/`uninstall`, 5-agent `mcp-config` (JSON & Codex TOML), `bash`/`zsh`/`fish` completions |
| **`agentshield`** | `2.6 MB` | **Sub-Millisecond AST Safety Firewall & SARIF CI Scanner** | Bounded $O(n)$ POSIX/Bash AST + `&&`-only `VirtualCwd` & AST `mktemp` proofs, **11 semantic packs** (FS, Git, SQL, Docker, K8s, Cloud/IaC, Network/Secrets, System, Anti-Tamper, Direct `Write`/`Edit` Tool Guard, Exfil/Supply-Chain/Reverse-Shell/macOS Keychain), presets (`balanced\|strict\|ci\|paranoid`), monotonic `.agentshield.toml`, TTY-only + `--peer` dual-custody approvals, `audit --stats`, SARIF CI scanner + GitHub Action, **230-case corpus** |
| **`agentmem`** | `2.1 MB` | **Procedural Memory MCP & `SKILL.md` Auditor** | SHA-256 + Jaccard/bigram deduplicated local memory with confidence & recency-decayed BM25 recall, soft-archive history, pure-Rust YAML `SKILL.md` frontmatter linter + weighted BM25 ranker, allowlist-confined stdio MCP server |
| **`agentmux`** | `1.9 MB` | **Multi-Agent Tmux Swarm Supervisor & MCP** | Launches and monitors multi-agent tmux panes via `Command::new("tmux")` argv arrays (zero `sh -c`), strict target validation, UTF-8-safe ANSI stripper + 5-state classifier (`Active`/`Idle`/`WaitingApproval`/`Error`/`Exited`), literal `send-keys -l`, read-only-by-default stdio MCP (`--allow-send`/`--allow-spawn` opt-in) |
| **`agentmeter`** | `1.1 MB` | **Usage Telemetry, Spend Circuit-Breaker & Safe Profile Switcher** | Local multi-provider token/cache/USD reporting (including accurate Gemini cached-token deduction), native 6-agent `guard` spend circuit-breaker hook, atomic `0600` credential profile switcher with 64-hex SHA-256 integrity checks & zero raw-secret stdout |
| **`agentgraph`** | `1.0 MB` | **Git-Friendly Task Dependency DAG & Triage** | Deterministic ID-sorted `.agentgraph/tasks.jsonl`, cycle rejection, Kahn topo sort, Critical Path Method (CPM), iterative PageRank blocking centrality, `ready`/`next` triage, ASCII Kanban/Tree, XSS-safe Mermaid & Graphviz DOT export |
| **`agentlog`** | `969 KB` | **Cross-Agent Session Search & Lossless Resume** | Discovers and normalizes local transcripts across Claude Code, Codex CLI, Antigravity CLI, Gemini CLI, and Cursor; offline Okapi BM25 search; lossless `resume --to markdown\|claude\|codex\|antigravity\|gemini\|json` with `0600` output permissions |
| **`agentpost`** | `954 KB` | **Multi-Agent Mailbox & Advisory File Leases (MCP + CLI)** | Ownership-locked atomic `.agentpost/` JSON/JSONL store for threaded messaging with acks + component-boundary-safe TTL advisory file leases, exposed over CLI and an 8-tool zero-`tokio` stdio JSON-RPC 2.0 MCP server |

---

## Quick Start

### 1. Build & Install All 8 Binaries Locally

```bash
git clone https://github.com/emcee777/agentkit.git
cd agentkit
./scripts/install-local.sh
```

Or build directly with Cargo:

```bash
cargo build --workspace --release --locked
```

### 2. Run the 10-Second Zero-Side-Effect Interactive Demo

```bash
agentkit demo
```

### 3. Wire `agentshield` Into Your Coding Agents

```bash
# Preview exact config updates safely without mutating any file
agentkit install --dry-run --agent all

# Install into detected agents (creates .bak backups, preserves existing hooks)
agentkit install --agent all

# Verify binaries, agent hooks, and live in-process safety probes
agentkit doctor
```

### 4. Use in GitHub Actions CI (SARIF Code Scanning)

```yaml
- name: Scan scripts and workflows with AgentShield
  uses: emcee777/agentkit@v1.0.0
  with:
    paths: "scripts .github"
    sarif-file: "agentshield.sarif"
    fail-on-findings: "true"
```

---

## Try Every Tool in 30 Seconds

```bash
# 1. Inspect how AgentShield decodes obfuscated attacks & verify all 230 corpus cases
agentshield explain "sudo env PATH=/bin \$'\x72\x6d' -rf /"
agentshield explain "echo 'cm0gLXJmIC8=' | base64 -d | sh"
agentshield bench --corpus

# 2. Search local coding agent transcripts and convert a session for another agent
agentlog search "sqlite wal recovery" --limit 10
agentlog resume <session-id> --to markdown

# 3. Check local multi-provider token spend or wire a spend circuit-breaker hook
agentmeter report --days 7 --by model
agentmeter profile status --provider claude

# 4. Run multi-agent mailbox & advisory file leases (CLI or stdio MCP)
agentpost reserve --agent worker-1 --paths crates/agentlog/src --ttl 600
agentkit mcp-config --agent claude

# 5. Track a dependency DAG and pick the highest-leverage next task
agentgraph init
agentgraph add "Design schema" --id t-schema --priority 0 --effort 2
agentgraph add "Implement API" --id t-api --depends-on t-schema --effort 3
agentgraph next && agentgraph tree

# 6. Store procedural memory & lint/rank SKILL.md files
agentmem remember "Always run cargo clippy --all-targets -- -D warnings" --kind pattern --tags rust,ci
agentmem skills scan --strict
agentmem skills rank "audit shell command safety"

# 7. Launch & supervise a multi-agent tmux swarm (preview with --dry-run)
agentmux spawn dev-swarm --agents claude:2,codex:1 --layout tiled --dry-run
agentmux status dev-swarm --json
```

---

## Architecture & Security Guarantees

All 8 binaries share [`crates/agentkit-core`](crates/agentkit-core) (`#![forbid(unsafe_code)]`, 7 workspace dependencies total: `base64`, `clap`, `regex`, `serde`, `serde_json`, `sha2`, `toml`):

1. **Zero `unsafe` Code, Zero C FFI:** `#![forbid(unsafe_code)]` enforced mechanically in all 17 crate roots and verified on every CI run.
2. **Bounded Linear-Time Execution:** Strict input-size (`1 MiB`), nesting-depth (`16`), command-count (`2,048`), heredoc (`256 KiB`), store-size (`64 MiB`), and MCP frame (`4 MiB`) caps across parsers, indexers, and stdio servers.
3. **Defense-in-Depth Filesystem Safety:** `O_CREAT | O_EXCL` atomic writes with `0600` creation mode (`write_atomic_mode`), post-open `fstat` regular-file verification (`read_regular_bounded`), ownership-verified lockfiles with atomic stale-lock recovery, and symlink/FIFO rejection.
4. **Monotonic Repo Policies & Human-Only Approvals:** Project `.agentshield.toml` configs can only strengthen policy; `agentshield approve` requires a real interactive TTY, blocks agent environments, has no `--yes` override, and supports two-person `--peer` dual-custody sign-off.

---

## Documentation

- [**Architecture & Threat Model**](docs/ARCHITECTURE.md) — Workspace crate graph, AST pipeline diagrams, and security invariants
- [**6-Agent Hook Wire Protocols**](docs/HOOK-PROTOCOLS.md) — Exact stdin/stdout JSON contracts for Claude Code, Codex CLI, Antigravity CLI, Gemini CLI, Cursor, and GitHub Copilot CLI
- [**Technical & Licensing Comparison**](docs/COMPARISON.md) — Objective comparison against fragmented rider-encumbered tools
- [**Reproducible Benchmarks & Corpus**](docs/BENCHMARKS.md) — Exact commands, verified `5.96 µs` p50 latency, and 230-case corpus breakdown
- [**Security Policy**](SECURITY.md) · [**Contributing & DCO**](CONTRIBUTING.md) · [**Governance**](GOVERNANCE.md) · [**Code of Conduct**](CODE_OF_CONDUCT.md) · [**Changelog**](CHANGELOG.md)

---

## License

Dual-licensed under **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)), at your option. True OSI open source — zero corporate riders, zero restrictions.
