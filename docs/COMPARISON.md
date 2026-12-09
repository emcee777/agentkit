# AgentKit Technical & Licensing Comparison

This document compares **AgentKit** against the fragmented multi-repository ecosystem of AI coding agent utilities (`dcg`, `cass`, `casr`, `caut`, `caam`, `mcp_agent_mail`, `beads`, `ntm`, `meta_skill`, and `slb`). Every row sticks strictly to verifiable architectural, operational, and licensing facts.

---

## 1. Suite-Level Overview

| Dimension | AgentKit | Fragmented Custom-Rider Ecosystem (`dcg`, `cass`, `casr`, `caut`, `caam`, `mcp_agent_mail`, `beads`, `ntm`, `meta_skill`, `slb`) |
|---|---|---|
| **License** | Dual-licensed **`MIT OR Apache-2.0`** (100% OSI-approved open source, zero riders) | Custom **`MIT License (with OpenAI/Anthropic Rider)`** across flagship repositories (non-OSI due to entity-specific restriction; see §4) |
| **Packaging & Footprint** | Single 9-crate Rust workspace producing **8 standalone binaries (13 MB combined)** | 10 separate repositories with duplicated tooling, independent release cycles, and multi-hundred-MB combined repository footprints |
| **Memory Safety Policy** | **`#![forbid(unsafe_code)]`** enforced in every crate root and verified in CI | Mixed language/FFI footprints; `dcg` bundles C tree-sitter grammars via FFI |
| **C FFI Dependencies** | **0** (100% pure Rust) | Non-zero in tools linking native C parsers / SQLite bindings |
| **Direct External Dependencies** | **7 workspace crates total** (`base64`, `clap`, `regex`, `serde`, `serde_json`, `sha2`, `toml`) | Large per-repo dependency trees (e.g., 40+ crates, backtracking regex engines, async runtimes) |
| **Cross-Agent Hook Parity** | **6 coding agents** natively auto-detected (`Claude Code`, `Codex CLI`, `Antigravity CLI`, `Gemini CLI`, `Cursor`, `GitHub Copilot CLI`) | Varies per tool; several tools target Claude Code primarily and require manual adapters for Codex strict 3-field JSON or Antigravity protojson |
| **MCP Runtime** | Shared zero-`tokio` synchronous JSON-RPC 2.0 stdio server (`4 MiB` frame cap) across `agentpost`, `agentmem`, and `agentmux` | Separate per-tool server stacks and protocols |
| **Unified Control Plane** | `agentkit` umbrella CLI (`doctor`, `demo`, `status`, `install`, `mcp-config`, `completions`) | Separate installation, diagnostics, and MCP wiring per binary |

---

## 2. Capability Mapping (8 AgentKit Binaries vs. 10 Separate Tools)

| Domain | AgentKit Binary | Comparable Standalone Tool(s) | Key Technical Differences in AgentKit |
|---|---|---|---|
| **PreToolUse Safety Firewall & Dual-Custody Approvals** | **`agentshield`** | `dcg` (`destructive_command_guard`) + `slb` | Bounded $O(n)$ pure-Rust POSIX/Bash AST parser (zero C FFI, zero backtracking); guards **both** shell tools and direct `Write`/`Edit` tools; 11 semantic packs; sound `VirtualCwd` (`&&` only) and AST `mktemp` proofs; strictly monotonic `.agentshield.toml`; built-in human-only TTY + two-person `--peer` approval workflow (no separate `slb` daemon required); SARIF 2.1.0 CI scanner & GitHub Action. |
| **Cross-Agent Session Search & Resume** | **`agentlog`** | `cass` + `casr` | Unifies Okapi BM25 transcript search and lossless cross-agent session conversion (`markdown`, `claude`, `codex`, `antigravity`, `gemini`, `json`) in a single ~1.0 MB pure-Rust binary with zero network calls and bounded 16 MiB regular-file reads. |
| **Usage Telemetry, Spend Guard & Auth Profiles** | **`agentmeter`** | `caut` + `caam` | Unifies local token/cache/USD reporting (including accurate Gemini cached-token deduction), native 6-agent `guard` spend circuit-breaker hook, and atomic `0600` credential/settings profile switching with SHA-256 fingerprints and zero raw-secret stdout. |
| **Multi-Agent Mailbox & Advisory File Leases** | **`agentpost`** | `mcp_agent_mail` (`mcp_agent_mail_rust`) | Local-first atomic JSON/JSONL store with `O_CREAT \| O_EXCL` ownership-verified lockfiles, component-boundary-safe TTL advisory leases (`src` never collides with `src2`), and an 8-tool stdio MCP server with zero database daemon or async runtime overhead. |
| **Git-Friendly Task Dependency DAG & Triage** | **`agentgraph`** | `beads` (`beads_rust`) | Deterministic ID-sorted `.agentgraph/tasks.jsonl` optimized for minimal git diffs; strict cycle rejection; Kahn's topological sort; Critical Path Method (CPM); iterative PageRank blocking centrality; pure-ASCII Kanban/Tree + XSS-safe Mermaid & Graphviz DOT export. |
| **Procedural Memory & `SKILL.md` Auditing** | **`agentmem`** | `meta_skill` | Combines local-first procedural memory (SHA-256 + Jaccard/bigram dedup, recency-decayed BM25 recall, soft-archive only) and pure-Rust YAML `SKILL.md` frontmatter linting + weighted BM25 skill ranking in one allowlist-confined MCP + CLI binary. |
| **Multi-Agent Tmux Swarm Orchestration** | **`agentmux`** | `ntm` | Pure-Rust tmux launcher and supervisor executing `Command::new("tmux")` with strict argument arrays (zero `sh -c`), regex-validated session/pane targets, UTF-8-safe ANSI stripper + 5-state classifier, and a least-privilege stdio MCP server (read-only by default; mutating tools require `--allow-send` / `--allow-spawn`). |
| **Unified Onboarding, Health & MCP Wiring** | **`agentkit`** | *(no single equivalent)* | One binary providing `agentkit doctor`, ephemeral zero-side-effect `agentkit demo`, project `agentkit status` box dashboard, `agentkit install`/`uninstall`, 5-agent `agentkit mcp-config` (JSON & Codex TOML), and `bash`/`zsh`/`fish` completions. |

---

## 3. Security Architecture Deep-Dive (`agentshield` vs. `dcg`)

Several real-world security advisories published against `destructive_command_guard` illustrate structural risks in regex-first / C-FFI hook architectures. AgentShield was architected from day one to eliminate these vulnerability classes by construction:

| Public Advisory / Failure Class | Root Cause in Regex-First / C-FFI Guards | How AgentShield Eliminates It by Construction |
|---|---|---|
| **Repository Policy Weakening** (`GHSA-4h58-8v93-p2cx`) | Untrusted repository-local config files could disable packs, weaken rules, or add allowlists when an agent entered a cloned repository. | Project `.agentshield.toml` is **strictly monotonic (strengthen-only)** in `policy/mod.rs`: `packs.disabled`, `disabled_rules`, `allowlist`, `mode = "audit"`, `fail_closed = false`, and `action = "allow"` are unconditionally ignored and logged. Policy reads also verify `symlink_metadata().is_file()` to reject symlinks/FIFOs. |
| **Shell Executable Obfuscation** (`GHSA-qrvv-jghm-vhph`) | Pattern matchers inspecting raw text before full POSIX/Bash quoting resolution missed ANSI-C escapes (`$'\x72\x6d' -rf /`), quote splitting (`r''m`), or nested wrappers. | `shell/parser.rs` decodes single quotes, double quotes, backslashes, quote-splitting, and full ANSI-C hex/octal/Unicode escapes into canonical `argv` **before** wrapper unwrapping (`sudo`, `env`, `command`, `xargs`, etc.) and before any semantic analyzer runs. |
| **Exponential Evaluation Hang / Timeout Bypass** (`GHSA-4cfr-w3v5-w5j5`) | Nested `$(` / `$((` constructs or backtracking regexes (`fancy-regex`) caused exponential runtime, tripping the agent's hook timeout so the harness failed open. | Strictly linear-time $O(n)$ monotonic-cursor parser, zero backtracking (`regex` crate only), hard caps (`1 MiB` input, depth `16`, `2,048` commands, `256 KiB` heredoc), $O(1)$ bailout on unterminated nested substitutions, and fail-closed `runtime.indeterminate-analysis` verdict. |
| **Non-Interactive Agent Self-Approval** (`dcg` Issue `#689` class) | Providing a `--yes` or non-interactive override flag allows a prompt-injected agent to approve its own blocked command. | `agentshield approve` has **no `--yes` flag**, enforces both `stdin().is_terminal()` and `stderr().is_terminal()`, rejects execution when agent/CI environment markers are present, binds grants by SHA-256 to `(command, cwd, rule_id)`, consumes grants atomically on first use, and supports `--peer` dual-custody sign-off. |
| **Direct File-Write Bypass** | Shell-only hooks do not inspect native agent file-editing tools (`Write`, `Edit`, `MultiEdit`, `write_file`), allowing an agent to overwrite `~/.claude/settings.json` or commit live API keys directly. | Pack 10 (`tool_guard`) intercepts file-write and multi-edit tools directly across Claude Code, Codex CLI, Antigravity CLI, Gemini CLI, and Copilot, blocking protected-path writes and hardcoded live secrets. |

---

## 4. Open-Source Licensing Compatibility

| Criterion | `MIT OR Apache-2.0` (AgentKit) | Custom `"MIT License (with OpenAI/Anthropic Rider)"` |
|---|---|---|
| **OSI Open Source Definition Compliant** | **Yes** (both MIT and Apache-2.0 are standard OSI-approved licenses) | **No** (entity-specific restriction conflicts with OSD §5: *No Discrimination Against Persons or Groups*) |
| **Explicit Patent Grant** | **Yes** (via Apache-2.0 option) | No |
| **Enterprise / AI-Lab Legal Review Friction** | Standard pre-approved dual license across Rust ecosystem (`rustc`, `cargo`, `serde`, `clap`) | Requires custom legal review; prohibited under standard OSI-only enterprise and AI-lab vendor policies |
| **Downstream Distribution (Homebrew / Distros / Crates)** | Cleanly accepted as standard SPDX `MIT OR Apache-2.0` | Non-standard SPDX expression requiring custom license exceptions |

---

## 5. Verification Links

Every technical claim above can be verified directly against the AgentKit workspace:

- Workspace dependencies & crates: [`Cargo.toml`](../Cargo.toml)
- Zero-unsafe enforcement: [`crates/agentkit-core/src/lib.rs`](../crates/agentkit-core/src/lib.rs) and [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)
- Bounded $O(n)$ parser & normalizer: [`crates/agentshield/src/shell/parser.rs`](../crates/agentshield/src/shell/parser.rs), [`crates/agentshield/src/shell/normalizer.rs`](../crates/agentshield/src/shell/normalizer.rs)
- Monotonic policy & human-only approvals: [`crates/agentshield/src/policy/mod.rs`](../crates/agentshield/src/policy/mod.rs), [`crates/agentshield/src/approval.rs`](../crates/agentshield/src/approval.rs)
- 6-agent hook protocol contracts: [`docs/HOOK-PROTOCOLS.md`](HOOK-PROTOCOLS.md)
- Reproducible latency & corpus benchmarks: [`docs/BENCHMARKS.md`](BENCHMARKS.md)
- Verbatim licenses: [`LICENSE-MIT`](../LICENSE-MIT) and [`LICENSE-APACHE`](../LICENSE-APACHE)
