# Changelog

All notable changes to **AgentKit** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.3] - 2026-12-08

### Added
- Shared `agentkit_core::fs::resolve_home_contained_root` helper permitting `$HOME`-contained dotfiles symlinks (GNU Stow/chezmoi) across `agentlog`, `agentmeter`, and `agentmem` while strictly rejecting escapes outside `$HOME`, prefix collisions, `..` traversal, broken symlinks, and descendant symlinks.
- Real-world Antigravity CLI v1.5+ transcript & telemetry support in `agentlog` and `agentmeter` (`USER_INPUT`, `PLANNER_RESPONSE` top-level `input_tokens`/`output_tokens`/`cache_read_tokens`, `GENERIC`, `SYSTEM_MESSAGE`, `<conv-id>` path derivation, `transcript.jsonl` vs `transcript_full.jsonl` deduplication, and transient subdir skipping for `chunks`/`scratch`/`steps`/`tasks`/`messages`/`subagents`/`swarm`/`.user_uploaded`).
- Explicit Gemini 4 pricing entries (`gemini-4-neon`, `gemini-4-carbon`, `gemini-4-hydrogen`, `gemini-pro-orchestrator`) in `agentmeter`.
- Cursor `~/.cursor/projects/*/agent-transcripts/<sid>/<sid>.jsonl` discovery and role-only JSONL parsing in `agentkit-core` + `agentlog`, plus Codex v0.154 `response_item` (`agent_message`, `custom_tool_call`, `compacted`) coverage.
- Wrapper-hook detection (`agentshield-guard.sh`, `agentshield-hook.sh`) in `agentshield::install::is_configured` and `agentkit doctor`, preserving custom hook dispatchers on install/uninstall.
- Untainted `$HOME/` and `${HOME}/` command-path resolution with `home_tainted` dataflow tracking in `agentshield`'s shell normalizer (eliminating false positives on `"$HOME/.claude/scripts/..."` while keeping tainted/dynamic `HOME` fail-closed; security corpus expanded to 236 cases: 161/161 catch, 0/75 FP).

### Security & Fixes
- Harden `agentshield` audit log creation (`audit.rs`): create parent config dirs at `0700`, create `audit.jsonl` atomically with `O_CREAT | O_EXCL` + `0600` + `O_NOFOLLOW`, tighten legacy regular files via `(dev, ino)`-verified `fchmod(fd, 0o600)`, preserve `0600` on `audit.jsonl.1` rotation, and refuse symlinked rotation targets.
- Skip `.trash`, `.git`, `node_modules`, `target`, `.venv`, `venv`, `__pycache__`, `dist`, and `build` in `agentmem skills scan` so trashed copies never cause false `duplicate_skill_name` errors.
- Sync workspace `Cargo.toml` version to `1.0.3` across all 9 crates.

---

## [1.0.2] - 2026-12-08

### Fixed
- Switch Apple Silicon release runner from retired `macos-14` to `macos-latest` so all 4 release targets (`aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) build and publish automatically in CI.

---

## [1.0.1] - 2026-12-08

### Fixed
- Satisfy Rust 1.100 Clippy (`collapsible_match`, `needless_bool`) across `agentshield` analyzers.
- Isolate `agentshield::policy::config_dir` so ambient `XDG_CONFIG_HOME` is honored only when `home` matches process `HOME` (fixes parallel approval tests on Linux CI runners with `XDG_CONFIG_HOME` set).
- Adjust CI 8-binary combined size gate to `< 20 MiB` (`< 4 MiB` per binary) for Linux `x86_64` ELF headroom (`16.6 MiB` Linux / `13 MB` macOS `aarch64`).

---

## [1.0.0] - 2026-12-08

Initial public open-source release of **AgentKit** — 8 pure-Rust standalone binaries built on `agentkit-core` (`#![forbid(unsafe_code)]`, zero C FFI, 7 direct external crates, dual-licensed `MIT OR Apache-2.0`).

### Added

#### Core Foundation (`agentkit-core`)
- Shared `#![forbid(unsafe_code)]` library providing `write_atomic_mode` (`O_CREAT | O_EXCL` with `0600` creation mode), `read_regular_bounded` (`symlink_metadata()` symlink/FIFO rejection + hard byte caps), `normalize_lexical_path` (preserving leading `..`), pure-Rust Okapi BM25 search (`Bm25Index`), agent discovery/environment markers (`AgentKind`), RFC 3339 timestamps & SHA-256 helpers, and a synchronous JSON-RPC 2.0 stdio MCP server runtime (`4 MiB` frame cap, zero `tokio`).

#### `agentshield` — Sub-Millisecond AST Safety Firewall & CI Scanner
- Bounded linear-time $O(n)$ pure-Rust POSIX/Bash AST parser (`1 MiB` input, depth `16`, `2,048` commands, `256 KiB` heredoc caps, zero backtracking) with full ANSI-C (`$'\x72\x6d'`), quote-splitting, wrapper-chain, variable-indirection, heredoc, inline-script, and `base64 -d | sh` pipeline decoding.
- Sound dataflow tracking: `VirtualCwd` scoped strictly across `&&` (resets on `;`/`\n`/`||`/`&`) and AST-verified `mktemp` proofs applied uniformly to `rm` and `find -delete`.
- **11 built-in semantic packs** enabled by default:
  1. `core.filesystem`
  2. `core.git` (global-flag-aware `-C`/`-c`/`--git-dir`)
  3. `database` (comment- and literal-aware SQL + Redis + Mongo)
  4. `containers` (Docker/Podman/Nerdctl + secret/host bind-mount guards)
  5. `kubernetes` (`kubectl`/`oc`/`helm`)
  6. `cloud_iac` (`terraform`/`tofu`/`pulumi`/`aws`/`gcloud`/`gsutil`/`az`/`flyctl`/`heroku`/`wrangler`/`vercel`/`supabase`)
  7. `network_secrets` (pipe-to-shell, secret leaks)
  8. `system` (power/kill/daemon/firewall/fork-bomb/busy-loop guards)
  9. `self_protect` (anti-tamper protection for AgentShield and agent hook configs)
  10. `tool_guard` (direct `Write`/`Edit`/`MultiEdit` protected-path & live-secret detection)
  11. `exfil_supply_chain` (`exfil.rs`: `curl`/`wget` secret uploads, reverse shells, `npm`/`cargo`/`twine` publishing, `gh repo/secret/release delete`, `diskutil`/`shred`/`wipefs`/`srm`/`crontab -r`/macOS keychain dumps)
- Native auto-detected wire protocol support for **6 AI coding agents**: Claude Code, Codex CLI (strict 3-field `hookSpecificOutput`), Antigravity CLI (strict 2-field camelCase protojson), Gemini CLI (`BeforeTool`), Cursor (`beforeShellExecution` snake_case), and GitHub Copilot CLI (`preToolUse`).
- Strictly monotonic project `.agentshield.toml` policy loader, policy presets (`init --preset balanced|strict|ci|paranoid`), per-finding allowlist scoping, human-only interactive TTY single-use approvals (`approve`, zero `--yes` bypass, plus two-person `--peer` dual-custody sign-off), forensic `audit --stats`, SARIF 2.1.0 CI scanner (`scan --format sarif`), and reproducible 230-case security benchmark corpus (`bench --corpus`: 157/157 attacks caught, 0/73 false positives).

#### `agentlog` — Cross-Agent Session Search & Lossless Resume
- Local transcript discovery and normalization across Claude Code, Codex CLI, Antigravity CLI, Gemini CLI, Cursor, and Copilot with offline Okapi BM25 search, bounded `16 MiB` regular-file reads, and lossless `resume --to markdown|claude|codex|antigravity|gemini|json`.

#### `agentmeter` — Usage Telemetry, Spend Circuit-Breaker & Safe Profile Switcher
- Local multi-provider token, cache-hit, and USD spend reporting (including accurate Gemini cached-token subtraction and customizable `~/.config/agentmeter/pricing.toml`).
- Native 6-agent `guard` spend circuit-breaker hook (`--daily-cap`, `--session-cap`, `--warn-pct`).
- Atomic `0600` credential/settings profile switcher (`profile save|list|use|status|delete`) emitting only metadata and SHA-256 fingerprints — never raw tokens or API keys.

#### `agentpost` — Local-First Multi-Agent Mailbox & Advisory File Leases
- Ownership-locked atomic `.agentpost/` JSON/JSONL store for agent registration, threaded messaging with acknowledgments, and component-boundary-safe TTL advisory file leases (exclusive and `--shared`).
- Exposed via both CLI and an 8-tool stdio JSON-RPC 2.0 MCP server (`agentpost mcp`).

#### `agentgraph` — Git-Friendly Task Dependency DAG & Triage
- Deterministic ID-sorted `.agentgraph/tasks.jsonl`, strict acyclicity verification, Kahn's topological sort, Critical Path Method (CPM), iterative PageRank blocking centrality, `ready`/`next` recommendations, pure-ASCII `board`/`tree`, and XSS-safe Mermaid/DOT/JSON exporters.

#### `agentmem` — Procedural Memory MCP & Cross-Agent `SKILL.md` Auditor
- Local-first `.agentmem/memories.jsonl` with two-stage deduplication (SHA-256 + Jaccard/bigram), confidence- and recency-decayed BM25 recall, and soft-archive history.
- Pure-Rust YAML `SKILL.md` frontmatter linter (`skills scan --strict`), weighted-field BM25 skill ranker (`skills rank`), and allowlist-confined stdio MCP server (`agentmem mcp`).

#### `agentmux` — Multi-Agent Tmux Swarm Supervisor & MCP Server
- Pure-Rust tmux orchestration via `Command::new("tmux")` argument arrays (zero `sh -c`), strict input validation, agent launch presets (`--agents claude:2,codex:2,agy:1`), UTF-8-safe ANSI stripper and 5-state pane classifier (`Active`, `Idle`, `WaitingApproval`, `Error`, `Exited`), literal `send-keys -l` default, and read-only-by-default stdio MCP server (`--allow-send` / `--allow-spawn` opt-in).

#### `agentkit` — Unified Control-Room CLI
- `agentkit doctor`, ephemeral zero-side-effect `agentkit demo`, box-drawing project `agentkit status` dashboard, `agentkit install`/`uninstall`, 5-agent `agentkit mcp-config` (JSON & Codex TOML), and `bash`/`zsh`/`fish` shell completions.

#### Packaging, CI & Documentation
- Composite GitHub Action (`action.yml`) for `agentshield scan --format sarif`.
- Cross-platform GitHub Actions CI & release workflow (`.github/workflows/ci.yml`) building all 8 binaries for macOS (`aarch64`, `x86_64`) and Linux (`x86_64`, `aarch64`).
- Homebrew formula (`Formula/agentkit.rb`) and Bash 3.2-compatible local installer (`scripts/install-local.sh`).
- Public documentation suite (`docs/ARCHITECTURE.md`, `docs/HOOK-PROTOCOLS.md`, `docs/COMPARISON.md`, `docs/BENCHMARKS.md`, and zero-dependency static site `docs/index.html`).

[1.0.0]: https://github.com/emcee777/agentkit/releases/tag/v1.0.0
