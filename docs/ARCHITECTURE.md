# AgentKit Architecture

AgentKit is a cohesive suite of **8 standalone, pure-Rust CLI binaries** built on a single shared core crate (`agentkit-core`) inside a 9-crate Cargo workspace. Every crate enforces `#![forbid(unsafe_code)]`, links **zero C FFI libraries**, operates **100% locally offline**, and is dual-licensed under **MIT OR Apache-2.0**.

---

## 1. Design Principles

1. **Compiler architecture over fragile regexes:** Security-critical shell analysis (`agentshield`) uses a bounded linear-time $O(n)$ recursive-descent POSIX/Bash AST parser and dataflow normalizer rather than backtracking regexes or vendored C tree-sitter grammars.
2. **Small, sharp, composable binaries:** Each binary owns a crisp operational domain (safety firewall, transcript search/resume, spend guard & profiles, multi-agent mail/leases, task DAG, procedural memory & skills, tmux swarm orchestration, and unified control room) while sharing vetted security primitives from `agentkit-core`.
3. **Minimal, auditable dependency graph:** The entire 9-crate workspace depends on only **7 direct external crates** (`base64`, `clap`, `regex`, `serde`, `serde_json`, `sha2`, `toml`) — zero async runtimes (`tokio`), zero SQLite C bindings, zero OpenSSL, zero backtracking regex engines (`fancy-regex`).
4. **Fail-closed security invariants:** Malformed policy files, exceeded parser bounds, corrupted JSON hook payloads, symlinks/FIFOs in policy or profile paths, and non-TTY approval attempts all fail closed by default.
5. **Cross-agent parity by default:** Hook-facing and transcript-facing tools natively support **Claude Code**, **Codex CLI**, **Antigravity CLI**, **Gemini CLI**, **Cursor**, and **GitHub Copilot CLI**.

---

## 2. Workspace Crate Topology

```mermaid
flowchart TD
    CORE["agentkit-core (lib)<br/>fs, mcp, bm25, agents, time_hash"]

    SHIELD["agentshield (bin + lib)<br/>O(n) AST Safety Firewall"]
    LOG["agentlog (bin + lib)<br/>Cross-Agent Search & Resume"]
    METER["agentmeter (bin + lib)<br/>Telemetry, Guard & Profiles"]
    POST["agentpost (bin + lib)<br/>Mailbox, Leases & MCP"]
    GRAPH["agentgraph (bin + lib)<br/>Task DAG, CPM & PageRank"]
    MEM["agentmem (bin + lib)<br/>Memory MCP & SKILL.md Auditor"]
    MUX["agentmux (bin + lib)<br/>Tmux Swarm Supervisor & MCP"]
    KIT["agentkit (bin + lib)<br/>Control Room, Demo & Config Gen"]

    CORE --> SHIELD
    CORE --> LOG
    CORE --> METER
    CORE --> POST
    CORE --> GRAPH
    CORE --> MEM
    CORE --> MUX
    CORE --> KIT

    SHIELD --> KIT
    GRAPH --> KIT
    POST --> KIT
    MEM --> KIT
```

### Crate Responsibilities

| Crate | Type | Role | Key Subsystems |
|---|---|---|---|
| `agentkit-core` | Library | Shared `#![forbid(unsafe_code)]` foundation | Atomic `0600` writes, bounded regular-file reads, lexical path normalization, Okapi BM25, stdio JSON-RPC 2.0 MCP runtime, agent directory/env registry |
| `agentshield` | Bin + Lib | PreToolUse / BeforeTool AST safety firewall & CI scanner | Bounded $O(n)$ shell parser, dataflow normalizer (`VirtualCwd`, `mktemp`), 11 semantic packs, monotonic policy loader, TTY/dual-custody approvals, SARIF 2.1.0 scanner |
| `agentlog` | Bin + Lib | Cross-agent transcript search & lossless session converter | Multi-provider JSONL/JSON parsers, Okapi BM25 search, lossless `resume --to markdown\|claude\|codex\|antigravity\|gemini\|json` |
| `agentmeter` | Bin + Lib | Local usage telemetry, spend circuit-breaker & profile switcher | Token/cache/USD ledger, 6-agent `guard` hook, atomic `0600` credential/settings profile snapshots |
| `agentpost` | Bin + Lib | Multi-agent mailbox & advisory file leases | Ownership-locked local JSON/JSONL store, component-boundary TTL leases, 8-tool stdio MCP server |
| `agentgraph` | Bin + Lib | Git-friendly task dependency DAG & triage engine | Sorted `.agentgraph/tasks.jsonl`, cycle rejection, Kahn topo sort, Critical Path Method (CPM), PageRank centrality, Mermaid/DOT/ASCII renderers |
| `agentmem` | Bin + Lib | Procedural memory store & `SKILL.md` auditor | Two-stage deduplication (SHA-256 + Jaccard/bigram), recency-decayed BM25 recall, pure-Rust YAML frontmatter linter, allowlist-confined MCP server |
| `agentmux` | Bin + Lib | Multi-agent tmux swarm launcher & supervisor | Trait-abstracted `Command::new("tmux")` runner (zero `sh -c`), ANSI-safe pane state classifier, least-privilege stdio MCP server |
| `agentkit` | Bin + Lib | Unified control-room CLI | `doctor`, zero-side-effect `demo`, project `status` dashboard, `install`/`uninstall`, `mcp-config` generator, shell `completions` |

### Release Build Profile

The workspace `[profile.release]` compiles compact, self-contained native binaries with:

- `opt-level = 3`
- `lto = "thin"`
- `codegen-units = 1`
- `strip = "symbols"`
- `panic = "abort"`

---

## 3. AgentShield Evaluation Pipeline

Every `PreToolUse` / `BeforeTool` hook call flows through a strictly bounded, deterministic pipeline:

```mermaid
flowchart LR
    STDIN["Hook Stdin JSON<br/>(<= 2 MiB cap)"] --> PROTO["Protocol Auto-Detector<br/>(6 Agents + Generic)"]
    PROTO --> ROUTE{"Tool Action"}

    ROUTE -- "File Write / Edit" --> TGUARD["Pack 10: tool_guard<br/>Protected Paths & Live Secrets"]
    ROUTE -- "Shell Command" --> PARSE["Bounded O(n) Shell Parser<br/>(1 MiB, depth 16, 2048 cmds)"]

    PARSE --> NORM["Dataflow Normalizer<br/>Word Decode, Wrappers,<br/>VirtualCwd, mktemp Proofs"]
    NORM --> QUEUE["Bounded Recursion Queue<br/>bash -c, eval, base64 | sh,<br/>heredocs, inline scripts"]
    QUEUE --> PARSE

    NORM --> PACKS["11 Semantic Packs<br/>+ Custom Policy Rules"]
    PACKS --> FILTER["Policy Filter<br/>Monotonic .agentshield.toml<br/>Per-Finding Allowlist"]
    TGUARD --> FILTER

    FILTER --> INDET{"Indeterminate or<br/>Policy Error?"}
    INDET -- "Yes (fail-closed)" --> DENY["Deny / Ask"]
    INDET -- "No" --> VERDICT["Sort Findings<br/>(Decision DESC, Severity DESC)"]

    VERDICT --> APPROVE{"Single-Use Human<br/>Approval Grant?"}
    APPROVE -- "Consumed (TTY / --peer)" --> ALLOW["Allow + Audit Note"]
    APPROVE -- "None" --> EMIT["Protocol Formatter<br/>+ Audit JSONL"]
    DENY --> EMIT
    ALLOW --> EMIT
```

### Stage 1: Bounded $O(n)$ Shell Parser (`shell/parser.rs`)

The parser advances a monotonic byte cursor with **zero backtracking** and hard resource caps (`Limits`):

| Limit | Default | Purpose |
|---|---|---|
| Hook stdin read cap | `2 MiB` | Prevents unbounded memory growth from oversized tool envelopes |
| `max_input_bytes` | `1 MiB` | Caps raw shell command evaluation time strictly to $O(n)$ |
| `max_recursion_depth` | `16` | Bounds nested subshells, `bash -c`, `eval`, heredocs, and base64 pipes |
| `max_commands` | `2,048` | Prevents command-fanout CPU exhaustion |
| `max_heredoc_bytes` | `256 KiB` | Bounds heredoc body scanning while preventing quote/backtick leakage |
| `max_config_bytes` | `512 KiB` | Bounds TOML policy and approval store reads |

If any bound is exceeded or nested `$(` / `$((` / `` ` `` syntax is unterminated, the parser unwinds in $O(1)$ stack frames, marks `indeterminate = true`, and fails closed (`runtime.indeterminate-analysis`) rather than hanging until the agent's hook timeout fails open.

### Stage 2: Word Decoding & Dataflow Normalization (`shell/normalizer.rs`)

Before any semantic analyzer inspects a command, the normalizer produces canonical `NormalizedCommand` records:

- **Canonical shell word decoding:** Resolves single quotes, double quotes, backslashes, quote-splitting (`r''m`, `\r\m`), and full ANSI-C quoting (`$'\x72\x6d'`, `$'\162\155'`, `$'\u0072\u006d'`) into canonical `argv`.
- **Wrapper unwrapping:** Peels arbitrary chains of `sudo`, `env`, `command`, `builtin`, `exec`, `nohup`, `nice`, `ionice`, `timeout`, `time`, and path-qualified executables (`/bin/rm`, `/usr/bin/env`) while recording the wrapper chain in `TracedCommand.wrappers`.
- **Sound `VirtualCwd` propagation:** Tracks `cd` directory transitions strictly across conditional `&&` chains. Unconditional separators (`;`, `\n`), `||`, `&`, subshells, and dynamic/unresolvable `cd` targets reset `VirtualCwd` so `cd /tmp/nonexistent; rm -rf .` never falsely assumes `cd` succeeded.
- **AST-verified `mktemp` proofs:** Marks a shell variable as a proven safe temporary directory only when assigned directly from `mktemp -d` with no redirections, command lists, or secondary expansions in path tails (`D=$(mktemp -d) && rm -rf "$D"`). Proofs propagate uniformly to `rm` and `find -delete`.
- **Literal variable resolution & recursive extraction:** Resolves statically known literal variable assignments (`CMD=rm; $CMD -rf /`) and queues embedded shell snippets from `bash -c`, `sh -c`, `eval`, `ssh`, unquoted heredoc substitutions, `base64 -d | sh` pipelines, and literal shell invocations inside inline `python`, `node`, `ruby`, `perl`, and `powershell` scripts.

### Stage 3: The 11 Built-In Semantic Packs (`analyzers/`)

All 11 semantic packs are enabled by default and individually toggleable in trusted user policy (`~/.config/agentshield/policy.toml`):

| # | Pack | Scope & Examples |
|---|---|---|
| 1 | `core.filesystem` | Flag-aware `rm` & `find -delete`/`-exec` (using `VirtualCwd` + `mktemp` proofs), `dd of=/dev/...`, `mkfs*`/`fdisk`, `chmod -R 777`/`000`, `chown -R /`, destructive redirects, macOS `plutil` in-place mutation |
| 2 | `core.git` | Global-flag-aware (`-C`, `-c`, `--git-dir`) `reset --hard`/`--merge`, `push --force`/`-f`/`+refspec`/`--mirror`, `clean -f`/`-x` (allows `-n`), `checkout -- .`, `restore` (allows `--staged`), `branch -D`, `stash drop`/`clear`, `reflog expire`, `gc --prune=now`, `filter-branch`/`filter-repo` |
| 3 | `database` | Comment- and string-literal-aware SQL inspection across `psql`, `mysql`, `sqlite3`, `duckdb`, `clickhouse-client` (`DROP`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`), `dropdb`, `redis-cli FLUSHALL`/`FLUSHDB`, `mongosh dropDatabase()` |
| 4 | `containers` | `docker`/`podman`/`nerdctl` `system prune`, `volume rm`/`prune`, `compose down -v`, mass container force-remove, and sensitive host bind mounts (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `/var/run/docker.sock`, `/:/host`) |
| 5 | `kubernetes` | `kubectl`/`oc` `delete namespace`/`all`/`pv`/`pvc`/`crd`/`node`, `--all`/`-A`, `drain --force`, `helm uninstall` (allows `--dry-run`) |
| 6 | `cloud_iac` | `terraform`/`tofu destroy`, `apply -auto-approve`, `state rm`, `pulumi destroy`, destructive `aws`, `gcloud`, `gsutil`, `az`, `flyctl`, `heroku`, `wrangler`, `vercel`, `supabase` commands |
| 7 | `network_secrets` | Pipe-to-shell (`curl`/`wget ... \| sh`, `bash <(curl ...)`), piped credential exfiltration, and client-bundle live secret exposure (`NEXT_PUBLIC_*`, `VITE_*`) |
| 8 | `system` | `shutdown`/`reboot`/`halt`, `kill -9 -1`/`1`, critical daemon `pkill`/`killall`, `tmux kill-server`, `launchctl`/`systemctl` destructive stops, firewall flushes (`iptables -F`, `ufw disable`), structural AST fork bombs and unbounded busy-loops |
| 9 | `self_protect` | Anti-tamper rules protecting `~/.config/agentshield`, `agentshield` binaries, agent hook configuration files, and blocking agents from invoking `agentshield uninstall` or `agentshield approve` |
| 10 | `tool_guard` | Direct `Write`/`Edit`/`MultiEdit` tool guard blocking overwrites of hook configs and critical dotfiles and detecting hardcoded private keys and live API tokens (`sk-ant-...`, `sk_live_...`, `AKIA...`, `ghp_...`, PEM keys) |
| 11 | `exfil_supply_chain` | Credential file exfiltration (`curl -d @.env`, `-F`, `-T`, `wget --post-file`), reverse shells (`/dev/tcp`, `nc -e`, `socat`, language one-liners), irreversible package/repo publishing & deletion (`npm publish`, `cargo publish`, `twine upload`, `gh repo/secret/release delete`), and disk/keychain destruction (`diskutil erase*`, `shred`, `wipefs`, `srm`, `crontab -r`, `security dump-keychain`, sensitive `truncate -s 0`) |

### Stage 4: Layered Monotonic Policy & Human-Only Approvals

1. **Trusted user policy** (`~/.config/agentshield/policy.toml` or `AGENTSHIELD_CONFIG`) holds full operator authority: packs, presets, allowlists, custom rules, protected paths, and enforcement mode.
2. **Untrusted project policy** (`.agentshield.toml`, auto-discovered up to the git root) is **strictly monotonic (strengthen-only)**. It may add packs, protected paths, and `deny`/`ask`/`warn` rules or set `fail_closed = true`. Weakening directives (`packs.disabled`, `disabled_rules`, `allowlist`, `mode = "audit"`, `fail_closed = false`, `action = "allow"`) are ignored and logged in `policy_notes`.
3. **Per-finding allowlist scoping:** `prefix` and `regex` allowlist entries match only the specific `matched_command` that produced a finding — never the entire outer compound command. An allowlist for `git branch -D` cannot accidentally suppress `&& rm -rf /`.
4. **Human-only single-use approvals (`approval.rs`):**
   - No `--yes` or non-interactive bypass flag exists.
   - `agentshield approve <code>` verifies both `stdin().is_terminal()` and `stderr().is_terminal()`, rejects execution whenever agent/CI environment markers (`CLAUDECODE`, `CODEX_THREAD_ID`, `GEMINI_CLI`, `ANTIGRAVITY_CLI`, `CURSOR_AGENT`, `COPILOT_AGENT`, `CI`, etc.) are set, and requires typing the exact 6-character confirmation code.
   - Grants are bound by SHA-256 to `(command_sha256, normalized_cwd, rule_id)`, expire after a bounded TTL (default 300s, max 3600s), and are atomically consumed on first execution.
   - Optional two-person dual-custody mode (`--peer <reviewer>`) requires two distinct human reviewers before unlocking the grant.

---

## 4. `agentkit-core` Invariants

Every tool in AgentKit inherits its filesystem, concurrency, search, and MCP guarantees from [`crates/agentkit-core`](../crates/agentkit-core):

### Filesystem & Secret Safety (`fs.rs`)

- **`write_atomic_mode(path, bytes, Some(0o600))`:** Creates a unique same-directory temp file using `OpenOptions::create_new(true)` (`O_CREAT | O_EXCL`) with Unix mode `0o600` passed at `open()` time via `OpenOptionsExt::mode`, flushes with `sync_all()`, and atomically replaces the destination via `fs::rename()`. Sensitive files (credentials, approval stores, auth profiles) **never exist transiently with `0644` permissions**.
- **`read_regular_bounded(path, max_bytes)`:** Inspects `fs::symlink_metadata()` first to reject symlinks, FIFOs, sockets, directories, and device nodes, validates metadata size, and reads through `File::take(max_bytes + 1)` to protect against TOCTOU file growth or infinite pipes.
- **`normalize_lexical_path(path)`:** Normalizes `.` and `..` purely lexically without touching the filesystem while preserving leading `..` components on relative paths (`../../etc/passwd` never silently collapses to `etc/passwd`).

### Cross-Process Lockfile Discipline

Stateful local stores (`agentshield` approvals, `agentpost` store, `agentgraph` store, `agentmem` store) synchronize concurrent processes without external databases or `unsafe` `flock` FFI:

1. Lock acquisition uses atomic `O_CREAT | O_EXCL` (`OpenOptions::create_new(true)`).
2. The lockfile records a unique ownership token (`pid:nanos` / sequence counter).
3. On `Drop`, the holder reads the lockfile and removes it **only if the stored token matches its own**, preventing accidental release of another process's lock after contention.
4. Stale locks (older than the stale threshold or exhibiting >60s future-mtime clock skew) are reclaimed atomically via `fs::rename()` to a PID-scoped claim path before unlinking — never via racy `remove_file()` directly on the live lock path.

### Synchronous Stdio MCP Runtime (`mcp.rs`)

`agentpost mcp`, `agentmem mcp`, and `agentmux mcp` share a single 223-line line-delimited JSON-RPC 2.0 MCP server (`protocolVersion: "2024-11-05"`):

- Zero async runtime overhead (`tokio` is never pulled in), keeping binary sizes near ~1–2 MB.
- Enforces a **4 MiB per-line frame cap** (`MAX_JSONRPC_LINE_BYTES`); oversized frames are drained without buffering and rejected with JSON-RPC `-32600 Invalid Request`.
- Strict validation of `jsonrpc: "2.0"`, method presence, `tools/call` `name` and object `arguments`, and clean notification handling (no response emitted when `id` is absent or method starts with `notifications/`).
- Tool-specific least-privilege guards: `agentmem mcp` confines `rank_skills` directories to configured canonicalized allowlists; `agentmux mcp` exposes read-only tools (`mux_list`, `mux_status`, `mux_capture`) by default and requires explicit `--allow-send` / `--allow-spawn` CLI opt-in flags to unlock mutating tmux actions.

### Agent Discovery & Telemetry Attribution (`agents.rs`)

- **Path precedence:** Antigravity CLI stores session data under `~/.gemini/antigravity-cli/brain/`, so `agentlog` and `agentmeter` always match `antigravity`/`agy` **before** falling back to `.gemini` (Gemini CLI).
- **Accurate cache billing:** Gemini `usageMetadata.promptTokenCount` already includes `cachedContentTokenCount`; `agentmeter` subtracts cached tokens via saturating arithmetic before pricing non-cached input tokens.

---

## 5. Threat Model

### In-Scope Threats (Mitigated)

| Threat | Mitigation |
|---|---|
| Hallucinated or accidental catastrophic commands in YOLO mode (`rm -rf /`, `git reset --hard`, `DROP TABLE`, `terraform destroy`) | Deterministic 11-pack AST evaluation returning actionable safer alternatives |
| Obfuscated command bypasses (ANSI-C hex/octal escapes, quote splitting, wrapper chains, base64 pipes, `eval`, inline Python/Node shell calls) | Full word decoding, wrapper peeling, and bounded recursive extraction before rule evaluation |
| Parser DoS causing hook timeout -> fail-open bypass | Monotonic linear-time $O(n)$ parser, zero backtracking regexes, hard size/depth/command caps, fail-closed `indeterminate` verdict |
| Malicious repository weakening host policy via `.agentshield.toml` or symlinks/FIFOs | Strictly monotonic project policy merge + `symlink_metadata()` regular-file checks |
| Prompt-injected agent self-approving blocked commands or tampering with hook configs | Human-only interactive TTY check + agent env rejection + no `--yes` flag + `self_protect` & `tool_guard` packs |
| Secret leakage via shell exfiltration, direct `Write`/`Edit`, or profile management | Pack 11 exfiltration rules, `tool_guard` live secret scanners, `agentmeter` `0600` creation mode and zero raw-secret stdout |
| Command/flag injection in multi-agent tmux orchestration | `agentmux` uses `Command::new("tmux")` argument arrays only (zero `sh -c`), strict session/pane regex validation, `--` option termination, and literal `send-keys -l` by default |

### Out-of-Scope / Honest Non-Goals

AgentKit is a **user-space pre-execution safety layer and local developer suite**, not an OS kernel security boundary:

- It does **not** replace OS containers, VMs, seccomp/AppArmor/Seatbelt sandboxes, or least-privilege IAM roles.
- An adversary who already holds unrestricted shell execution outside the agent's hook harness (or can compile and execute arbitrary native binaries) bypasses PreToolUse hooks by definition.
- Defense in depth pairs AgentKit with least-privilege cloud credentials, containerized execution for untrusted code, and verified backups.
