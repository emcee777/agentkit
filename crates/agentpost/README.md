# agentpost

Pure-Rust, `#![forbid(unsafe_code)]`, local-first multi-agent messaging, threaded conversations, and component-boundary TTL advisory file leases — delivered as both a **stdio JSON-RPC 2.0 MCP server** and a **standalone CLI**.

## Features

- **Zero unsafe code, zero network calls, zero async runtime bloat**: synchronous atomic filesystem storage built on `agentkit-core`.
- **Atomic Local Store** (`.agentpost/` by default, configurable via `--store <dir>`):
  - `agents.json` — registered agents (`name`, `role`, `model`, `cwd`, `registered_at`, `last_seen`)
  - `messages.jsonl` — threaded JSONL message log (`id`, `thread_id`, `from`, `to`, `subject`, `body`, `importance`, `created_at`, `acked_by`), persisted via atomic rename on both send and acknowledgment so concurrent unlocked readers never see partial lines
  - `leases.json` — active advisory file/directory leases (`id`, `owner`, `path`, `exclusive`, `reason`, `created_at`, `expires_at`)
  - Cross-process lockfile synchronization (`O_CREAT | O_EXCL` via `OpenOptions::create_new`) with unique ownership-token verification on `Drop`, atomic-rename stale recovery, and future-mtime clock-skew protection.
- **Component-Boundary Advisory Lease Engine**:
  - Canonicalizes relative and lexical paths (`./src/lib.rs` -> `src/lib.rs`, strips trailing `/`, normalizes internal `..`, rejects empty paths and `..` escapes above root).
  - Strictly checks overlap on **path-component boundaries**: `src` overlaps `src/lib.rs` and `src/a` overlaps `src/a/b.rs`, while `src` and `src2` never falsely collide.
  - Automatically prunes expired leases (`expires_at <= now`) before conflict checking.
  - Supports exclusive write leases and coexisting shared read leases (`--shared` / `exclusive: false`).
  - All-or-nothing batch reservation and clean same-owner TTL renewal.
  - Returns structured `LeaseConflict { requested_path, conflicting_lease }` diagnostics.

## CLI Usage

Global option: `--store <dir>` (defaults to `.agentpost`).

```bash
# Register agents
agentpost register --name alice --role coder --model claude-sonnet
agentpost register --name bob --role reviewer --model gpt-5
agentpost who --json

# Threaded messaging & acknowledgments
agentpost send --from alice --to bob --subject "API review" --body "Ready in src/leases.rs" --importance high
agentpost inbox --agent bob --unread --json
agentpost thread <thread_id>
agentpost ack --agent bob --id <msg_id>

# Advisory file/directory leases
agentpost reserve --agent alice --paths ./src/ --ttl 600 --reason "refactoring"
agentpost reserve --agent bob --paths src/lib.rs --json          # exits 2 with structured conflict JSON
agentpost reserve --agent bob --paths src2/lib.rs --ttl 600      # succeeds (no component overlap)
agentpost reserve --agent reader1 --paths docs/api.md --shared   # shared read lease
agentpost leases --json
agentpost release --agent alice --paths src
agentpost release --agent bob --all
agentpost gc

# Store diagnostics
agentpost doctor --json

# Run stdio JSON-RPC 2.0 MCP server
agentpost mcp --store .agentpost
```

## MCP Tools (`agentpost mcp`)

Exposes 8 tools over line-delimited JSON-RPC 2.0 stdio:

| Tool | Description |
| --- | --- |
| `register_agent` | Register or update an agent (`name`, optional `role`, `model`, `cwd`). |
| `list_agents` | List all registered agents and metadata. |
| `send_message` | Send a threaded message (`from`, `to` or `"*"`, `subject`, `body`, optional `thread_id`, `importance`). |
| `check_inbox` | Query an agent's inbox (`agent`, optional `unread`, `thread_id`, `limit`). |
| `ack_message` | Acknowledge a message by ID (`agent`, `id`). |
| `reserve_paths` | Acquire TTL advisory leases (`agent`, `paths`, optional `ttl_secs`, `exclusive`, `reason`). Returns structured `conflicts` on collision. |
| `release_paths` | Release leases held by an agent (`agent`, optional `paths`, `all`). |
| `list_leases` | List active non-expired leases (optional `agent` filter). |

## Verification

```bash
cargo test -p agentpost --offline
cargo clippy -p agentpost --all-targets --offline -- -D warnings
```
