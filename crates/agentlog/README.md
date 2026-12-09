# `agentlog`

Unified cross-agent session search and lossless cross-provider session resume in a single pure-Rust CLI binary.

`agentlog` replaces separate session search and session handoff tools with one auditable, dependency-lean, `#![forbid(unsafe_code)]` implementation powered by `agentkit-core`.

## Supported Session Formats

`agentlog` automatically discovers local session logs across standard provider directories (or any custom `--root <dir>`) and detects formats from both structure and path:

- **Claude Code JSONL** (`~/.claude/projects/`): `user`/`assistant`/`summary` events, string and structured content blocks (`text`, `tool_use`, `tool_result`).
- **Codex CLI JSONL** (`~/.codex/sessions/`): `session_meta`, `response_item` (`message`, `function_call`, `function_call_output`), `event_msg`, and `{role, content}` / `{payload: {role, content}}` lines.
- **Antigravity CLI JSONL** (`~/.gemini/antigravity-cli/brain/`): `user_message`, `model_response`, `tool_call`, and `role`/`author` records.
- **Gemini CLI JSON** (`~/.gemini/tmp/`): `{sessionId, messages}` and `{chats}` session documents.
- **Cursor JSON / JSONL** (`~/.cursor/chats/`): `{id, messages: [{role, text/content}]}`.
- **Copilot JSON / JSONL** (`~/.copilot/sessions/`): generic structured transcript records.

## Security & Resilience Guarantees

- **`#![forbid(unsafe_code)]`** in both library and binary crates.
- **Zero C FFI and zero network calls** — 100% local, offline, pure-Rust Okapi BM25 indexing.
- **No symlink traversal**: symlinks (files and directories) are never followed during discovery, parsing, or `--out` writes.
- **Bounded file reads**: every session file is capped at 16 MiB via `agentkit_core::fs::read_regular_bounded`.
- **Malformed-line resilience**: corrupted or truncated JSONL lines and non-UTF-8 files are gracefully skipped and tallied in `stats` / `doctor` without crashing.
- **Atomic writes**: `resume --out <path>` writes via a same-directory temp file + rename.

## CLI Usage

```bash
# Search across all providers with Okapi BM25 ranking
agentlog search "postgres migration deadlock" --limit 20
agentlog search "raft checksum" --provider claude --json

# List sessions sorted by most recent update
agentlog list --limit 25
agentlog list --provider codex --json

# Inspect a session (exact ID or unique prefix)
agentlog show claude-raft-001
agentlog show claude-raft --json

# Convert any session to a portable handoff or another provider's native format
agentlog resume claude-raft-001 --to markdown --max-turns 40
agentlog resume claude-raft-001 --to codex --out /tmp/resumed-codex.jsonl
agentlog resume claude-raft-001 --to antigravity --out /tmp/resumed-agy.jsonl
agentlog resume claude-raft-001 --to gemini --out /tmp/resumed-gemini.json
agentlog resume claude-raft-001 --to claude --out /tmp/resumed-claude.jsonl
agentlog resume claude-raft-001 --to json --out /tmp/resumed-canonical.json

# Aggregate statistics and health diagnostics
agentlog stats
agentlog stats --json
agentlog doctor
agentlog doctor --root /path/to/sessions --json
```

All subcommands accept `--root <dir>` to scan an explicit directory (or single session file) instead of default home-directory provider paths.

## Architecture

- [`src/parser.rs`](src/parser.rs): Safe recursive discovery, structural + path auto-detection, provider parsers, and canonical IR (`NormalizedSession`, `Turn`).
- [`src/resume.rs`](src/resume.rs): Lossless cross-provider transcript rendering (`markdown`, `claude`, `codex`, `antigravity`, `gemini`, `json`) and atomic output writer.
- [`src/lib.rs`](src/lib.rs): BM25 full-text search integration, corpus statistics, and diagnostic health checks.
- [`src/main.rs`](src/main.rs): `clap` CLI entrypoint supporting both human-readable and `--json` output.
