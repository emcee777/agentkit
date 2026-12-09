# `agentmeter`

Pure-Rust, zero-unsafe (`#![forbid(unsafe_code)]`) multi-provider AI coding agent usage telemetry, real-time spend circuit-breaker hook, and safe auth/settings profile switcher.

## Features

- **Multi-Provider Usage Telemetry (`report`)**: Scans local session JSONL/JSON logs across Claude Code (`message.usage`), Codex CLI (`token_count` / `usage`), Gemini CLI & Antigravity (`usageMetadata` / `tokens`), Cursor, Copilot, and generic `{usage: {...}}` logs. Aggregates by `provider`, `model`, `day`, `project`, or `session` with NaN-safe cache hit ratios and exact USD spend calculations.
- **Model Pricing Engine (`pricing`)**: Built-in USD per-1M-token pricing table (input, output, cache read, cache write) for Claude (Opus/Sonnet/Haiku), OpenAI/Codex (GPT-5/o3/o4-mini/codex), Gemini (2.0/2.5/3/4 Pro & Flash), and Grok, with boundary-aware normalization, safe fallback (`pricing_estimated: true`), and optional `~/.config/agentmeter/pricing.toml` overrides.
- **Spend Circuit-Breaker Hook (`guard`)**: PreToolUse / BeforeTool hook reading agent JSON from stdin, auto-detecting Claude Code, Codex CLI (strict 3-field `hookSpecificOutput`), Antigravity CLI (strict camelCase `decision`/`reason`), Gemini CLI, Cursor, and Copilot. Warns at `--warn-pct` and blocks execution when `--daily-cap` or `--session-cap` is reached.
- **Safe Multi-Profile Switcher (`profile`)**: Snapshots and restores allowlisted auth/settings files for `claude`, `codex`, and `gemini` under `~/.config/agentmeter/profiles/<provider>/<name>/` using atomic writes and `0600` owner-only permissions. Never prints raw API keys, OAuth tokens, or credential contents — only profile names, 8-character SHA-256 fingerprints, file counts, and active status.
- **Diagnostics (`doctor`)**: Audits telemetry roots, `pricing.toml` validity, and `0600` profile store permissions.

## Usage

### Usage Reports

```bash
# Last 7 days grouped by provider (default)
agentmeter report

# Last 30 days grouped by model as JSON
agentmeter report --days 30 --by model --json

# All-time usage grouped by day or project from a custom directory
agentmeter report --days 0 --by day --root /path/to/session-logs
agentmeter report --days 7 --by project
```

### Spend Circuit-Breaker Hook

```bash
# Block tool calls at $25/day or $5/session, warning at 80%
agentmeter guard --daily-cap 25 --session-cap 5 --warn-pct 80
```

Wire into any supported agent's PreToolUse / BeforeTool hook command; `agentmeter guard` auto-detects the caller's wire schema from stdin JSON and responds in its native format.

### Safe Multi-Profile Switcher

```bash
# Save current Claude credentials/settings as "work"
agentmeter profile save --provider claude --name work

# List saved profiles (metadata & SHA-256 fingerprints only)
agentmeter profile list --provider claude

# Switch atomically to "work" with 0600 permissions
agentmeter profile use --provider claude --name work

# Check live fingerprint status & drift detection
agentmeter profile status

# Delete a saved snapshot (leaves live files untouched)
agentmeter profile delete --provider claude --name old-profile
```

### Model Pricing & Overrides

```bash
# Display the full active pricing table
agentmeter pricing

# Resolve a specific model identifier as JSON
agentmeter pricing --model claude-opus-4-6 --json
```

Optional `~/.config/agentmeter/pricing.toml`:

```toml
[default_fallback]
input_per_m = 3.0
output_per_m = 15.0
cache_read_per_m = 0.30
cache_write_per_m = 3.75

[models."my-custom-model"]
provider = "custom"
input_per_m = 1.50
output_per_m = 6.00
cache_read_per_m = 0.15
cache_write_per_m = 1.50
```

### Doctor

```bash
agentmeter doctor
agentmeter doctor --json
```

## Security Properties

- `#![forbid(unsafe_code)]` across library, binary, and integration tests.
- Zero network calls; 100% local offline operation.
- Refuses symlinks, FIFOs, and non-regular files when reading logs or switching profiles.
- Enforces strict profile name validation (`[A-Za-z0-9_-]{1,64}`) and fixed per-provider file allowlists.
- Atomic writes + `0600` owner-only permissions on all profile snapshots, manifests, active pointers, and restored live credential files.
