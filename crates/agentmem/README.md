# agentmem

Pure-Rust, zero-`unsafe` local-first procedural memory store, stdio JSON-RPC 2.0 MCP server, and cross-agent `SKILL.md` auditor, linter, and context-aware relevance ranker.

## Highlights

- **Zero unsafe code (`#![forbid(unsafe_code)]`), zero C FFI, zero network calls.**
- **Local-first JSONL procedural memory** stored atomically at `.agentmem/memories.jsonl` (configurable via `--store` or `AGENTMEM_STORE`) with an ownership-verified `.lock` guard (`create_new(true)` + atomic stale-rename recovery + verified unlock) serializing concurrent mutations.
- **Two-stage deduplication:** rejects exact normalized SHA-256 fingerprint matches and same-kind fuzzy duplicates requiring both Jaccard token similarity `>= 0.78` and ordered token-bigram similarity `>= 0.70`, returning the existing memory ID unless `--force` is passed.
- **Ranked recall:** combines Okapi BM25 relevance × confidence weight × recency half-life decay:
  ```text
  score = bm25_score * (0.5 + 0.5 * confidence) * 0.5_f64.powf(age_days / half_life_days)
  ```
  Future timestamps saturate cleanly (`age_secs = now.saturating_sub(created_at)`), so recency never produces `NaN` or values `> 1.0`.
- **Soft-archive only:** `archive <id>` marks entries `archived: true` without deleting audit history.
- **Cross-agent `SKILL.md` auditor & linter:** recursively discovers `SKILL.md` and `skill.md` across `.agents/skills`, `.claude/skills`, `.codex/skills`, or explicit `--dir` roots (bounded depth, symlinks ignored) with a pure-Rust YAML frontmatter parser.
- **Context-aware skill ranker:** weighted-field BM25 (`3x` name, `2x` triggers, `1x` description, `1x` body) so agents load only the most relevant skills for the current task.
- **Stdio JSON-RPC 2.0 MCP server:** exposes `remember`, `recall`, `archive_memory`, and `rank_skills` over stdin/stdout with zero async runtime overhead and strict allowlist confinement for `rank_skills` directory arguments.

## CLI Usage

### Procedural Memory

```bash
# Store a memory (kind: learning | decision | pitfall | pattern)
agentmem remember "Always run cargo clippy --all-targets -- -D warnings before merging" \
  --kind pitfall \
  --tags rust,ci \
  --confidence 0.92 \
  --evidence "caught dead code in integration tests" \
  --source "ci-review"

# Bypass duplicate detection if intentional
agentmem remember "..." --force

# Recall relevant memories
agentmem recall "cargo clippy warnings" --kind pitfall --tag rust --limit 5 --json

# Soft-archive a memory (never hard-deletes)
agentmem archive mem-0123456789ab

# Store statistics and exports
agentmem stats --json
agentmem export --format markdown
agentmem export --format json --include-archived
```

### Cross-Agent `SKILL.md` Auditor & Ranker

```bash
# Audit workspace skills (.agents/skills, .claude/skills, .codex/skills)
agentmem skills scan --json

# Audit explicit directories and fail CI (exit 2) on lint errors
agentmem skills scan --dir ./skills --strict

# Rank top skills for a task context
agentmem skills rank "Plan a zero-downtime PostgreSQL schema migration" --dir ./skills --limit 3 --json
```

Lint checks performed on every discovered skill:
- `missing_frontmatter` / `unterminated_frontmatter` / `malformed_frontmatter` (error)
- `missing_name` / `missing_description` (error)
- `description_budget_exceeded` (warning, default > 300 chars)
- `duplicate_skill_name` across directories (error)
- `missing_body` (error)
- `broken_relative_link` for relative Markdown links outside code blocks/inline code (error)

### MCP Server & Diagnostics

```bash
# Run line-delimited JSON-RPC 2.0 MCP server on stdio
agentmem mcp --store .agentmem/memories.jsonl --skills-dir .agents/skills

# Health check for memory store and workspace skills
agentmem doctor --json
```

## Exit Codes

| Code | Meaning |
|------|---------|
| `0`  | Success |
| `1`  | Operational or input validation error |
| `2`  | Refused duplicate on `remember` (without `--force`), lint errors on `skills scan --strict`, or unhealthy `doctor` check |
