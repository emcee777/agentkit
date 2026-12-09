# `agentgraph`

A pure-Rust, `#![forbid(unsafe_code)]`, zero-network, git-friendly local task dependency DAG and triage CLI.

`agentgraph` stores tasks in deterministic, ID-sorted JSONL (`.agentgraph/tasks.jsonl`) for minimal git diffs, and runs real graph algorithms locally to identify bottlenecks, critical paths, and the single highest-leverage next task.

## Features

- **Git-Friendly Deterministic JSONL Storage**: One compact JSON object per line sorted by `id`, with normalized `labels` and `depends_on`, written atomically.
- **Strict Acyclicity & Integrity Verification**: Rejects self-loops and transitive cycles when adding dependencies; `doctor` audits tampered JSONL files for duplicate IDs, orphan dependencies, cycles, and out-of-range fields.
- **Kahn's Topological Sort**: Execution-order sorting with deterministic `(priority ASC, id ASC)` tie-breaking.
- **Critical Path Method (CPM)**: Forward/backward pass over remaining non-`Done` tasks computing earliest/latest schedules, slack, exact critical-path task IDs, and total effort length.
- **Iterative PageRank Blocking Centrality**: Damped power iteration (`d = 0.85`, 30 iterations) flowing leverage upstream from blocked downstream tasks to their blockers, plus direct and transitive downstream unblock counts. Handles empty and disconnected graphs without `NaN`.
- **Ranked Ready Queue & Next Recommendation**: Surfaces actionable `Open` tasks (all dependencies `Done`) ranked by `(on_critical_path DESC, priority ASC, pagerank DESC, id ASC)` with a human-readable explanation of why #1 wins.
- **Visual Views & Exporters**: Crisp pure-ASCII Kanban board (`board`), ASCII dependency tree (`tree`) with status badges and `[*]` critical-path markers, and `export` to Mermaid `flowchart LR`, Graphviz DOT, or structured JSON.

## Quickstart

```bash
# Initialize store (.agentgraph/tasks.jsonl by default; override with --store <path>)
agentgraph init

# Add tasks with priorities (0=P0..3=P3), effort weights, labels, and dependencies
agentgraph add "Design storage schema" --id t-schema --priority 0 --effort 2 --labels core
agentgraph add "Implement graph engine" --id t-engine --priority 1 --effort 5 --depends-on t-schema
agentgraph add "Write documentation"   --id t-docs   --priority 2 --effort 1 --depends-on t-schema
agentgraph add "Release checklist"     --id t-rel    --priority 0 --effort 3 --depends-on t-engine,t-docs

# Inspect recommendations and visualizations
agentgraph next
agentgraph ready
agentgraph board
agentgraph tree

# Progress tasks through their lifecycle
agentgraph claim t-schema --owner worker-1
agentgraph done t-schema
agentgraph next

# Export DAG diagrams or structured metrics
agentgraph export --format mermaid
agentgraph export --format dot
agentgraph export --format json

# Verify graph integrity
agentgraph doctor
```

## CLI Reference

Global option: `--store <path>` (defaults to `.agentgraph/tasks.jsonl`).

| Command | Description |
| --- | --- |
| `init` | Create an empty task store (idempotent) |
| `add <title> [--id ID] [--priority 0..3] [--effort N] [--desc TEXT] [--labels a,b] [--depends-on id1,id2] [--json]` | Add a task (`t-<6hex>` deterministic ID if `--id` omitted) |
| `dep <task_id> <depends_on_id>` | Add dependency edge (rejects self-loops & cycles) |
| `undep <task_id> <depends_on_id>` | Remove dependency edge |
| `claim <task_id> --owner <agent>` | Assign owner and transition status to `in_progress` |
| `done <task_id>` | Mark task `done` and report newly unblocked tasks |
| `block <task_id> [--reason TEXT]` | Mark task `blocked` with an optional reason |
| `list [--status open\|in_progress\|blocked\|done] [--json]` | List tasks |
| `ready [--json]` | Show ranked actionable ready tasks |
| `next [--json]` | Show highest-leverage next task with explanation |
| `board` | Render pure-ASCII Kanban board (`OPEN / IN_PROGRESS / BLOCKED / DONE`) |
| `tree` | Render pure-ASCII dependency tree with status badges and `[*]` critical markers |
| `export --format mermaid\|dot\|json` | Export DAG as Mermaid `flowchart LR`, Graphviz DOT, or JSON |
| `doctor [--json]` | Validate store integrity (exits non-zero on issues) |

## Storage Schema

Each line in `.agentgraph/tasks.jsonl` is a compact JSON object sorted by `id`:

```json
{"id":"t-schema","title":"Design storage schema","description":"","status":"open","priority":0,"effort":2,"owner":null,"labels":["core"],"depends_on":[],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}
```
