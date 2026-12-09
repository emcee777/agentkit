//! CLI entrypoint for `agentgraph`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

use agentgraph::{
    DEFAULT_EFFORT, DEFAULT_PRIORITY, DEFAULT_STORE_PATH, ExportFormat, GraphError, NewTaskParams,
    StoreLock, TaskStatus, TaskStore, analyze, analyze_lenient, export_dot, export_json,
    export_mermaid, next_recommendation, ready_tasks, render_board, render_doctor, render_list,
    render_next, render_ready, render_tree, validate,
};
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "agentgraph",
    version,
    about = "Git-friendly local task dependency DAG with CPM, PageRank centrality, and triage CLI"
)]
struct Cli {
    /// Path to the JSONL task store file.
    #[arg(long, global = true, default_value = DEFAULT_STORE_PATH)]
    store: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a new empty JSONL task store (idempotent if already present).
    Init,

    /// Add a new task to the DAG.
    Add {
        /// Task title.
        title: String,

        /// Custom task ID (default: deterministic `t-<6hex>`).
        #[arg(long)]
        id: Option<String>,

        /// Priority level: 0=P0 (critical) .. 3=P3 (low).
        #[arg(short, long, default_value_t = DEFAULT_PRIORITY)]
        priority: u8,

        /// Effort weight for Critical Path Method (>= 1).
        #[arg(short, long, default_value_t = DEFAULT_EFFORT)]
        effort: u32,

        /// Detailed task description.
        #[arg(long, alias = "description", default_value = "")]
        desc: String,

        /// Comma-separated labels (e.g. `backend,api`).
        #[arg(long, value_delimiter = ',')]
        labels: Vec<String>,

        /// Comma-separated prerequisite task IDs this task depends on.
        #[arg(long = "depends-on", value_delimiter = ',')]
        depends_on: Vec<String>,

        /// Emit created task as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Add a dependency edge: `<task_id>` depends on `<depends_on_id>`.
    Dep {
        /// Dependent task ID.
        task_id: String,
        /// Prerequisite task ID that must finish first.
        depends_on_id: String,
    },

    /// Remove a dependency edge: `<task_id>` no longer depends on `<depends_on_id>`.
    Undep {
        /// Dependent task ID.
        task_id: String,
        /// Prerequisite task ID to remove.
        depends_on_id: String,
    },

    /// Claim a task for an agent/owner (sets status to `in_progress`).
    Claim {
        /// Task ID to claim.
        task_id: String,
        /// Owner or agent identifier.
        #[arg(long)]
        owner: String,
    },

    /// Mark a task as `done` and report any newly unblocked tasks.
    Done {
        /// Task ID to mark done.
        task_id: String,
    },

    /// Mark a task as `blocked` with an optional reason.
    Block {
        /// Task ID to block.
        task_id: String,
        /// Optional reason explaining why the task is blocked.
        #[arg(long)]
        reason: Option<String>,
    },

    /// List tasks (optionally filtered by status).
    List {
        /// Filter by status: open, in_progress, blocked, done.
        #[arg(long)]
        status: Option<TaskStatus>,
        /// Output as JSON array.
        #[arg(long)]
        json: bool,
    },

    /// Show ranked actionable ready tasks (open with all dependencies done).
    Ready {
        /// Output as JSON array.
        #[arg(long)]
        json: bool,
    },

    /// Recommend the single highest-leverage next task with explanation.
    Next {
        /// Output as JSON object (or `null` if none).
        #[arg(long)]
        json: bool,
    },

    /// Render an ASCII Kanban board grouped by OPEN / IN_PROGRESS / BLOCKED / DONE.
    Board,

    /// Render an ASCII dependency tree with status badges and critical-path marker `[*]`.
    Tree,

    /// Export the dependency DAG in Mermaid, Graphviz DOT, or JSON format.
    Export {
        /// Output format: `mermaid`, `dot`, or `json`.
        #[arg(long, short)]
        format: ExportFormat,
    },

    /// Validate store integrity (orphan dependencies, cycles, duplicates, invalid fields).
    Doctor {
        /// Output validation report as JSON.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, GraphError> {
    let store_path = &cli.store;

    match cli.command {
        Commands::Init => {
            let _lock = StoreLock::acquire(store_path)?;
            let created = TaskStore::init_file(store_path)?;
            if created {
                println!("Initialized agentgraph store at {}", store_path.display());
            } else {
                println!("Store already initialized at {}", store_path.display());
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Add {
            title,
            id,
            priority,
            effort,
            desc,
            labels,
            depends_on,
            json,
        } => {
            let _lock = StoreLock::acquire(store_path)?;
            let mut store = TaskStore::load_or_new_file(store_path)?;
            let task = store.add_task(NewTaskParams {
                id,
                title,
                description: desc,
                priority,
                effort,
                labels,
                depends_on,
            })?;
            store.save_file(store_path)?;
            if json {
                let out = serde_json::to_string_pretty(&task)
                    .map_err(|e| GraphError::Io(e.to_string()))?;
                println!("{out}");
            } else {
                println!(
                    "Added {} [P{}, e={}]: {}",
                    task.id, task.priority, task.effort, task.title
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Dep {
            task_id,
            depends_on_id,
        } => {
            let _lock = StoreLock::acquire(store_path)?;
            let mut store = TaskStore::load_file(store_path)?;
            let added = store.add_dependency(&task_id, &depends_on_id)?;
            store.save_file(store_path)?;
            if added {
                println!("Added dependency: {task_id} depends on {depends_on_id}");
            } else {
                println!("Dependency already exists: {task_id} depends on {depends_on_id}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Undep {
            task_id,
            depends_on_id,
        } => {
            let _lock = StoreLock::acquire(store_path)?;
            let mut store = TaskStore::load_file(store_path)?;
            store.remove_dependency(&task_id, &depends_on_id)?;
            store.save_file(store_path)?;
            println!("Removed dependency: {task_id} no longer depends on {depends_on_id}");
            Ok(ExitCode::SUCCESS)
        }

        Commands::Claim { task_id, owner } => {
            let _lock = StoreLock::acquire(store_path)?;
            let mut store = TaskStore::load_file(store_path)?;
            let task = store.claim_task(&task_id, &owner)?;
            store.save_file(store_path)?;
            println!("Claimed {} for @{}: {}", task.id, owner.trim(), task.title);
            Ok(ExitCode::SUCCESS)
        }

        Commands::Done { task_id } => {
            let _lock = StoreLock::acquire(store_path)?;
            let mut store = TaskStore::load_file(store_path)?;
            let before_ready: BTreeSet<String> = ready_tasks(store.task_map())
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.task.id)
                .collect();

            let task = store.complete_task(&task_id)?;
            store.save_file(store_path)?;

            let newly_ready: Vec<String> = ready_tasks(store.task_map())
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.task.id)
                .filter(|id| !before_ready.contains(id))
                .collect();

            println!("Done {}: {}", task.id, task.title);
            if !newly_ready.is_empty() {
                println!("Newly unblocked ready tasks: {}", newly_ready.join(", "));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Block { task_id, reason } => {
            let _lock = StoreLock::acquire(store_path)?;
            let mut store = TaskStore::load_file(store_path)?;
            let task = store.block_task(&task_id, reason)?;
            store.save_file(store_path)?;
            if let Some(r) = &task.blocked_reason {
                println!("Blocked {}: {} ({r})", task.id, task.title);
            } else {
                println!("Blocked {}: {}", task.id, task.title);
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::List { status, json } => {
            let store = TaskStore::load_file(store_path)?;
            let filtered: Vec<_> = store
                .tasks()
                .filter(|t| status.is_none_or(|s| t.status == s))
                .collect();
            if json {
                let out = serde_json::to_string_pretty(&filtered)
                    .map_err(|e| GraphError::Io(e.to_string()))?;
                println!("{out}");
            } else {
                let analysis = analyze_lenient(store.task_map());
                print!("{}", render_list(&filtered, &analysis));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Ready { json } => {
            let store = TaskStore::load_file(store_path)?;
            let ready = ready_tasks(store.task_map())?;
            if json {
                let out = serde_json::to_string_pretty(&ready)
                    .map_err(|e| GraphError::Io(e.to_string()))?;
                println!("{out}");
            } else {
                print!("{}", render_ready(&ready));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Next { json } => {
            let store = TaskStore::load_file(store_path)?;
            let rec = next_recommendation(store.task_map())?;
            if json {
                let out = serde_json::to_string_pretty(&rec)
                    .map_err(|e| GraphError::Io(e.to_string()))?;
                println!("{out}");
            } else {
                print!("{}", render_next(rec.as_ref(), store.task_map()));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Board => {
            let store = TaskStore::load_file(store_path)?;
            let analysis = analyze_lenient(store.task_map());
            print!("{}", render_board(store.task_map(), &analysis));
            Ok(ExitCode::SUCCESS)
        }

        Commands::Tree => {
            let store = TaskStore::load_file(store_path)?;
            let analysis = analyze_lenient(store.task_map());
            print!("{}", render_tree(store.task_map(), &analysis));
            Ok(ExitCode::SUCCESS)
        }

        Commands::Export { format } => {
            let store = TaskStore::load_file(store_path)?;
            let analysis = analyze_lenient(store.task_map());
            match format {
                ExportFormat::Mermaid => {
                    print!("{}", export_mermaid(store.task_map(), &analysis));
                }
                ExportFormat::Dot => {
                    print!("{}", export_dot(store.task_map(), &analysis));
                }
                ExportFormat::Json => {
                    let raw = store.tasks_vec();
                    let validation = validate(&raw);
                    print!("{}", export_json(store.task_map(), &analysis, &validation)?);
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Doctor { json } => {
            let raw = TaskStore::load_raw_file(store_path)?;
            let report = validate(&raw);
            let analysis = if report.valid {
                TaskStore::from_tasks(raw)
                    .ok()
                    .and_then(|s| analyze(s.task_map()).ok())
            } else {
                None
            };

            if json {
                let out = serde_json::to_string_pretty(&report)
                    .map_err(|e| GraphError::Io(e.to_string()))?;
                println!("{out}");
            } else {
                print!("{}", render_doctor(&report, analysis.as_ref()));
            }

            if report.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
    }
}
