#![forbid(unsafe_code)]

use agentkit_core::fs::home_dir;
use agentkit_core::time_hash::now_epoch_secs;
use agentmeter::guard::{GuardConfig, emit_guard_response, evaluate_spend, parse_hook_stdin};
use agentmeter::pricing::{ModelRate, PricingTable};
use agentmeter::profiles::{
    ProfileOpResult, ProfileProvider, ProfileSummary, ProviderProfileStatus, default_profile_store,
    delete_profile, list_profiles, profile_status, save_profile, use_profile,
};
use agentmeter::telemetry::{
    GroupBy, ScanOptions, UsageReport, build_report, compute_spend_snapshot, scan_usage,
};
use agentmeter::{DoctorReport, run_doctor};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "agentmeter",
    version,
    about = "Multi-provider AI coding agent usage telemetry, spend circuit-breaker hook, and safe profile switcher"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Aggregate local token usage, cache hit ratio, and USD spend across providers.
    Report(ReportArgs),
    /// Real-time spend circuit-breaker PreToolUse / BeforeTool hook reading JSON from stdin.
    Guard(GuardArgs),
    /// Manage isolated auth/settings profile snapshots safely with 0600 permissions.
    Profile {
        #[command(subcommand)]
        action: ProfileCommand,
    },
    /// Inspect built-in and custom override USD per-1M-token model pricing rates.
    Pricing(PricingArgs),
    /// Check telemetry roots, pricing config validity, and profile store permissions.
    Doctor(DoctorArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum GroupByArg {
    Provider,
    Model,
    Day,
    Project,
    Session,
}

impl From<GroupByArg> for GroupBy {
    fn from(arg: GroupByArg) -> Self {
        match arg {
            GroupByArg::Provider => GroupBy::Provider,
            GroupByArg::Model => GroupBy::Model,
            GroupByArg::Day => GroupBy::Day,
            GroupByArg::Project => GroupBy::Project,
            GroupByArg::Session => GroupBy::Session,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProviderArg {
    Claude,
    Codex,
    Gemini,
}

impl From<ProviderArg> for ProfileProvider {
    fn from(arg: ProviderArg) -> Self {
        match arg {
            ProviderArg::Claude => ProfileProvider::Claude,
            ProviderArg::Codex => ProfileProvider::Codex,
            ProviderArg::Gemini => ProfileProvider::Gemini,
        }
    }
}

#[derive(Args, Debug)]
struct ReportArgs {
    /// Rolling time window in days (0 = all time).
    #[arg(long, default_value_t = 7)]
    days: u32,

    /// Grouping dimension for the report table.
    #[arg(long, value_enum, default_value_t = GroupByArg::Provider)]
    by: GroupByArg,

    /// Optional custom root directory to scan instead of default agent session folders.
    #[arg(long)]
    root: Option<PathBuf>,

    /// Optional path to a custom pricing.toml override file.
    #[arg(long)]
    pricing: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct GuardArgs {
    /// Maximum allowed UTC daily spend in USD before blocking tool execution.
    #[arg(long)]
    daily_cap: Option<f64>,

    /// Maximum allowed per-session spend in USD before blocking tool execution.
    #[arg(long)]
    session_cap: Option<f64>,

    /// Optional custom root directory to scan instead of default agent session folders.
    #[arg(long)]
    root: Option<PathBuf>,

    /// Percentage of cap (0-100) at which to emit a budget warning before denying.
    #[arg(long, default_value_t = 80.0)]
    warn_pct: f64,

    /// Optional path to a custom pricing.toml override file.
    #[arg(long)]
    pricing: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum ProfileCommand {
    /// List saved profile snapshots (fingerprints and metadata only; never secrets).
    List {
        #[arg(long, value_enum)]
        provider: Option<ProviderArg>,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Save the current live auth/settings files into a named 0600 snapshot.
    Save {
        #[arg(long, value_enum)]
        provider: ProviderArg,
        #[arg(long)]
        name: String,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Atomically activate a saved profile snapshot with 0600 owner-only permissions.
    Use {
        #[arg(long, value_enum)]
        provider: ProviderArg,
        #[arg(long)]
        name: String,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a saved profile snapshot (leaves live files untouched).
    Delete {
        #[arg(long, value_enum)]
        provider: ProviderArg,
        #[arg(long)]
        name: String,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show active profile and live fingerprint drift status (never outputs secrets).
    Status {
        #[arg(long, value_enum)]
        provider: Option<ProviderArg>,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(long)]
        home: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
struct PricingArgs {
    /// Resolve and display pricing for a single model identifier.
    #[arg(long)]
    model: Option<String>,

    /// Optional path to a custom pricing.toml override file.
    #[arg(long)]
    pricing: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct DoctorArgs {
    /// Optional custom telemetry root directory to inspect.
    #[arg(long)]
    root: Option<PathBuf>,

    /// Optional custom profile store directory to audit.
    #[arg(long)]
    store: Option<PathBuf>,

    /// Optional home directory override.
    #[arg(long)]
    home: Option<PathBuf>,

    /// Optional path to a custom pricing.toml override file.
    #[arg(long)]
    pricing: Option<PathBuf>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct PricingTableJson {
    override_path: Option<String>,
    override_count: usize,
    builtin_count: usize,
    fallback: ModelRate,
    models: Vec<ModelRate>,
}

const MAX_GUARD_STDIN_BYTES: usize = 2 * 1024 * 1024;

fn main() -> ExitCode {
    let cli = Cli::parse();
    let is_guard = matches!(cli.command, Commands::Guard(_));
    match run(cli) {
        Ok(code) => ExitCode::from(code as u8),
        Err(msg) => {
            eprintln!("agentmeter error: {msg}");
            // Fail closed (exit 2) for the spend circuit-breaker hook so malformed
            // hook payloads or broken pricing configs cannot bypass spend enforcement.
            ExitCode::from(if is_guard { 2 } else { 1 })
        }
    }
}

fn run(cli: Cli) -> Result<i32, String> {
    match cli.command {
        Commands::Report(args) => run_report(args),
        Commands::Guard(args) => run_guard(args),
        Commands::Profile { action } => run_profile(action),
        Commands::Pricing(args) => run_pricing(args),
        Commands::Doctor(args) => run_doctor_cmd(args),
    }
}

fn load_pricing(home: &Path, override_path: Option<&Path>) -> Result<PricingTable, String> {
    if let Some(p) = override_path {
        PricingTable::load_with_override_file(p)
    } else {
        PricingTable::load_for_home(home)
    }
}

fn run_report(args: ReportArgs) -> Result<i32, String> {
    let home = home_dir();
    let pricing = load_pricing(&home, args.pricing.as_deref())?;
    let now_secs = now_epoch_secs();

    let since = if args.days == 0 {
        None
    } else {
        Some(now_secs.saturating_sub(u64::from(args.days) * 86_400))
    };

    let scan_opts = match args.root {
        Some(root) => ScanOptions::for_root(root),
        None => ScanOptions::for_default_home(&home),
    }
    .with_since(since);

    let scan = scan_usage(&scan_opts, &pricing);
    let days_opt = if args.days == 0 {
        None
    } else {
        Some(args.days)
    };
    let report = build_report(&scan, args.by.into(), days_opt, now_secs);

    if args.json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize report JSON: {e}"))?;
        println!("{out}");
    } else {
        print_report_table(&report);
    }

    Ok(0)
}

fn run_guard(args: GuardArgs) -> Result<i32, String> {
    let cfg = GuardConfig {
        daily_cap_usd: args.daily_cap,
        session_cap_usd: args.session_cap,
        warn_pct: args.warn_pct,
    };
    cfg.validate()?;

    let mut raw_stdin = String::new();
    std::io::stdin()
        .take((MAX_GUARD_STDIN_BYTES as u64).saturating_add(1))
        .read_to_string(&mut raw_stdin)
        .map_err(|e| format!("failed to read hook stdin: {e}"))?;
    if raw_stdin.len() > MAX_GUARD_STDIN_BYTES {
        return Err(format!(
            "hook stdin exceeded maximum {MAX_GUARD_STDIN_BYTES} bytes"
        ));
    }

    let hook = parse_hook_stdin(&raw_stdin)?;

    let home = home_dir();
    let pricing = load_pricing(&home, args.pricing.as_deref())?;
    let scan_opts = match args.root {
        Some(root) => ScanOptions::for_root(root),
        None => ScanOptions::for_default_home(&home),
    };
    let scan = scan_usage(&scan_opts, &pricing);
    let now_secs = now_epoch_secs();
    let snapshot = compute_spend_snapshot(&scan, now_secs, hook.session_id.as_deref());

    let eval = evaluate_spend(&snapshot, &cfg);
    let resp = emit_guard_response(hook.protocol, &eval);

    if let Some(stderr) = resp.stderr_text {
        eprint!("{stderr}");
    }
    if let Some(stdout) = resp.stdout_json {
        println!("{stdout}");
    }

    Ok(resp.exit_code)
}

fn run_profile(action: ProfileCommand) -> Result<i32, String> {
    match action {
        ProfileCommand::List {
            provider,
            store,
            home,
            json,
        } => {
            let home_path = home.unwrap_or_else(home_dir);
            let store_path = store.unwrap_or_else(|| default_profile_store(&home_path));
            let items = list_profiles(&store_path, &home_path, provider.map(Into::into))?;
            if json {
                let out = serde_json::to_string_pretty(&items)
                    .map_err(|e| format!("failed to serialize profile list: {e}"))?;
                println!("{out}");
            } else {
                print_profile_list(&items);
            }
            Ok(0)
        }
        ProfileCommand::Save {
            provider,
            name,
            store,
            home,
            json,
        } => {
            let home_path = home.unwrap_or_else(home_dir);
            let store_path = store.unwrap_or_else(|| default_profile_store(&home_path));
            let res = save_profile(&store_path, &home_path, provider.into(), &name)?;
            print_profile_op(&res, json)?;
            Ok(0)
        }
        ProfileCommand::Use {
            provider,
            name,
            store,
            home,
            json,
        } => {
            let home_path = home.unwrap_or_else(home_dir);
            let store_path = store.unwrap_or_else(|| default_profile_store(&home_path));
            let res = use_profile(&store_path, &home_path, provider.into(), &name)?;
            print_profile_op(&res, json)?;
            Ok(0)
        }
        ProfileCommand::Delete {
            provider,
            name,
            store,
            home,
            json,
        } => {
            let home_path = home.unwrap_or_else(home_dir);
            let store_path = store.unwrap_or_else(|| default_profile_store(&home_path));
            let res = delete_profile(&store_path, provider.into(), &name)?;
            print_profile_op(&res, json)?;
            Ok(0)
        }
        ProfileCommand::Status {
            provider,
            store,
            home,
            json,
        } => {
            let home_path = home.unwrap_or_else(home_dir);
            let store_path = store.unwrap_or_else(|| default_profile_store(&home_path));
            let items = profile_status(&store_path, &home_path, provider.map(Into::into))?;
            if json {
                let out = serde_json::to_string_pretty(&items)
                    .map_err(|e| format!("failed to serialize profile status: {e}"))?;
                println!("{out}");
            } else {
                print_profile_status(&items);
            }
            Ok(0)
        }
    }
}

fn run_pricing(args: PricingArgs) -> Result<i32, String> {
    let home = home_dir();
    let table = load_pricing(&home, args.pricing.as_deref())?;

    if let Some(model) = args.model {
        let resolved = table.resolve(&model);
        if args.json {
            let out = serde_json::to_string_pretty(&resolved)
                .map_err(|e| format!("failed to serialize pricing JSON: {e}"))?;
            println!("{out}");
        } else {
            println!("Model:            {}", resolved.requested_model);
            println!("Matched Rule:     {}", resolved.matched_id);
            println!("Provider:         {}", resolved.provider);
            println!(
                "Source:           {}",
                if resolved.from_override {
                    "override"
                } else if resolved.pricing_estimated {
                    "fallback (estimated)"
                } else {
                    "built-in"
                }
            );
            println!("Input / 1M:       ${:.4}", resolved.rate.input_per_m);
            println!("Output / 1M:      ${:.4}", resolved.rate.output_per_m);
            println!("Cache Read / 1M:  ${:.4}", resolved.rate.cache_read_per_m);
            println!("Cache Write / 1M: ${:.4}", resolved.rate.cache_write_per_m);
        }
        return Ok(0);
    }

    if args.json {
        let payload = PricingTableJson {
            override_path: table.override_path().map(|p| p.display().to_string()),
            override_count: table.override_count(),
            builtin_count: table.builtin_count(),
            fallback: table.fallback_rate().clone(),
            models: table.all_rates(),
        };
        let out = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("failed to serialize pricing table: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "AgentMeter Model Pricing (USD per 1M tokens) | built-in: {}, overrides: {}",
            table.builtin_count(),
            table.override_count()
        );
        if let Some(p) = table.override_path() {
            println!("Override file: {}", p.display());
        }
        println!();
        println!(
            "{:<24} {:<10} {:>10} {:>10} {:>12} {:>12}",
            "MODEL", "PROVIDER", "INPUT", "OUTPUT", "CACHE READ", "CACHE WRITE"
        );
        println!("{}", "-".repeat(83));
        for r in table.all_rates() {
            println!(
                "{:<24} {:<10} {:>9.3} {:>10.3} {:>12.3} {:>12.3}",
                truncate_label(&r.id, 24),
                truncate_label(&r.provider, 10),
                r.input_per_m,
                r.output_per_m,
                r.cache_read_per_m,
                r.cache_write_per_m
            );
        }
        let fb = table.fallback_rate();
        println!("{}", "-".repeat(83));
        println!(
            "{:<24} {:<10} {:>9.3} {:>10.3} {:>12.3} {:>12.3}",
            "default-fallback*",
            fb.provider,
            fb.input_per_m,
            fb.output_per_m,
            fb.cache_read_per_m,
            fb.cache_write_per_m
        );
    }
    Ok(0)
}

fn run_doctor_cmd(args: DoctorArgs) -> Result<i32, String> {
    let home = args.home.unwrap_or_else(home_dir);
    let report = run_doctor(
        &home,
        args.root.as_deref(),
        args.store.as_deref(),
        args.pricing.as_deref(),
    );

    if args.json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize doctor report: {e}"))?;
        println!("{out}");
    } else {
        print_doctor_report(&report);
    }

    if report.healthy { Ok(0) } else { Ok(1) }
}

fn print_report_table(report: &UsageReport) {
    let window = match report.days {
        Some(d) => format!("last {d} day(s)"),
        None => "all time".to_string(),
    };
    println!(
        "AgentMeter Usage Report | grouped by: {} | window: {} | files: {} | records: {}",
        report.group_by.as_str(),
        window,
        report.files_scanned,
        report.records_matched
    );
    if report.parse_errors > 0 {
        println!(
            "Note: skipped {} malformed line(s)/file(s).",
            report.parse_errors
        );
    }
    println!();

    if report.buckets.is_empty() {
        println!("No usage records found in selected window.");
        return;
    }

    let key_width = report
        .buckets
        .iter()
        .map(|b| b.key.len())
        .max()
        .unwrap_or(10)
        .clamp(10, 36);

    println!(
        "{:<width$} {:>6} {:>13} {:>13} {:>13} {:>10} {:>12}",
        report.group_by.as_str().to_uppercase(),
        "RECS",
        "INPUT",
        "OUTPUT",
        "CACHE READ",
        "CACHE HIT",
        "SPEND USD",
        width = key_width
    );
    println!("{}", "-".repeat(key_width + 73));

    for b in &report.buckets {
        let key_display = if b.has_estimated_pricing {
            format!("{}*", truncate_label(&b.key, key_width.saturating_sub(1)))
        } else {
            truncate_label(&b.key, key_width)
        };
        println!(
            "{:<width$} {:>6} {:>13} {:>13} {:>13} {:>9.1}% {:>11.4}",
            key_display,
            b.record_count,
            format_u64_commas(b.input_tokens),
            format_u64_commas(b.output_tokens),
            format_u64_commas(b.cache_read_tokens),
            b.cache_hit_ratio * 100.0,
            b.total_usd,
            width = key_width
        );
    }

    println!("{}", "-".repeat(key_width + 73));
    let t = &report.totals;
    println!(
        "{:<width$} {:>6} {:>13} {:>13} {:>13} {:>9.1}% {:>11.4}",
        "TOTAL",
        t.record_count,
        format_u64_commas(t.input_tokens),
        format_u64_commas(t.output_tokens),
        format_u64_commas(t.cache_read_tokens),
        t.cache_hit_ratio * 100.0,
        t.total_usd,
        width = key_width
    );
    if t.has_estimated_pricing {
        println!("\n* Includes fallback estimated pricing for unrecognized model identifier(s).");
    }
}

fn print_profile_op(res: &ProfileOpResult, json: bool) -> Result<(), String> {
    if json {
        let out = serde_json::to_string_pretty(res)
            .map_err(|e| format!("failed to serialize profile result: {e}"))?;
        println!("{out}");
    } else {
        let fp = res.fingerprint.as_deref().unwrap_or("-");
        println!(
            "[{}] provider={} profile={} sha256={} files={} active={}",
            res.action,
            res.provider.as_str(),
            res.name,
            fp,
            res.file_count,
            if res.active { "yes" } else { "no" }
        );
    }
    Ok(())
}

fn print_profile_list(items: &[ProfileSummary]) {
    if items.is_empty() {
        println!("No saved profiles found.");
        return;
    }
    println!(
        "{:<10} {:<20} {:<10} {:>6} {:<8} {:<22}",
        "PROVIDER", "PROFILE", "SHA256", "FILES", "ACTIVE", "SAVED AT"
    );
    println!("{}", "-".repeat(80));
    for item in items {
        let active_label = match (item.active, item.live_matches) {
            (true, true) => "yes",
            (true, false) => "drifted",
            (false, true) => "matches",
            (false, false) => "no",
        };
        println!(
            "{:<10} {:<20} {:<10} {:>6} {:<8} {:<22}",
            item.provider.as_str(),
            truncate_label(&item.name, 20),
            item.fingerprint,
            item.file_count,
            active_label,
            item.saved_at
        );
    }
}

fn print_profile_status(items: &[ProviderProfileStatus]) {
    println!(
        "{:<10} {:<18} {:<10} {:>6} {:<18} {:<8}",
        "PROVIDER", "ACTIVE PROFILE", "LIVE SHA", "FILES", "MATCHED SNAPSHOT", "DRIFTED"
    );
    println!("{}", "-".repeat(76));
    for item in items {
        println!(
            "{:<10} {:<18} {:<10} {:>6} {:<18} {:<8}",
            item.provider.as_str(),
            item.active_profile.as_deref().unwrap_or("-"),
            item.live_fingerprint.as_deref().unwrap_or("-"),
            item.live_file_count,
            item.matched_profile.as_deref().unwrap_or("-"),
            if item.drifted { "yes" } else { "no" }
        );
    }
}

fn print_doctor_report(report: &DoctorReport) {
    println!(
        "AgentMeter Doctor: {}",
        if report.healthy {
            "HEALTHY"
        } else {
            "ISSUES FOUND"
        }
    );
    println!();
    println!(
        "Pricing: built-in models={}, overrides={}, override_file={}",
        report.pricing_builtin_count,
        report.pricing_override_count,
        report.pricing_override_path.as_deref().unwrap_or("none")
    );
    if let Some(err) = &report.pricing_error {
        println!("  [ERROR] {err}");
    }
    println!();
    println!(
        "Telemetry: files_scanned={}, records_matched={}, parse_errors={}",
        report.files_scanned, report.records_matched, report.parse_errors
    );
    for src in &report.telemetry_sources {
        println!(
            "  - {:<12} exists={:<5} files={:<5} {}",
            src.provider,
            if src.exists { "yes" } else { "no" },
            src.session_files,
            src.path
        );
    }
    println!();
    println!(
        "Profile Store: path={}, exists={}, saved_profiles={}",
        report.profile_store_path,
        if report.profile_store_exists {
            "yes"
        } else {
            "no"
        },
        report.saved_profiles
    );
    if report.insecure_permission_findings.is_empty() {
        println!("  Permissions: OK (all stored files are owner-only 0600)");
    } else {
        println!("  [WARN] Insecure profile store permissions detected:");
        for finding in &report.insecure_permission_findings {
            println!("    - {finding}");
        }
    }
}

fn format_u64_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut truncated: String = s.chars().take(max_chars - 3).collect();
    truncated.push_str("...");
    truncated
}
