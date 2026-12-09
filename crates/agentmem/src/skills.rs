//! Cross-agent `SKILL.md` discovery, pure-Rust YAML frontmatter parsing,
//! linting/auditing, and weighted-field BM25 context-aware skill ranking.

use crate::memory::expand_compound_terms;
use agentkit_core::agents::AgentKind;
use agentkit_core::bm25::Bm25Index;
use agentkit_core::fs::{
    home_dir, normalize_lexical_path, read_regular_bounded, resolve_home_contained_root,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Maximum recursive directory depth when discovering `SKILL.md` files.
pub const MAX_SCAN_DEPTH: usize = 8;
/// Hard file size cap for any single `SKILL.md` file (512 KiB).
pub const MAX_SKILL_FILE_BYTES: usize = 512 * 1024;
/// Hard ceiling on total skills discovered in a single scan.
pub const MAX_DISCOVERED_SKILLS: usize = 2_000;
/// Default opener-budget warning threshold for skill descriptions (in Unicode chars).
pub const DEFAULT_DESCRIPTION_BUDGET_CHARS: usize = 300;
/// Subdirectory names skipped during recursive `SKILL.md` discovery (trash, VCS, build/env caches).
pub const SKIP_SKILL_DIRS: &[&str] = &[
    ".trash",
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
];

/// BM25 field weights for context-aware skill ranking.
pub const WEIGHT_NAME: f64 = 3.0;
pub const WEIGHT_TRIGGERS: f64 = 2.0;
pub const WEIGHT_DESCRIPTION: f64 = 1.0;
pub const WEIGHT_BODY: f64 = 1.0;

/// Severity level for a `SKILL.md` lint finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LintSeverity {
    Error,
    Warning,
}

/// A single structured lint issue reported against a `SKILL.md` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintIssue {
    pub severity: LintSeverity,
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

/// Parsed YAML frontmatter metadata for a `SKILL.md` file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFrontmatter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub triggers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_invocable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_model_invocation: Option<bool>,
}

/// A discovered, parsed, and linted `SKILL.md` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSkill {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentKind>,
    pub frontmatter: SkillFrontmatter,
    pub body_bytes: usize,
    pub body_lines: usize,
    pub description_chars: usize,
    pub issues: Vec<LintIssue>,
    #[serde(skip)]
    pub body: String,
}

impl DiscoveredSkill {
    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == LintSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == LintSeverity::Warning)
            .count()
    }

    pub fn display_name(&self) -> String {
        if let Some(name) = self
            .frontmatter
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return name.to_string();
        }
        Path::new(&self.path)
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("unnamed-skill")
            .to_string()
    }
}

/// Options controlling skill discovery and linting.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub description_budget: usize,
    pub max_depth: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            description_budget: DEFAULT_DESCRIPTION_BUDGET_CHARS,
            max_depth: MAX_SCAN_DEPTH,
        }
    }
}

/// Aggregate result of scanning and auditing one or more skill directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillScanReport {
    pub scanned_roots: Vec<String>,
    pub total_skills: usize,
    pub valid_skills: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub skills: Vec<DiscoveredSkill>,
}

/// A single ranked skill match for a task context query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RankedSkill {
    pub name: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub triggers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_invocable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_model_invocation: Option<bool>,
    pub score: f64,
    pub name_score: f64,
    pub triggers_score: f64,
    pub description_score: f64,
    pub body_score: f64,
    pub snippet: String,
    pub error_count: usize,
    pub warning_count: usize,
}

/// Aggregate output of `skills rank`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkillRankReport {
    pub context: String,
    pub scanned_roots: Vec<String>,
    pub total_skills: usize,
    pub results: Vec<RankedSkill>,
}

/// Default workspace-local skill discovery roots (`.agents/skills`, `.claude/skills`, `.codex/skills`).
pub fn default_workspace_skill_dirs(cwd: &Path) -> Vec<PathBuf> {
    vec![
        cwd.join(".agents").join("skills"),
        cwd.join(".claude").join("skills"),
        cwd.join(".codex").join("skills"),
    ]
}

/// Default cross-agent skill discovery roots across both workspace and user home.
pub fn default_all_skill_dirs(cwd: &Path) -> Vec<PathBuf> {
    let home = home_dir();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for dir in AgentKind::default_skill_dirs(&home, cwd) {
        let norm = normalize_lexical_path(&dir);
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

/// Resolve the effective list of root directories to scan.
pub fn resolve_skill_dirs(
    explicit_dirs: &[PathBuf],
    include_home: bool,
    cwd: &Path,
) -> Vec<PathBuf> {
    if !explicit_dirs.is_empty() {
        return explicit_dirs.to_vec();
    }
    if include_home {
        default_all_skill_dirs(cwd)
    } else {
        default_workspace_skill_dirs(cwd)
    }
}

/// Discover, parse, and lint all `SKILL.md` / `skill.md` files under `dirs`.
pub fn scan_skills(dirs: &[PathBuf], opts: &ScanOptions) -> SkillScanReport {
    let home = home_dir();
    scan_skills_with_home(dirs, opts, &home)
}

/// Discover, parse, and lint all `SKILL.md` / `skill.md` files under `dirs`, allowing
/// `$HOME`-contained symlinked roots against `home` while rejecting symlink escapes and
/// never following descendant symlinks.
pub fn scan_skills_with_home(dirs: &[PathBuf], opts: &ScanOptions, home: &Path) -> SkillScanReport {
    let mut scanned_roots = Vec::new();
    let mut discovered_paths: Vec<(PathBuf, Option<AgentKind>)> = Vec::new();
    let mut seen_files = HashSet::new();

    for root in dirs {
        let root_norm = normalize_lexical_path(root);
        scanned_roots.push(root_norm.display().to_string());
        let root_agent_hint = infer_agent_from_path(&root_norm);
        let Ok(resolved_root) = resolve_home_contained_root(root, home) else {
            continue;
        };
        discover_skill_files_under(
            &resolved_root,
            root_agent_hint,
            0,
            opts.max_depth,
            &mut seen_files,
            &mut discovered_paths,
        );
    }

    let mut skills: Vec<DiscoveredSkill> = discovered_paths
        .into_iter()
        .map(|(p, agent_hint)| {
            let mut skill = parse_and_lint_skill_file(&p, opts);
            if skill.agent.is_none() {
                skill.agent = agent_hint;
            }
            skill
        })
        .collect();

    flag_duplicate_skill_names(&mut skills);

    let total_skills = skills.len();
    let error_count: usize = skills.iter().map(DiscoveredSkill::error_count).sum();
    let warning_count: usize = skills.iter().map(DiscoveredSkill::warning_count).sum();
    let valid_skills = skills.iter().filter(|s| s.error_count() == 0).count();

    SkillScanReport {
        scanned_roots,
        total_skills,
        valid_skills,
        error_count,
        warning_count,
        skills,
    }
}

/// Rank discovered skills for a given task context using weighted-field BM25:
/// `3.0 * name + 2.0 * triggers + 1.0 * description + 1.0 * body`.
pub fn rank_skills(
    context: &str,
    dirs: &[PathBuf],
    limit: usize,
    scan_opts: &ScanOptions,
) -> SkillRankReport {
    let report = scan_skills(dirs, scan_opts);
    rank_discovered_skills(context, &report, limit)
}

/// Rank an already-scanned set of skills for a task context.
pub fn rank_discovered_skills(
    context: &str,
    report: &SkillScanReport,
    limit: usize,
) -> SkillRankReport {
    let trimmed = context.trim();
    if trimmed.is_empty() || limit == 0 || report.skills.is_empty() {
        return SkillRankReport {
            context: trimmed.to_string(),
            scanned_roots: report.scanned_roots.clone(),
            total_skills: report.total_skills,
            results: Vec::new(),
        };
    }

    let mut name_idx = Bm25Index::new();
    let mut triggers_idx = Bm25Index::new();
    let mut desc_idx = Bm25Index::new();
    let mut body_idx = Bm25Index::new();

    for (idx, skill) in report.skills.iter().enumerate() {
        let doc_id = idx.to_string();
        let name_text = skill
            .frontmatter
            .name
            .as_deref()
            .map(expand_compound_terms)
            .unwrap_or_default();
        let triggers_text = expand_compound_terms(&skill.frontmatter.triggers.join(" "));
        let desc_text = skill
            .frontmatter
            .description
            .as_deref()
            .map(expand_compound_terms)
            .unwrap_or_default();
        let body_text = expand_compound_terms(&skill.body);

        name_idx.add_document(&doc_id, name_text);
        triggers_idx.add_document(&doc_id, triggers_text);
        desc_idx.add_document(&doc_id, desc_text);
        body_idx.add_document(&doc_id, body_text);
    }

    let query = expand_compound_terms(trimmed);
    let n = report.skills.len();

    let mut name_scores: HashMap<usize, f64> = HashMap::new();
    for hit in name_idx.search(&query, n) {
        name_scores.insert(hit.doc_index, hit.score);
    }

    let mut triggers_scores: HashMap<usize, f64> = HashMap::new();
    for hit in triggers_idx.search(&query, n) {
        triggers_scores.insert(hit.doc_index, hit.score);
    }

    let mut desc_scores: HashMap<usize, f64> = HashMap::new();
    for hit in desc_idx.search(&query, n) {
        desc_scores.insert(hit.doc_index, hit.score);
    }

    let mut body_scores: HashMap<usize, (f64, String)> = HashMap::new();
    for hit in body_idx.search(&query, n) {
        body_scores.insert(hit.doc_index, (hit.score, hit.snippet));
    }

    let mut results = Vec::new();
    for (idx, skill) in report.skills.iter().enumerate() {
        let ns = name_scores.get(&idx).copied().unwrap_or(0.0);
        let ts = triggers_scores.get(&idx).copied().unwrap_or(0.0);
        let ds = desc_scores.get(&idx).copied().unwrap_or(0.0);
        let (bs, body_snippet) = body_scores
            .get(&idx)
            .cloned()
            .unwrap_or((0.0, String::new()));

        let total_score =
            WEIGHT_NAME * ns + WEIGHT_TRIGGERS * ts + WEIGHT_DESCRIPTION * ds + WEIGHT_BODY * bs;
        if total_score <= 0.0 {
            continue;
        }

        let snippet = skill
            .frontmatter
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(body_snippet);

        results.push(RankedSkill {
            name: skill.display_name(),
            path: skill.path.clone(),
            agent: skill.agent,
            description: skill.frontmatter.description.clone(),
            triggers: skill.frontmatter.triggers.clone(),
            user_invocable: skill.frontmatter.user_invocable,
            disable_model_invocation: skill.frontmatter.disable_model_invocation,
            score: total_score,
            name_score: ns,
            triggers_score: ts,
            description_score: ds,
            body_score: bs,
            snippet,
            error_count: skill.error_count(),
            warning_count: skill.warning_count(),
        });
    }

    results.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.path.cmp(&b.path))
    });
    results.truncate(limit);

    SkillRankReport {
        context: trimmed.to_string(),
        scanned_roots: report.scanned_roots.clone(),
        total_skills: report.total_skills,
        results,
    }
}

fn discover_skill_files_under(
    dir: &Path,
    root_agent_hint: Option<AgentKind>,
    depth: usize,
    max_depth: usize,
    seen_files: &mut HashSet<PathBuf>,
    out: &mut Vec<(PathBuf, Option<AgentKind>)>,
) {
    if out.len() >= MAX_DISCOVERED_SKILLS {
        return;
    }

    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }

    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };

    let mut entries: Vec<PathBuf> = read_dir
        .filter_map(|e| e.ok().map(|de| de.path()))
        .collect();
    entries.sort();

    for entry_path in entries {
        if out.len() >= MAX_DISCOVERED_SKILLS {
            return;
        }
        let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if entry_meta.file_type().is_symlink() {
            continue;
        }
        if entry_meta.file_type().is_file() {
            let fname = entry_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if fname == "SKILL.md" || fname == "skill.md" {
                let norm = normalize_lexical_path(&entry_path);
                let dedup_key = fs::canonicalize(&entry_path).unwrap_or_else(|_| norm.clone());
                if seen_files.insert(dedup_key) {
                    out.push((norm, root_agent_hint));
                }
            }
        } else if entry_meta.file_type().is_dir() && depth < max_depth {
            let dname = entry_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if SKIP_SKILL_DIRS.contains(&dname) {
                continue;
            }
            discover_skill_files_under(
                &entry_path,
                root_agent_hint,
                depth + 1,
                max_depth,
                seen_files,
                out,
            );
        }
    }
}

fn infer_agent_from_path(path: &Path) -> Option<AgentKind> {
    let mut fallback = None;
    for comp in path.components() {
        if let Some(seg) = comp.as_os_str().to_str() {
            match seg {
                "antigravity" | ".antigravity" | "antigravity-cli" => {
                    return Some(AgentKind::Antigravity);
                }
                ".claude" if fallback.is_none() => fallback = Some(AgentKind::ClaudeCode),
                ".codex" if fallback.is_none() => fallback = Some(AgentKind::Codex),
                ".gemini" if fallback.is_none() => fallback = Some(AgentKind::GeminiCli),
                ".cursor" if fallback.is_none() => fallback = Some(AgentKind::Cursor),
                ".copilot" if fallback.is_none() => fallback = Some(AgentKind::Copilot),
                _ => {}
            }
        }
    }
    fallback
}

/// Parse and lint a single `SKILL.md` file from disk.
pub fn parse_and_lint_skill_file(path: &Path, opts: &ScanOptions) -> DiscoveredSkill {
    let agent = infer_agent_from_path(path);
    let path_str = path.display().to_string();

    let raw = match read_regular_bounded(path, MAX_SKILL_FILE_BYTES) {
        Ok(s) => s,
        Err(err) => {
            return DiscoveredSkill {
                path: path_str,
                agent,
                frontmatter: SkillFrontmatter::default(),
                body_bytes: 0,
                body_lines: 0,
                description_chars: 0,
                issues: vec![LintIssue {
                    severity: LintSeverity::Error,
                    code: "unreadable_skill".to_string(),
                    message: err,
                    line: None,
                }],
                body: String::new(),
            };
        }
    };

    let (frontmatter, body, body_start_line, mut issues) = parse_skill_markdown(&raw);

    let name_trimmed = frontmatter.name.as_deref().map(str::trim).unwrap_or("");
    if name_trimmed.is_empty() {
        issues.push(LintIssue {
            severity: LintSeverity::Error,
            code: "missing_name".to_string(),
            message: "frontmatter is missing a non-empty 'name' field".to_string(),
            line: Some(1),
        });
    }

    let desc_trimmed = frontmatter
        .description
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let description_chars = desc_trimmed.chars().count();
    if desc_trimmed.is_empty() {
        issues.push(LintIssue {
            severity: LintSeverity::Error,
            code: "missing_description".to_string(),
            message: "frontmatter is missing a non-empty 'description' field".to_string(),
            line: Some(1),
        });
    } else if description_chars > opts.description_budget {
        issues.push(LintIssue {
            severity: LintSeverity::Warning,
            code: "description_budget_exceeded".to_string(),
            message: format!(
                "description length ({description_chars} chars) exceeds opener budget of {} chars",
                opts.description_budget
            ),
            line: Some(1),
        });
    }

    if body.trim().is_empty() {
        issues.push(LintIssue {
            severity: LintSeverity::Error,
            code: "missing_body".to_string(),
            message: "skill markdown body is empty".to_string(),
            line: Some(body_start_line),
        });
    } else if let Some(skill_dir) = path.parent() {
        lint_broken_relative_links(&body, body_start_line, skill_dir, &mut issues);
    }

    let body_bytes = body.len();
    let body_lines = if body.is_empty() {
        0
    } else {
        body.lines().count()
    };

    DiscoveredSkill {
        path: path_str,
        agent,
        frontmatter,
        body_bytes,
        body_lines,
        description_chars,
        issues,
        body,
    }
}

/// Pure-Rust `SKILL.md` frontmatter + body splitter and YAML subset parser.
///
/// Returns `(frontmatter, body, body_start_line_1based, lint_issues)`.
pub fn parse_skill_markdown(raw: &str) -> (SkillFrontmatter, String, usize, Vec<LintIssue>) {
    let cleaned = raw
        .strip_prefix('\u{feff}')
        .unwrap_or(raw)
        .replace("\r\n", "\n");
    let lines: Vec<&str> = cleaned.split('\n').collect();
    let mut issues = Vec::new();

    if lines.is_empty() || lines[0].trim() != "---" {
        issues.push(LintIssue {
            severity: LintSeverity::Error,
            code: "missing_frontmatter".to_string(),
            message: "file does not begin with YAML frontmatter delimiter '---'".to_string(),
            line: Some(1),
        });
        return (SkillFrontmatter::default(), cleaned, 1, issues);
    }

    let closing_idx = find_frontmatter_closing_line(&lines);

    let Some(end_idx) = closing_idx else {
        issues.push(LintIssue {
            severity: LintSeverity::Error,
            code: "unterminated_frontmatter".to_string(),
            message: "YAML frontmatter opens with '---' on line 1 but has no closing '---'"
                .to_string(),
            line: Some(1),
        });
        return (
            SkillFrontmatter::default(),
            String::new(),
            lines.len() + 1,
            issues,
        );
    };

    let fm_lines = &lines[1..end_idx];
    let frontmatter = parse_frontmatter_lines(fm_lines, &mut issues);
    let body = if end_idx + 1 < lines.len() {
        lines[end_idx + 1..].join("\n")
    } else {
        String::new()
    };
    let body_start_line = end_idx + 2;

    (frontmatter, body, body_start_line, issues)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveBlock {
    None,
    TriggersList,
    BlockScalar {
        key: ScalarField,
        folded: bool,
        base_indent: usize,
    },
    SkipNested {
        base_indent: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarField {
    Name,
    Description,
    Ignored,
}

fn find_frontmatter_closing_line(lines: &[&str]) -> Option<usize> {
    let mut block_base_indent: Option<usize> = None;

    for (idx, &raw_line) in lines.iter().enumerate().skip(1) {
        let trimmed = raw_line.trim();
        let indent = raw_line.chars().take_while(|&c| c == ' ').count();

        if let Some(base_indent) = block_base_indent {
            if trimmed.is_empty() {
                continue;
            }
            if !raw_line.starts_with('\t') && indent > base_indent {
                // Indented content inside a multiline block scalar (including `---` / `...`)
                // must never prematurely terminate YAML frontmatter.
                continue;
            }
            block_base_indent = None;
        }

        // Document end markers in YAML frontmatter must occur at column 0 (unindented).
        if !raw_line.starts_with([' ', '\t']) && matches!(trimmed, "---" | "...") {
            return Some(idx);
        }

        if trimmed.is_empty() || trimmed.starts_with('#') || raw_line.starts_with('\t') {
            continue;
        }

        if let Some((_, raw_val)) = split_yaml_key_value(trimmed) {
            let val = strip_unquoted_comment(raw_val.trim());
            if matches!(val, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                block_base_indent = Some(indent);
            }
        }
    }

    None
}

fn parse_frontmatter_lines(lines: &[&str], issues: &mut Vec<LintIssue>) -> SkillFrontmatter {
    let mut fm = SkillFrontmatter::default();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut block = ActiveBlock::None;
    let mut block_buf: Vec<String> = Vec::new();

    let flush_block =
        |block: &mut ActiveBlock, buf: &mut Vec<String>, fm: &mut SkillFrontmatter| {
            if let ActiveBlock::BlockScalar { key, folded, .. } = *block {
                let dedented = dedent_yaml_block_lines(buf);
                let joined = if folded {
                    fold_yaml_block_lines(&dedented)
                } else {
                    dedented.join("\n").trim_end_matches('\n').to_string()
                };
                match key {
                    ScalarField::Name => fm.name = Some(joined),
                    ScalarField::Description => fm.description = Some(joined),
                    ScalarField::Ignored => {}
                }
                buf.clear();
            }
            *block = ActiveBlock::None;
        };

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = idx + 2; // line 1 is opening `---`
        let indent = raw_line.chars().take_while(|&c| c == ' ').count();
        let trimmed = raw_line.trim();

        // Handle active multiline block scalar
        if let ActiveBlock::BlockScalar { base_indent, .. } = block {
            if trimmed.is_empty() {
                block_buf.push(String::new());
                continue;
            }
            if raw_line.starts_with('\t') {
                issues.push(LintIssue {
                    severity: LintSeverity::Error,
                    code: "malformed_frontmatter".to_string(),
                    message: "tab indentation is not valid in YAML frontmatter".to_string(),
                    line: Some(line_no),
                });
                flush_block(&mut block, &mut block_buf, &mut fm);
                continue;
            }
            if indent > base_indent {
                // Preserve full leading whitespace so minimum common indentation
                // can be stripped accurately when the block scalar finishes.
                block_buf.push(raw_line.to_string());
                continue;
            }
            flush_block(&mut block, &mut block_buf, &mut fm);
        }

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if raw_line.starts_with('\t') {
            issues.push(LintIssue {
                severity: LintSeverity::Error,
                code: "malformed_frontmatter".to_string(),
                message: "tab indentation is not valid in YAML frontmatter".to_string(),
                line: Some(line_no),
            });
            continue;
        }

        // Handle active unknown nested YAML block
        if let ActiveBlock::SkipNested { base_indent } = block {
            if indent > base_indent {
                continue;
            }
            block = ActiveBlock::None;
        }

        // Handle active triggers YAML block sequence (`- item`)
        if block == ActiveBlock::TriggersList {
            if let Some(rest) = trimmed.strip_prefix('-') {
                if rest.is_empty() || rest.starts_with(' ') {
                    let val_raw = strip_unquoted_comment(rest.trim());
                    match parse_yaml_scalar(val_raw) {
                        Ok(item) => {
                            let item = item.trim().to_string();
                            if !item.is_empty() {
                                fm.triggers.push(item);
                            }
                        }
                        Err(msg) => issues.push(LintIssue {
                            severity: LintSeverity::Error,
                            code: "malformed_frontmatter".to_string(),
                            message: msg,
                            line: Some(line_no),
                        }),
                    }
                    continue;
                }
            }
            block = ActiveBlock::None;
        }

        // Stray top-level list item without an active list key
        if indent == 0 && (trimmed == "-" || trimmed.starts_with("- ")) {
            issues.push(LintIssue {
                severity: LintSeverity::Error,
                code: "malformed_frontmatter".to_string(),
                message: "unexpected list item without a preceding key".to_string(),
                line: Some(line_no),
            });
            continue;
        }

        let Some((raw_key, raw_val)) = split_yaml_key_value(trimmed) else {
            issues.push(LintIssue {
                severity: LintSeverity::Error,
                code: "malformed_frontmatter".to_string(),
                message: format!("expected 'key: value' entry, found '{trimmed}'"),
                line: Some(line_no),
            });
            continue;
        };

        let key = raw_key.trim();
        if key.is_empty() {
            issues.push(LintIssue {
                severity: LintSeverity::Error,
                code: "malformed_frontmatter".to_string(),
                message: "frontmatter key cannot be empty".to_string(),
                line: Some(line_no),
            });
            continue;
        }

        let canonical_key = normalize_frontmatter_key(key);
        if indent == 0 && !seen_keys.insert(canonical_key.clone()) {
            issues.push(LintIssue {
                severity: LintSeverity::Warning,
                code: "duplicate_frontmatter_key".to_string(),
                message: format!("duplicate frontmatter key '{key}'"),
                line: Some(line_no),
            });
        }

        let val_trimmed = strip_unquoted_comment(raw_val.trim());

        // Check YAML block scalar indicators (`|`, `|-`, `|+`, `>`, `>-`, `>+`)
        if matches!(val_trimmed, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
            let folded = val_trimmed.starts_with('>');
            let field = match canonical_key.as_str() {
                "name" => ScalarField::Name,
                "description" => ScalarField::Description,
                _ => ScalarField::Ignored,
            };
            block = ActiveBlock::BlockScalar {
                key: field,
                folded,
                base_indent: indent,
            };
            block_buf.clear();
            continue;
        }

        match canonical_key.as_str() {
            "name" => {
                if val_trimmed.is_empty() {
                    fm.name = Some(String::new());
                } else {
                    match parse_yaml_scalar(val_trimmed) {
                        Ok(v) => fm.name = Some(v),
                        Err(msg) => issues.push(LintIssue {
                            severity: LintSeverity::Error,
                            code: "malformed_frontmatter".to_string(),
                            message: msg,
                            line: Some(line_no),
                        }),
                    }
                }
            }
            "description" => {
                if val_trimmed.is_empty() {
                    fm.description = Some(String::new());
                } else {
                    match parse_yaml_scalar(val_trimmed) {
                        Ok(v) => fm.description = Some(v),
                        Err(msg) => issues.push(LintIssue {
                            severity: LintSeverity::Error,
                            code: "malformed_frontmatter".to_string(),
                            message: msg,
                            line: Some(line_no),
                        }),
                    }
                }
            }
            "triggers" => {
                if val_trimmed.is_empty() {
                    block = ActiveBlock::TriggersList;
                } else if val_trimmed.starts_with('[') {
                    match parse_yaml_flow_list(val_trimmed) {
                        Ok(items) => fm.triggers.extend(items),
                        Err(msg) => issues.push(LintIssue {
                            severity: LintSeverity::Error,
                            code: "malformed_frontmatter".to_string(),
                            message: msg,
                            line: Some(line_no),
                        }),
                    }
                } else {
                    match parse_yaml_scalar(val_trimmed) {
                        Ok(single) => {
                            let s = single.trim().to_string();
                            if !s.is_empty() {
                                fm.triggers.push(s);
                            }
                        }
                        Err(msg) => issues.push(LintIssue {
                            severity: LintSeverity::Error,
                            code: "malformed_frontmatter".to_string(),
                            message: msg,
                            line: Some(line_no),
                        }),
                    }
                }
            }
            "user_invocable" => match parse_yaml_bool(val_trimmed) {
                Ok(b) => fm.user_invocable = Some(b),
                Err(msg) => issues.push(LintIssue {
                    severity: LintSeverity::Error,
                    code: "malformed_frontmatter".to_string(),
                    message: format!("invalid boolean for '{key}': {msg}"),
                    line: Some(line_no),
                }),
            },
            "disable_model_invocation" => match parse_yaml_bool(val_trimmed) {
                Ok(b) => fm.disable_model_invocation = Some(b),
                Err(msg) => issues.push(LintIssue {
                    severity: LintSeverity::Error,
                    code: "malformed_frontmatter".to_string(),
                    message: format!("invalid boolean for '{key}': {msg}"),
                    line: Some(line_no),
                }),
            },
            _ => {
                if val_trimmed.is_empty() {
                    block = ActiveBlock::SkipNested {
                        base_indent: indent,
                    };
                } else if val_trimmed.starts_with('[') {
                    if let Err(msg) = parse_yaml_flow_list(val_trimmed) {
                        issues.push(LintIssue {
                            severity: LintSeverity::Error,
                            code: "malformed_frontmatter".to_string(),
                            message: msg,
                            line: Some(line_no),
                        });
                    }
                } else if let Err(msg) = parse_yaml_scalar(val_trimmed) {
                    issues.push(LintIssue {
                        severity: LintSeverity::Error,
                        code: "malformed_frontmatter".to_string(),
                        message: msg,
                        line: Some(line_no),
                    });
                }
            }
        }
    }

    flush_block(&mut block, &mut block_buf, &mut fm);
    fm
}

fn normalize_frontmatter_key(key: &str) -> String {
    match key.trim().to_ascii_lowercase().as_str() {
        "user-invocable" | "user_invocable" => "user_invocable".to_string(),
        "disable-model-invocation" | "disable_model_invocation" => {
            "disable_model_invocation".to_string()
        }
        other => other.to_string(),
    }
}

fn split_yaml_key_value(line: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch == ':' && !in_single && !in_double {
            let rest = &line[idx + 1..];
            if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                return Some((&line[..idx], rest));
            }
        }
    }
    None
}

fn strip_unquoted_comment(val: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = true;
    for (idx, ch) in val.char_indices() {
        if escaped {
            escaped = false;
            prev_ws = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            prev_ws = false;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            prev_ws = false;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            prev_ws = false;
            continue;
        }
        if ch == '#' && !in_single && !in_double && prev_ws {
            return val[..idx].trim_end();
        }
        prev_ws = ch.is_whitespace();
    }
    val.trim_end()
}

fn parse_yaml_scalar(val: &str) -> Result<String, String> {
    let trimmed = val.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.char_indices();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some((_, 'n')) => out.push('\n'),
                    Some((_, 'r')) => out.push('\r'),
                    Some((_, 't')) => out.push('\t'),
                    Some((_, '"')) => out.push('"'),
                    Some((_, '\\')) => out.push('\\'),
                    Some((_, other)) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => return Err("dangling escape in double-quoted string".to_string()),
                }
            } else if ch == '"' {
                let trailing = &rest[idx + ch.len_utf8()..];
                if !trailing.trim().is_empty() {
                    return Err(format!(
                        "unexpected trailing characters after closing double quote: '{}'",
                        trailing.trim()
                    ));
                }
                return Ok(out);
            } else {
                out.push(ch);
            }
        }
        return Err("unterminated double-quoted string".to_string());
    }

    if let Some(rest) = trimmed.strip_prefix('\'') {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.char_indices().peekable();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\'' {
                if let Some(&(_, '\'')) = chars.peek() {
                    chars.next();
                    out.push('\'');
                } else {
                    let trailing = &rest[idx + ch.len_utf8()..];
                    if !trailing.trim().is_empty() {
                        return Err(format!(
                            "unexpected trailing characters after closing single quote: '{}'",
                            trailing.trim()
                        ));
                    }
                    return Ok(out);
                }
            } else {
                out.push(ch);
            }
        }
        return Err("unterminated single-quoted string".to_string());
    }

    Ok(trimmed.to_string())
}

fn parse_yaml_flow_list(val: &str) -> Result<Vec<String>, String> {
    let trimmed = val.trim();
    let Some(rest) = trimmed.strip_prefix('[') else {
        return Err("expected '[' at start of flow list".to_string());
    };
    let Some(inner) = rest.strip_suffix(']') else {
        return Err("unterminated YAML flow list (missing ']')".to_string());
    };

    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in inner.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            cur.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            cur.push(ch);
            continue;
        }
        if ch == ',' && !in_single && !in_double {
            let piece = cur.trim();
            if !piece.is_empty() {
                let parsed = parse_yaml_scalar(piece)?;
                if !parsed.trim().is_empty() {
                    items.push(parsed.trim().to_string());
                }
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }

    if in_single || in_double {
        return Err("unterminated quote inside YAML flow list".to_string());
    }

    let tail = cur.trim();
    if !tail.is_empty() {
        let parsed = parse_yaml_scalar(tail)?;
        if !parsed.trim().is_empty() {
            items.push(parsed.trim().to_string());
        }
    }

    Ok(items)
}

fn parse_yaml_bool(val: &str) -> Result<bool, String> {
    let scalar = parse_yaml_scalar(val)?;
    match scalar.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Ok(true),
        "false" | "no" | "off" => Ok(false),
        other => Err(format!("expected true/false, got '{other}'")),
    }
}

fn dedent_yaml_block_lines(lines: &[String]) -> Vec<String> {
    let min_indent = lines
        .iter()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.chars().take_while(|&c| c == ' ').count())
        .min()
        .unwrap_or(0);

    lines
        .iter()
        .map(|line| {
            if line.trim().is_empty() {
                String::new()
            } else {
                line[min_indent.min(line.len())..].to_string()
            }
        })
        .collect()
}

fn fold_yaml_block_lines(lines: &[String]) -> String {
    let mut out = String::new();
    let mut prev_blank = false;
    let mut prev_indented = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !out.is_empty() && !prev_blank {
                out.push('\n');
            }
            prev_blank = true;
            prev_indented = false;
        } else {
            let is_indented = line.starts_with(' ');
            if !out.is_empty() {
                if prev_blank || is_indented || prev_indented {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            if is_indented {
                out.push_str(line.trim_end());
            } else {
                out.push_str(trimmed);
            }
            prev_blank = false;
            prev_indented = is_indented;
        }
    }
    out
}

fn flag_duplicate_skill_names(skills: &mut [DiscoveredSkill]) {
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, skill) in skills.iter().enumerate() {
        if let Some(name) = skill
            .frontmatter
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            by_name
                .entry(name.to_ascii_lowercase())
                .or_default()
                .push(idx);
        }
    }

    for indices in by_name.values() {
        if indices.len() < 2 {
            continue;
        }
        let paths: Vec<String> = indices.iter().map(|&i| skills[i].path.clone()).collect();
        for &idx in indices {
            let name = skills[idx]
                .frontmatter
                .name
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_string();
            let others: Vec<&str> = paths
                .iter()
                .filter(|p| p.as_str() != skills[idx].path.as_str())
                .map(String::as_str)
                .collect();
            skills[idx].issues.push(LintIssue {
                severity: LintSeverity::Error,
                code: "duplicate_skill_name".to_string(),
                message: format!(
                    "duplicate skill name '{}' also defined at: {}",
                    name,
                    others.join(", ")
                ),
                line: Some(1),
            });
        }
    }
}

fn uri_scheme_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:").expect("valid URI scheme regex"))
}

fn lint_broken_relative_links(
    body: &str,
    body_start_line: usize,
    skill_dir: &Path,
    issues: &mut Vec<LintIssue>,
) {
    let links = extract_markdown_links(body, body_start_line);
    for (line_no, raw_target) in links {
        let Some(rel_path) = extract_relative_link_path(&raw_target) else {
            continue;
        };
        let resolved = normalize_lexical_path(&skill_dir.join(&rel_path));
        if resolved.exists() {
            continue;
        }
        if rel_path.contains('%') {
            if let Some(decoded) = percent_decode_utf8(&rel_path) {
                if !decoded.contains('\0') {
                    let resolved_decoded = normalize_lexical_path(&skill_dir.join(&decoded));
                    if resolved_decoded.exists() {
                        continue;
                    }
                }
            }
        }
        issues.push(LintIssue {
            severity: LintSeverity::Error,
            code: "broken_relative_link".to_string(),
            message: format!(
                "broken relative markdown link '{}' (resolved '{}' does not exist)",
                raw_target,
                resolved.display()
            ),
            line: Some(line_no),
        });
    }
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extract `(1-based line number, raw link target)` pairs from markdown text,
/// skipping fenced code blocks (` ``` ` / `~~~`), HTML comments (`<!-- ... -->`),
/// and inline code spans (`` `...` ``).
fn extract_markdown_links(body: &str, body_start_line: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut in_fence: Option<(char, usize)> = None;
    let mut in_html_comment = false;

    for (offset, line) in body.lines().enumerate() {
        let line_no = body_start_line + offset;
        let trimmed = line.trim_start();

        if let Some((fence_ch, fence_len)) = in_fence {
            let run = trimmed.chars().take_while(|&c| c == fence_ch).count();
            if run >= fence_len && trimmed[run..].trim().is_empty() {
                in_fence = None;
            }
            continue;
        }

        if !in_html_comment {
            if let Some(fence) = detect_fence_open(trimmed) {
                in_fence = Some(fence);
                continue;
            }
        }

        let visible = strip_html_comments_from_line(line, &mut in_html_comment);
        if !visible.trim().is_empty() {
            extract_links_from_line(&visible, line_no, &mut out);
        }
    }

    out
}

/// Strip `<!-- ... -->` HTML comment regions from a single line while tracking multi-line
/// comment state and leaving inline code spans untouched.
fn strip_html_comments_from_line(line: &str, in_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if *in_comment {
            if let Some(pos) = line[i..].find("-->") {
                i += pos + 3;
                *in_comment = false;
            } else {
                break;
            }
            continue;
        }

        // Preserve inline code spans verbatim so `<!--` inside backticks does not open a comment.
        if bytes[i] == b'`' {
            let start = i;
            while i < len && bytes[i] == b'`' {
                i += 1;
            }
            let tick_len = i - start;
            let mut scan = i;
            let mut closed = false;
            while scan < len {
                if bytes[scan] == b'`' {
                    let close_start = scan;
                    while scan < len && bytes[scan] == b'`' {
                        scan += 1;
                    }
                    if scan - close_start == tick_len {
                        out.push_str(&line[start..scan]);
                        i = scan;
                        closed = true;
                        break;
                    }
                } else {
                    scan += 1;
                }
            }
            if !closed {
                out.push_str(&line[start..start + tick_len]);
                i = start + tick_len;
            }
            continue;
        }

        if line[i..].starts_with("<!--") {
            *in_comment = true;
            i += 4;
            continue;
        }

        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn detect_fence_open(trimmed: &str) -> Option<(char, usize)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count >= 3 {
        Some((first, count))
    } else {
        None
    }
}

fn extract_links_from_line(line: &str, line_no: usize, out: &mut Vec<(usize, String)>) {
    let chars: Vec<char> = line.chars().collect();
    let len = chars.len();
    let mut i = 0usize;

    while i < len {
        // Skip inline code spans (`...`, ``...``). If a backtick run has no matching
        // closing run on this line, treat it as literal text and keep scanning!
        if chars[i] == '`' {
            let tick_start = i;
            let mut scan = i;
            while scan < len && chars[scan] == '`' {
                scan += 1;
            }
            let tick_len = scan - tick_start;
            let mut found_close = false;
            while scan < len {
                if chars[scan] == '`' {
                    let close_start = scan;
                    while scan < len && chars[scan] == '`' {
                        scan += 1;
                    }
                    if scan - close_start == tick_len {
                        i = scan;
                        found_close = true;
                        break;
                    }
                } else {
                    scan += 1;
                }
            }
            if !found_close {
                i = tick_start + tick_len;
            }
            continue;
        }

        if chars[i] == '\\' {
            i += 2;
            continue;
        }

        if chars[i] == '[' {
            // Find matching closing `]`
            let mut j = i + 1;
            let mut bracket_depth = 1usize;
            while j < len && bracket_depth > 0 {
                if chars[j] == '\\' {
                    j += 2;
                    continue;
                }
                if chars[j] == '[' {
                    bracket_depth += 1;
                } else if chars[j] == ']' {
                    bracket_depth -= 1;
                }
                j += 1;
            }
            if bracket_depth == 0 && j < len && chars[j] == '(' {
                let mut k = j + 1;
                let mut paren_depth = 1usize;
                while k < len && paren_depth > 0 {
                    if chars[k] == '\\' {
                        k += 2;
                        continue;
                    }
                    if chars[k] == '(' {
                        paren_depth += 1;
                    } else if chars[k] == ')' {
                        paren_depth -= 1;
                    }
                    k += 1;
                }
                if paren_depth == 0 {
                    let target: String = chars[j + 1..k - 1].iter().collect();
                    let target = target.trim().to_string();
                    if !target.is_empty() {
                        out.push((line_no, target));
                    }
                    i = k;
                    continue;
                }
            }
        }

        i += 1;
    }
}

fn extract_relative_link_path(raw_target: &str) -> Option<String> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Unwrap `<path with spaces>` or strip trailing title (`./foo.md "Title"`).
    let dest = if let Some(rest) = trimmed.strip_prefix('<') {
        rest.split('>').next()?.trim()
    } else {
        trimmed.split_whitespace().next()?
    };

    // Strip `#fragment` and `?query`.
    let no_frag = dest.split('#').next().unwrap_or("");
    let path_part = no_frag.split('?').next().unwrap_or("").trim();

    if path_part.is_empty() {
        return None;
    }
    if path_part.starts_with('/') || path_part.starts_with("//") {
        return None;
    }
    if uri_scheme_regex().is_match(path_part) {
        return None;
    }

    Some(path_part.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SKILL_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_skills_root(label: &str) -> PathBuf {
        let seq = SKILL_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agentmem-skills-unit-{}-{}-{seq}",
            label,
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn parses_valid_frontmatter_including_multiline_and_triggers() {
        let md = r#"---
name: rust-clippy-audit
description: >
  Audit Rust crates with clippy pedantic lints
  and zero unsafe guarantees.
triggers:
  - cargo clippy
  - lint warnings
user_invocable: true
disable-model-invocation: false
metadata:
  owner: platform
---

# Rust Clippy Audit

Run `cargo clippy --all-targets -- -D warnings`.
"#;
        let (fm, body, body_line, issues) = parse_skill_markdown(md);
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
        assert_eq!(fm.name.as_deref(), Some("rust-clippy-audit"));
        assert_eq!(
            fm.description.as_deref(),
            Some("Audit Rust crates with clippy pedantic lints and zero unsafe guarantees.")
        );
        assert_eq!(fm.triggers, vec!["cargo clippy", "lint warnings"]);
        assert_eq!(fm.user_invocable, Some(true));
        assert_eq!(fm.disable_model_invocation, Some(false));
        assert!(body.contains("# Rust Clippy Audit"));
        assert_eq!(body_line, 14);
    }

    #[test]
    fn malformed_frontmatter_never_panics_and_reports_lint_errors() {
        let unterminated = "---\nname: broken\ndescription: missing closing fence\n";
        let (_, _, _, issues1) = parse_skill_markdown(unterminated);
        assert!(issues1.iter().any(|i| i.code == "unterminated_frontmatter"));

        let bad_syntax = "---\nname: \"unclosed\nnot_a_key_value_line\n\ttab_bad: true\ntriggers: [a, b\nuser_invocable: maybe\n---\nbody\n";
        let (_, _, _, issues2) = parse_skill_markdown(bad_syntax);
        assert!(
            issues2
                .iter()
                .filter(|i| i.code == "malformed_frontmatter")
                .count()
                >= 4,
            "expected multiple malformed_frontmatter errors, got {issues2:?}"
        );
    }

    #[test]
    fn scan_catches_broken_links_duplicates_budget_warning_and_ignores_code_blocks() {
        let root = temp_skills_root("lint");
        let dir_a = root.join(".claude").join("skills").join("alpha");
        let dir_b = root.join(".codex").join("skills").join("alpha-copy");
        let dir_c = root.join(".agents").join("skills").join("broken-fm");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();
        fs::create_dir_all(&dir_c).unwrap();

        fs::write(dir_a.join("guide.md"), "# Guide\n").unwrap();

        let long_desc = "a".repeat(320);
        fs::write(
            dir_a.join("SKILL.md"),
            format!(
                "---\nname: shared-skill\ndescription: {long_desc}\ntriggers: [audit, check]\n---\n\nSee [valid](./guide.md#top), [missing](./nope.md), [web](https://example.com), and `[ignored](./code-fake.md)`.\n\n```md\n[also-ignored](./fence-fake.md)\n```\n"
            ),
        )
        .unwrap();

        fs::write(
            dir_b.join("skill.md"),
            "---\nname: shared-skill\ndescription: Duplicate skill definition.\n---\n\nBody text.\n",
        )
        .unwrap();

        fs::write(
            dir_c.join("SKILL.md"),
            "---\nname: unterminated\ndescription: oops\n",
        )
        .unwrap();

        let report = scan_skills(
            &[
                root.join(".claude").join("skills"),
                root.join(".codex").join("skills"),
                root.join(".agents").join("skills"),
            ],
            &ScanOptions::default(),
        );

        assert_eq!(report.total_skills, 3);
        let alpha = report
            .skills
            .iter()
            .find(|s| s.path.contains("alpha/SKILL.md") || s.path.contains("alpha\\SKILL.md"))
            .unwrap();
        assert_eq!(alpha.agent, Some(AgentKind::ClaudeCode));
        assert!(alpha.issues.iter().any(
            |i| i.code == "description_budget_exceeded" && i.severity == LintSeverity::Warning
        ));
        assert_eq!(
            alpha
                .issues
                .iter()
                .filter(|i| i.code == "broken_relative_link")
                .count(),
            1
        );
        assert!(
            alpha
                .issues
                .iter()
                .any(|i| i.code == "duplicate_skill_name" && i.severity == LintSeverity::Error)
        );

        let broken = report
            .skills
            .iter()
            .find(|s| s.path.contains("broken-fm"))
            .unwrap();
        assert!(
            broken
                .issues
                .iter()
                .any(|i| i.code == "unterminated_frontmatter")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn skill_ranker_weights_name_3x_and_triggers_2x_above_body_mentions() {
        let root = temp_skills_root("rank");
        let s1 = root.join("postgres-migrations");
        let s2 = root.join("react-components");
        let s3 = root.join("rust-benchmarking");
        fs::create_dir_all(&s1).unwrap();
        fs::create_dir_all(&s2).unwrap();
        fs::create_dir_all(&s3).unwrap();

        fs::write(
            s1.join("SKILL.md"),
            "---\nname: postgres-migrations\ndescription: Zero-downtime PostgreSQL schema migrations and lock checks.\ntriggers: [postgres, sql schema, ddl migration]\n---\n\nAlways run expand-and-contract migrations with lock_timeout set.\n",
        )
        .unwrap();

        fs::write(
            s2.join("SKILL.md"),
            "---\nname: react-components\ndescription: Build accessible React UI components and hooks.\ntriggers: [react, jsx, frontend]\n---\n\nWhen working on a frontend migration from class components to hooks, verify memoization.\n",
        )
        .unwrap();

        fs::write(
            s3.join("SKILL.md"),
            "---\nname: rust-benchmarking\ndescription: Profile Rust hot paths and allocation overhead.\ntriggers: [criterion, flamegraph, perf]\n---\n\nMeasure allocations before optimizing.\n",
        )
        .unwrap();

        let ranked = rank_skills(
            "Plan a safe postgres sql schema migration without table locks",
            std::slice::from_ref(&root),
            5,
            &ScanOptions::default(),
        );
        assert!(!ranked.results.is_empty());
        assert_eq!(ranked.results[0].name, "postgres-migrations");
        assert!(ranked.results[0].name_score > 0.0);
        assert!(ranked.results[0].triggers_score > 0.0);
        if ranked.results.len() > 1 {
            assert!(ranked.results[0].score > ranked.results[1].score);
        }

        // Overlapping --dir roots do not duplicate the same file or trigger false duplicate errors
        let overlap_scan = scan_skills(&[root.clone(), s1.clone()], &ScanOptions::default());
        assert_eq!(overlap_scan.total_skills, 3);
        assert_eq!(overlap_scan.error_count, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn yaml_block_scalar_keeps_indented_fences_and_relative_indent_and_rejects_trailing_quote_garbage()
     {
        // Indented `---` and `...` inside `|` block scalar must NOT close frontmatter prematurely,
        // and literal `|` must strip only the minimum common indentation.
        let md = "\
---
name: literal-block-skill
description: |
  Line one
    Indented child
  ---
  ...
    Second child
triggers:
  - yaml
---

# Body
";
        let (fm, body, _, issues) = parse_skill_markdown(md);
        assert!(issues.is_empty(), "unexpected issues: {issues:?}");
        assert_eq!(fm.name.as_deref(), Some("literal-block-skill"));
        assert_eq!(
            fm.description.as_deref(),
            Some("Line one\n  Indented child\n---\n...\n  Second child")
        );
        assert_eq!(fm.triggers, vec!["yaml"]);
        assert!(body.contains("# Body"));

        // Malformed trailing characters after closing quotes must be rejected
        let bad_quotes = "\
---
name: \"foo\" bar \"baz\"
description: 'ok' trailing 'nope'
---

Body
";
        let (_, _, _, bad_issues) = parse_skill_markdown(bad_quotes);
        assert_eq!(
            bad_issues
                .iter()
                .filter(|i| i.code == "malformed_frontmatter")
                .count(),
            2,
            "expected two malformed_frontmatter errors, got {bad_issues:?}"
        );
    }

    #[test]
    fn link_checker_handles_unmatched_backtick_html_comments_percent_escapes_and_antigravity_agent()
    {
        let root = temp_skills_root("links-edge");
        let skill_dir = root
            .join(".gemini")
            .join("antigravity-cli")
            .join("skills")
            .join("link-tester");
        fs::create_dir_all(&skill_dir).unwrap();

        // Create files referenced via general `%XX` percent-escapes (`%20`, `%2B`, UTF-8 `%C3%A9`)
        fs::write(skill_dir.join("my doc+1.md"), "# Doc 1\n").unwrap();
        fs::write(skill_dir.join("café.md"), "# Cafe\n").unwrap();

        fs::write(
            skill_dir.join("SKILL.md"),
            "\
---
name: link-tester
description: Verifies link checker edge cases.
---

Valid encoded links: [doc](./my%20doc%2B1.md) and [cafe](./caf%C3%A9.md).
<!-- [ignored-single](./ghost1.md) -->
<!--
[ignored-multiline](./ghost2.md)
-->
Dangling ` backtick before [caught-after-tick](./still-missing.md) on same line.
",
        )
        .unwrap();

        let report = scan_skills(std::slice::from_ref(&root), &ScanOptions::default());
        assert_eq!(report.total_skills, 1);
        let skill = &report.skills[0];

        // `.gemini/antigravity-cli/...` resolves to AgentKind::Antigravity
        assert_eq!(skill.agent, Some(AgentKind::Antigravity));

        // Exactly ONE broken link (the one after the dangling backtick), NOT the HTML-commented
        // links and NOT the `%20`/`%2B`/`%C3%A9` encoded existing files.
        let broken: Vec<&LintIssue> = skill
            .issues
            .iter()
            .filter(|i| i.code == "broken_relative_link")
            .collect();
        assert_eq!(broken.len(), 1, "expected 1 broken link, got {broken:?}");
        assert!(broken[0].message.contains("./still-missing.md"));
        assert_eq!(broken[0].line, Some(11));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn scan_allows_home_contained_symlink_root_skips_trash_and_rejects_descendant_symlinks() {
        use std::os::unix::fs::symlink;

        let base = temp_skills_root("home-symlink");
        let home = base.join("home");
        let infra_skills = home.join("dotfiles").join("infra").join("skills");
        let real_skill_dir = infra_skills.join("alpha");
        let trash_dup_dir = infra_skills.join(".trash").join("alpha-old");
        let outside_skill_dir = base.join("outside-secret-skill");

        fs::create_dir_all(&real_skill_dir).unwrap();
        fs::create_dir_all(&trash_dup_dir).unwrap();
        fs::create_dir_all(&outside_skill_dir).unwrap();

        let skill_md = "---\nname: alpha\ndescription: Valid alpha skill.\n---\n\n# Alpha\n";
        fs::write(real_skill_dir.join("SKILL.md"), skill_md).unwrap();
        // Duplicate skill inside `.trash/` must be skipped and cause 0 duplicate errors.
        fs::write(trash_dup_dir.join("SKILL.md"), skill_md).unwrap();
        // Descendant symlink pointing outside `$HOME` must never be followed.
        fs::write(
            outside_skill_dir.join("SKILL.md"),
            "---\nname: escaped\ndescription: Should never be read.\n---\n\n# Escaped\n",
        )
        .unwrap();
        symlink(&outside_skill_dir, infra_skills.join("linked-escape")).unwrap();

        // `$HOME`-contained dotfiles symlink: `~/.claude -> ~/dotfiles/infra`
        symlink(home.join("dotfiles").join("infra"), home.join(".claude")).unwrap();
        let claude_skills = home.join(".claude").join("skills");

        let report = scan_skills_with_home(
            std::slice::from_ref(&claude_skills),
            &ScanOptions::default(),
            &home,
        );
        assert_eq!(report.total_skills, 1, "got skills: {:?}", report.skills);
        assert_eq!(
            report.error_count, 0,
            "unexpected errors: {:?}",
            report.skills
        );
        assert_eq!(report.skills[0].display_name(), "alpha");
        assert_eq!(report.skills[0].agent, Some(AgentKind::ClaudeCode));

        // Scanning both the symlinked path and the canonical path together deduplicates cleanly.
        let overlap = scan_skills_with_home(
            &[claude_skills, infra_skills],
            &ScanOptions::default(),
            &home,
        );
        assert_eq!(overlap.total_skills, 1);
        assert_eq!(overlap.error_count, 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn scan_rejects_symlink_roots_escaping_home_prefix_collision_and_broken_symlinks() {
        use std::os::unix::fs::symlink;

        let base = temp_skills_root("escape-symlink");
        let home = base.join("alice");
        let sibling_prefix = base.join("alice-evil").join("skills").join("evil");
        let outside = base.join("outside").join("skills").join("escaped");

        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&sibling_prefix).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let skill_md = "---\nname: escaped\ndescription: Outside home.\n---\n\n# Body\n";
        fs::write(sibling_prefix.join("SKILL.md"), skill_md).unwrap();
        fs::write(outside.join("SKILL.md"), skill_md).unwrap();

        symlink(base.join("outside"), home.join(".claude")).unwrap();
        symlink(base.join("alice-evil"), home.join(".codex")).unwrap();
        symlink(base.join("does-not-exist"), home.join(".gemini")).unwrap();

        let report = scan_skills_with_home(
            &[
                home.join(".claude").join("skills"),
                home.join(".codex").join("skills"),
                home.join(".gemini").join("skills"),
            ],
            &ScanOptions::default(),
            &home,
        );
        assert_eq!(
            report.total_skills, 0,
            "escaping, prefix-collision, and broken symlink roots must yield 0 skills"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn scan_skips_trash_vcs_and_build_directories_without_false_duplicates() {
        let root = temp_skills_root("skip-dirs");
        let real_dir = root.join("live-skill");
        fs::create_dir_all(&real_dir).unwrap();
        let dup_md = "---\nname: live-skill\ndescription: Clean skill.\n---\n\n# Live\n";
        fs::write(real_dir.join("SKILL.md"), dup_md).unwrap();

        for skipped in SKIP_SKILL_DIRS {
            let skipped_skill = root.join(skipped).join("dup-copy");
            fs::create_dir_all(&skipped_skill).unwrap();
            fs::write(skipped_skill.join("SKILL.md"), dup_md).unwrap();
        }

        let report = scan_skills(std::slice::from_ref(&root), &ScanOptions::default());
        assert_eq!(report.total_skills, 1, "got skills: {:?}", report.skills);
        assert_eq!(
            report.error_count, 0,
            "unexpected errors: {:?}",
            report.skills
        );
        assert_eq!(report.skills[0].display_name(), "live-skill");

        let _ = fs::remove_dir_all(&root);
    }
}
