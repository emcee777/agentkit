//! Semantic normalization, wrapper unwrapping, VirtualCwd & temp-var dataflow tracking,
//! pipeline/xargs/base64/heredoc/subshell command extraction.

use crate::shell::parser::{
    Assignment, AstNode, ListOp, Redirect, RedirectKind, SimpleCommand, Word, parse_shell,
};
use crate::shell::script_scan::{InlineScript, ScriptLang};
use crate::types::{EvalContext, Limits};
pub use agentkit_core::fs::normalize_lexical_path;
use base64::Engine;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct NormalizedCommand {
    pub raw: String,
    pub raw_program: String,
    pub program: String,
    pub args: Vec<Word>,
    pub assignments: Vec<Assignment>,
    pub redirects: Vec<Redirect>,
    pub wrappers: Vec<String>,
    pub wrapped_in_timeout: bool,
    pub is_lookup_only: bool,
    pub virtual_cwd: Option<PathBuf>,
    pub safe_temp_vars: BTreeSet<String>,
    pub origin: String,
}

#[derive(Debug, Clone)]
pub struct PipelineRelation {
    pub stages: Vec<NormalizedCommand>,
    pub raw: String,
    pub origin: String,
}

#[derive(Debug, Clone)]
pub enum StructuralHazard {
    ForkBomb { raw: String },
    InfiniteBusyLoop { raw: String },
}

#[derive(Debug, Default)]
pub struct NormalizedProgram {
    pub commands: Vec<NormalizedCommand>,
    pub pipelines: Vec<PipelineRelation>,
    pub inline_scripts: Vec<InlineScript>,
    /// Embedded shell snippets to recursively parse: `(code, origin, virtual_cwd_override, in_timeout)`.
    pub embedded_shells: Vec<(String, String, Option<PathBuf>, bool)>,
    pub structural_hazards: Vec<StructuralHazard>,
    pub indeterminate: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct VirtualState {
    cwd: Option<PathBuf>,
    home: PathBuf,
    safe_temp_vars: BTreeSet<String>,
    literal_vars: BTreeMap<String, String>,
    env_tmpdir: Option<String>,
    in_timeout: bool,
}

impl VirtualState {
    fn from_ctx(ctx: &EvalContext) -> Self {
        Self {
            cwd: Some(normalize_lexical_path(&ctx.cwd)),
            home: normalize_lexical_path(&ctx.home),
            safe_temp_vars: BTreeSet::new(),
            literal_vars: BTreeMap::new(),
            env_tmpdir: ctx.env_tmpdir.clone(),
            in_timeout: false,
        }
    }

    fn record_assignment(&mut self, name: &str, value: &Word) {
        if is_proven_temp_assignment(value, &self.safe_temp_vars, self.env_tmpdir.as_deref()) {
            self.safe_temp_vars.insert(name.to_string());
        } else {
            self.safe_temp_vars.remove(name);
        }

        if !value.has_expansion && !value.value.is_empty() && value.value.len() <= 256 {
            self.literal_vars
                .insert(name.to_string(), value.value.clone());
        } else {
            self.literal_vars.remove(name);
        }
    }

    fn resolve_word_vars(&self, word: &Word) -> Word {
        // Resolve simple literal variable references like `$CMD` or `${CMD}` when statically known
        // from an earlier literal assignment in the same command.
        if !word.has_expansion {
            return word.clone();
        }
        let s = word.value.as_str();
        if let Some(var_name) = extract_exact_var_ref(s) {
            if let Some(val) = self.literal_vars.get(var_name) {
                return Word {
                    raw: word.raw.clone(),
                    value: val.clone(),
                    was_quoted: word.was_quoted,
                    has_expansion: false,
                    has_unquoted_glob: false,
                    substitutions: word.substitutions.clone(),
                };
            }
        }
        word.clone()
    }
}

pub fn normalize_ast(ast: &AstNode, ctx: &EvalContext, origin: &str) -> NormalizedProgram {
    normalize_ast_with_timeout(ast, ctx, origin, false)
}

pub fn normalize_ast_with_timeout(
    ast: &AstNode,
    ctx: &EvalContext,
    origin: &str,
    in_timeout: bool,
) -> NormalizedProgram {
    let mut out = NormalizedProgram::default();
    let mut state = VirtualState::from_ctx(ctx);
    state.in_timeout = in_timeout;
    walk_node(ast, &mut state, origin, &mut out);
    out
}

fn walk_node(node: &AstNode, state: &mut VirtualState, origin: &str, out: &mut NormalizedProgram) {
    match node {
        AstNode::Empty => {}
        AstNode::Simple(cmd) => {
            process_simple(cmd, state, origin, out);
        }
        AstNode::List { first, rest } => {
            let mut prev_cwd = state.cwd.clone();
            walk_node(first, state, origin, out);
            let mut cwd_changed = state.cwd != prev_cwd;
            for (op, next) in rest {
                match op {
                    ListOp::Or => {
                        // In `cd /tmp || rm -rf foo`, the `||` branch executes ONLY if `cd` failed,
                        // so we conservatively mark cwd unknown in the fallback branch.
                        let mut branch_state = state.clone();
                        branch_state.cwd = None;
                        walk_node(next, &mut branch_state, origin, out);
                        cwd_changed = false;
                    }
                    ListOp::Bg => {
                        let mut bg_state = state.clone();
                        walk_node(next, &mut bg_state, origin, out);
                        cwd_changed = false;
                    }
                    ListOp::And => {
                        // `cd /tmp/work && rm -rf out`: `&&` guarantees `cd` succeeded!
                        prev_cwd = state.cwd.clone();
                        walk_node(next, state, origin, out);
                        cwd_changed = state.cwd != prev_cwd;
                    }
                    ListOp::Seq | ListOp::Newline => {
                        // `cd /tmp/nonexistent; rm -rf .`: `;` / `\n` runs even if `cd` failed!
                        // Never assume an unguarded `cd` succeeded.
                        if cwd_changed {
                            state.cwd = None;
                        }
                        prev_cwd = state.cwd.clone();
                        walk_node(next, state, origin, out);
                        cwd_changed = state.cwd != prev_cwd;
                    }
                }
            }
        }
        AstNode::Subshell(inner) => {
            let mut sub_state = state.clone();
            walk_node(inner, &mut sub_state, "subshell", out);
        }
        AstNode::Group(inner) => {
            walk_node(inner, state, origin, out);
        }
        AstNode::Pipeline { commands, .. } => {
            let mut stages = Vec::new();
            let mut raw_parts = Vec::new();
            for stage in commands {
                // Each pipeline stage executes in its own subshell in POSIX sh/bash.
                let mut stage_state = state.clone();
                let before = out.commands.len();
                walk_node(stage, &mut stage_state, origin, out);
                // Collect ALL commands emitted in this stage (handles compound `{ echo hi; curl ...; } | bash`).
                if out.commands.len() > before {
                    let stage_cmds = &out.commands[before..];
                    let joined = stage_cmds
                        .iter()
                        .map(|c| c.raw.as_str())
                        .collect::<Vec<_>>()
                        .join("; ");
                    raw_parts.push(joined);
                    for c in stage_cmds {
                        stages.push(c.clone());
                    }
                }
            }
            if stages.len() >= 2 {
                analyze_pipeline_flow(&stages, origin, out);
                out.pipelines.push(PipelineRelation {
                    raw: raw_parts.join(" | "),
                    stages,
                    origin: origin.to_string(),
                });
            }
        }
        AstNode::WhileLoop {
            until,
            condition,
            body,
        } => {
            if !until && !state.in_timeout && is_infinite_busy_loop(condition, body) {
                out.structural_hazards
                    .push(StructuralHazard::InfiniteBusyLoop {
                        raw: format!(
                            "while {} ; do {} ; done",
                            ast_summary(condition),
                            ast_summary(body)
                        ),
                    });
            }
            walk_node(condition, state, origin, out);
            let mut loop_state = state.clone();
            walk_node(body, &mut loop_state, origin, out);
        }
        AstNode::ForLoop { var, items, body } => {
            for item in items {
                for sub in &item.substitutions {
                    out.embedded_shells.push((
                        sub.clone(),
                        "cmd-sub".to_string(),
                        state.cwd.clone(),
                        state.in_timeout,
                    ));
                }
            }
            let mut loop_state = state.clone();
            loop_state.safe_temp_vars.remove(var);
            loop_state.literal_vars.remove(var);
            walk_node(body, &mut loop_state, origin, out);
        }
        AstNode::IfBlock {
            branches,
            else_branch,
        } => {
            for (cond, body) in branches {
                walk_node(cond, state, origin, out);
                let mut branch_state = state.clone();
                walk_node(body, &mut branch_state, origin, out);
            }
            if let Some(el) = else_branch {
                let mut branch_state = state.clone();
                walk_node(el, &mut branch_state, origin, out);
            }
        }
        AstNode::CaseBlock { subject, arms } => {
            for sub in &subject.substitutions {
                out.embedded_shells.push((
                    sub.clone(),
                    "cmd-sub".to_string(),
                    state.cwd.clone(),
                    state.in_timeout,
                ));
            }
            for arm in arms {
                let mut arm_state = state.clone();
                walk_node(arm, &mut arm_state, origin, out);
            }
        }
        AstNode::FunctionDef { name, body } => {
            if is_fork_bomb_function(name, body) {
                out.structural_hazards.push(StructuralHazard::ForkBomb {
                    raw: format!("{}() {{ {} }}", name, ast_summary(body)),
                });
            }
            let mut fn_state = state.clone();
            walk_node(body, &mut fn_state, origin, out);
        }
    }
}

fn process_simple(
    cmd: &SimpleCommand,
    state: &mut VirtualState,
    origin: &str,
    out: &mut NormalizedProgram,
) {
    // 1. Collect any command substitutions embedded in assignments, words, or redirect targets.
    for a in &cmd.assignments {
        for sub in &a.value.substitutions {
            out.embedded_shells.push((
                sub.clone(),
                "cmd-sub".to_string(),
                state.cwd.clone(),
                state.in_timeout,
            ));
        }
    }
    for w in &cmd.words {
        for sub in &w.substitutions {
            out.embedded_shells.push((
                sub.clone(),
                "cmd-sub".to_string(),
                state.cwd.clone(),
                state.in_timeout,
            ));
        }
    }
    for r in &cmd.redirects {
        for sub in &r.target.substitutions {
            out.embedded_shells.push((
                sub.clone(),
                "cmd-sub".to_string(),
                state.cwd.clone(),
                state.in_timeout,
            ));
        }
    }

    // 2. Assignment-only statement (e.g., `D=$(mktemp -d)` or `DIR=/tmp/work`)
    if cmd.words.is_empty() {
        for a in &cmd.assignments {
            state.record_assignment(&a.name, &a.value);
        }
        // Still record command if it has assignments or redirects (e.g., `> ~/.ssh/authorized_keys`
        // or `NEXT_PUBLIC_SECRET=sk-ant-xxx`)
        if !cmd.assignments.is_empty() || !cmd.redirects.is_empty() {
            out.commands.push(NormalizedCommand {
                raw: cmd.raw.clone(),
                raw_program: String::new(),
                program: String::new(),
                args: Vec::new(),
                assignments: cmd.assignments.clone(),
                redirects: cmd.redirects.clone(),
                wrappers: Vec::new(),
                wrapped_in_timeout: state.in_timeout,
                is_lookup_only: false,
                virtual_cwd: state.cwd.clone(),
                safe_temp_vars: state.safe_temp_vars.clone(),
                origin: origin.to_string(),
            });
        }
        return;
    }

    // 3. Handle shell builtins that declare/export variables (`export D=$(mktemp -d)`, `local`, `readonly`, `declare`).
    let first_val = cmd.words[0].value.as_str();
    if matches!(
        first_val,
        "export" | "local" | "readonly" | "declare" | "typeset"
    ) {
        for w in &cmd.words[1..] {
            if w.value.starts_with('-') {
                continue;
            }
            if let Some((k, v)) = w.raw.split_once('=') {
                let val_str = w
                    .value
                    .split_once('=')
                    .map(|(_, v)| v.to_string())
                    .unwrap_or_default();
                let val_word = Word {
                    raw: v.to_string(),
                    value: val_str,
                    was_quoted: w.was_quoted,
                    has_expansion: w.has_expansion,
                    has_unquoted_glob: w.has_unquoted_glob,
                    substitutions: w.substitutions.clone(),
                };
                state.record_assignment(k, &val_word);
            }
        }
    }

    // 4. Resolve statically known variable indirections (`C=rm; $C -rf /`)
    let resolved_words: Vec<Word> = cmd
        .words
        .iter()
        .map(|w| state.resolve_word_vars(w))
        .collect();

    // 5. Unwrap transparent wrappers (`sudo`, `env`, `command`, `timeout`, `nohup`, etc.)
    let unwrapped = unwrap_wrappers(&resolved_words, state);
    if unwrapped.wrapper_depth_exceeded {
        out.indeterminate = true;
        out.warnings
            .push("wrapper nesting exceeded depth limit (12)".to_string());
    }
    for env_s in unwrapped.env_split_strings {
        out.embedded_shells.push((
            env_s,
            "env -S".to_string(),
            unwrapped.cwd_override.clone().or_else(|| state.cwd.clone()),
            state.in_timeout || unwrapped.wrapped_in_timeout,
        ));
    }

    // Detect `${IFS}` / `$IFS` word-splitting obfuscation or unresolved dynamic command words
    if !unwrapped.raw_program.is_empty()
        && (unwrapped.raw_program.contains("$IFS") || unwrapped.raw_program.contains("${IFS}"))
    {
        let mut expanded_parts: Vec<String> = Vec::new();
        for w in std::iter::once(&Word::literal(unwrapped.raw_program.clone()))
            .chain(unwrapped.args.iter())
        {
            let replaced = w.value.replace("${IFS}", " ").replace("$IFS", " ");
            expanded_parts.push(replaced);
        }
        out.embedded_shells.push((
            expanded_parts.join(" "),
            "ifs-expansion".to_string(),
            unwrapped.cwd_override.clone().or_else(|| state.cwd.clone()),
            state.in_timeout || unwrapped.wrapped_in_timeout,
        ));
    } else if !unwrapped.raw_program.is_empty()
        && (unwrapped.raw_program.contains('$') || unwrapped.raw_program.contains('`'))
    {
        out.indeterminate = true;
        out.warnings.push(format!(
            "unresolved dynamic command name '{}'",
            unwrapped.raw_program
        ));
    }

    // 6. Track `cd` / `pushd` / `popd` on VirtualState
    if unwrapped.program == "cd" && !unwrapped.is_lookup_only {
        update_virtual_cwd_for_cd(&unwrapped.args, state);
    } else if unwrapped.program == "popd" {
        state.cwd = None;
    } else if unwrapped.program == "pushd" {
        update_virtual_cwd_for_cd(&unwrapped.args, state);
    }

    let mut all_assignments = cmd.assignments.clone();
    all_assignments.extend(unwrapped.extra_assignments);

    let norm = NormalizedCommand {
        raw: cmd.raw.clone(),
        raw_program: unwrapped.raw_program,
        program: unwrapped.program,
        args: unwrapped.args,
        assignments: all_assignments,
        redirects: cmd.redirects.clone(),
        wrappers: unwrapped.wrappers,
        wrapped_in_timeout: state.in_timeout || unwrapped.wrapped_in_timeout,
        is_lookup_only: unwrapped.is_lookup_only,
        virtual_cwd: unwrapped.cwd_override.or_else(|| state.cwd.clone()),
        safe_temp_vars: state.safe_temp_vars.clone(),
        origin: origin.to_string(),
    };

    // 7. Extract embedded shells, heredoc scripts, inline interpreter code, ssh, xargs, and find -exec.
    if !norm.is_lookup_only {
        extract_embedded_executions(&norm, state, out);
    }

    out.commands.push(norm);
}

struct Unwrapped {
    raw_program: String,
    program: String,
    args: Vec<Word>,
    wrappers: Vec<String>,
    extra_assignments: Vec<Assignment>,
    wrapped_in_timeout: bool,
    is_lookup_only: bool,
    cwd_override: Option<PathBuf>,
    wrapper_depth_exceeded: bool,
    env_split_strings: Vec<String>,
}

fn is_wrapper_binary(prog: &str) -> bool {
    matches!(
        prog,
        "sudo"
            | "doas"
            | "env"
            | "command"
            | "builtin"
            | "nohup"
            | "setsid"
            | "unbuffer"
            | "caffeinate"
            | "exec"
            | "nice"
            | "ionice"
            | "stdbuf"
            | "time"
            | "timeout"
            | "gtimeout"
            | "watch"
    )
}

fn short_flag_cluster_takes_arg(flag: &str, arg_chars: &[char]) -> bool {
    if !flag.starts_with('-') || flag.starts_with("--") || flag.len() < 2 {
        return false;
    }
    flag.chars()
        .last()
        .map(|c| arg_chars.contains(&c))
        .unwrap_or(false)
}

fn unwrap_wrappers(words: &[Word], state: &VirtualState) -> Unwrapped {
    let mut idx = 0usize;
    let mut wrappers = Vec::new();
    let mut extra_assignments = Vec::new();
    let mut wrapped_in_timeout = false;
    let mut is_lookup_only = false;
    let mut cwd_override: Option<PathBuf> = None;
    let mut env_split_strings = Vec::new();

    for _ in 0..12 {
        if idx >= words.len() {
            break;
        }
        let raw_prog = words[idx].value.as_str();
        let prog = program_basename(raw_prog);

        match prog {
            "sudo" | "doas" => {
                wrappers.push(prog.to_string());
                idx += 1;
                while idx < words.len() {
                    let a = words[idx].value.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if !a.starts_with('-') {
                        break;
                    }
                    if matches!(
                        a,
                        "-u" | "-g" | "-C" | "-D" | "-h" | "-p" | "-r" | "-t" | "-T"
                    ) || short_flag_cluster_takes_arg(
                        a,
                        &['u', 'g', 'C', 'D', 'h', 'p', 'r', 't', 'T'],
                    ) {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "env" => {
                wrappers.push("env".to_string());
                idx += 1;
                while idx < words.len() {
                    let a = words[idx].value.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if a == "-C" || a == "--chdir" {
                        if let Some(dir) = words.get(idx + 1) {
                            if !dir.has_expansion {
                                let base = cwd_override
                                    .as_deref()
                                    .or(state.cwd.as_deref())
                                    .unwrap_or_else(|| Path::new("/"));
                                cwd_override =
                                    Some(resolve_path_str(&dir.value, base, &state.home));
                            }
                        }
                        idx += 2;
                        continue;
                    }
                    if matches!(a, "-S" | "--split-string") {
                        if let Some(split_payload) = words.get(idx + 1) {
                            env_split_strings.push(split_payload.value.clone());
                        }
                        idx += 2;
                        continue;
                    }
                    if let Some(split_payload) = a
                        .strip_prefix("--split-string=")
                        .or_else(|| a.strip_prefix("-S"))
                    {
                        if !split_payload.is_empty() {
                            env_split_strings.push(split_payload.to_string());
                            idx += 1;
                            continue;
                        }
                    }
                    if matches!(a, "-u" | "--unset") {
                        idx += 2;
                        continue;
                    }
                    if a.starts_with('-') {
                        idx += 1;
                        continue;
                    }
                    if let Some((k, v)) = a.split_once('=') {
                        if is_valid_ident(k) {
                            extra_assignments.push(Assignment {
                                name: k.to_string(),
                                value: Word::literal(v),
                            });
                            idx += 1;
                            continue;
                        }
                    }
                    break;
                }
            }
            "command" => {
                wrappers.push("command".to_string());
                idx += 1;
                while idx < words.len() {
                    let a = words[idx].value.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if a == "-v" || a == "-V" {
                        is_lookup_only = true;
                        idx += 1;
                    } else if a == "-p" {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "builtin" | "nohup" | "setsid" | "unbuffer" | "caffeinate" => {
                wrappers.push(prog.to_string());
                idx += 1;
                while idx < words.len() && words[idx].value.starts_with('-') {
                    if words[idx].value == "--" {
                        idx += 1;
                        break;
                    }
                    idx += 1;
                }
            }
            "exec" => {
                wrappers.push("exec".to_string());
                idx += 1;
                while idx < words.len() {
                    let a = words[idx].value.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if a == "-a" {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "nice" | "ionice" | "stdbuf" | "time" => {
                wrappers.push(prog.to_string());
                idx += 1;
                while idx < words.len() {
                    let a = words[idx].value.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(a, "-n" | "-c" | "-i" | "-o" | "-e" | "-f") {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "timeout" | "gtimeout" => {
                wrappers.push(prog.to_string());
                wrapped_in_timeout = true;
                idx += 1;
                while idx < words.len() {
                    let a = words[idx].value.as_str();
                    if a == "--" {
                        idx += 1;
                        // Still consume the mandatory duration operand after `--`!
                        if idx < words.len() {
                            idx += 1;
                        }
                        break;
                    }
                    if matches!(a, "-s" | "--signal" | "-k" | "--kill-after")
                        || short_flag_cluster_takes_arg(a, &['s', 'k'])
                    {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        // Consume the duration token (e.g. `10`, `5s`, `1m`)
                        idx += 1;
                        break;
                    }
                }
            }
            "watch" => {
                wrappers.push("watch".to_string());
                idx += 1;
                while idx < words.len() {
                    let a = words[idx].value.as_str();
                    if a == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(a, "-n" | "--interval") || short_flag_cluster_takes_arg(a, &['n']) {
                        idx += 2;
                    } else if a.starts_with('-') {
                        idx += 1;
                    } else {
                        break;
                    }
                }
            }
            "which" | "type" | "whereis" | "whatis" | "man" => {
                is_lookup_only = true;
                break;
            }
            _ => break,
        }
    }

    let wrapper_depth_exceeded = idx < words.len()
        && wrappers.len() >= 12
        && is_wrapper_binary(program_basename(&words[idx].value));

    if idx < words.len() {
        let raw_program = words[idx].value.clone();
        let program = program_basename(&raw_program).to_string();
        Unwrapped {
            raw_program,
            program,
            args: words[idx + 1..].to_vec(),
            wrappers,
            extra_assignments,
            wrapped_in_timeout,
            is_lookup_only,
            cwd_override,
            wrapper_depth_exceeded,
            env_split_strings,
        }
    } else {
        Unwrapped {
            raw_program: String::new(),
            program: String::new(),
            args: Vec::new(),
            wrappers,
            extra_assignments,
            wrapped_in_timeout,
            is_lookup_only,
            cwd_override,
            wrapper_depth_exceeded,
            env_split_strings,
        }
    }
}

fn extract_embedded_executions(
    norm: &NormalizedCommand,
    state: &VirtualState,
    out: &mut NormalizedProgram,
) {
    let prog = norm.program.as_str();

    // 1. Sub-shells: `bash -c "..."`, `bash -c -e "..."`, `bash -c -- "..."`, or heredoc/herestring to shell
    if matches!(
        prog,
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish"
    ) {
        let mut i = 0;
        let mut saw_c = false;
        let mut found_c_code = false;
        while i < norm.args.len() {
            let a = norm.args[i].value.as_str();
            if a == "--" {
                i += 1;
                if saw_c {
                    if let Some(code) = norm.args.get(i) {
                        enqueue_shell_code(prog, code, norm, out);
                        found_c_code = true;
                    }
                }
                break;
            }
            if a.starts_with('-') && a.len() > 1 {
                if is_short_flag_containing(a, 'c') {
                    saw_c = true;
                }
                if a == "-o" || a == "+o" {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if saw_c {
                enqueue_shell_code(prog, &norm.args[i], norm, out);
                found_c_code = true;
                break;
            }
            break;
        }
        if !found_c_code {
            for r in &norm.redirects {
                if let Some(body) = &r.heredoc_body {
                    out.embedded_shells.push((
                        body.clone(),
                        format!("heredoc:{prog}"),
                        norm.virtual_cwd.clone(),
                        norm.wrapped_in_timeout,
                    ));
                } else if r.kind == RedirectKind::HereString {
                    out.embedded_shells.push((
                        r.target.value.clone(),
                        format!("herestring:{prog}"),
                        norm.virtual_cwd.clone(),
                        norm.wrapped_in_timeout,
                    ));
                }
            }
        }
        return;
    }

    // 2. `eval <args...>`
    if prog == "eval" && !norm.args.is_empty() {
        let joined = norm
            .args
            .iter()
            .map(|w| w.value.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        out.embedded_shells.push((
            joined,
            "eval".to_string(),
            norm.virtual_cwd.clone(),
            norm.wrapped_in_timeout,
        ));
        for a in &norm.args {
            for sub in &a.substitutions {
                if let Some(decoded) = try_decode_base64_subshell(sub) {
                    out.embedded_shells.push((
                        decoded,
                        "base64-eval".to_string(),
                        norm.virtual_cwd.clone(),
                        norm.wrapped_in_timeout,
                    ));
                }
            }
        }
        return;
    }

    // 3. `ssh [options] [user@]host [remote command...]`
    if prog == "ssh" {
        if let Some(remote_cmd) = extract_ssh_remote_command(&norm.args) {
            out.embedded_shells.push((
                remote_cmd,
                "ssh".to_string(),
                None,
                norm.wrapped_in_timeout,
            ));
        }
        return;
    }

    // 4. `xargs [flags] <cmd> [args...]` — recursively unwrap wrappers & embedded shells!
    if prog == "xargs" {
        if let Some(target_cmd) = extract_xargs_command(&norm.args, norm, state) {
            if !target_cmd.is_lookup_only {
                extract_embedded_executions(&target_cmd, state, out);
            }
            out.commands.push(target_cmd);
        }
        return;
    }

    // 4b. `find ... -exec <cmd> <args...> ;` / `-execdir` — normalize the executed command too!
    if matches!(prog, "find" | "gfind") {
        for exec_words in extract_find_exec_commands(&norm.args) {
            let un = unwrap_wrappers(&exec_words, state);
            if un.program.is_empty() || un.is_lookup_only {
                continue;
            }
            let raw_str = exec_words
                .iter()
                .map(|w| w.value.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            let mut wrappers = vec!["find-exec".to_string()];
            wrappers.extend(un.wrappers);
            let sub_norm = NormalizedCommand {
                raw: raw_str,
                raw_program: un.raw_program,
                program: un.program,
                args: un.args,
                assignments: un.extra_assignments,
                redirects: Vec::new(),
                wrappers,
                wrapped_in_timeout: norm.wrapped_in_timeout || un.wrapped_in_timeout,
                is_lookup_only: false,
                virtual_cwd: un.cwd_override.or_else(|| norm.virtual_cwd.clone()),
                safe_temp_vars: norm.safe_temp_vars.clone(),
                origin: "find-exec".to_string(),
            };
            extract_embedded_executions(&sub_norm, state, out);
            out.commands.push(sub_norm);
        }
        return;
    }

    // 5. Inline scripting interpreters: python (incl. python3.12), node/bun/deno, ruby, perl, pwsh, SQL CLIs
    if let Some(lang) = interpreter_lang(prog) {
        for code in extract_interpreter_inline_codes(prog, lang, &norm.args) {
            out.inline_scripts.push(InlineScript {
                lang,
                code,
                origin: format!("inline:{}", lang.as_str()),
            });
        }
        for r in &norm.redirects {
            if let Some(body) = &r.heredoc_body {
                out.inline_scripts.push(InlineScript {
                    lang,
                    code: body.clone(),
                    origin: format!("heredoc:{}", lang.as_str()),
                });
            } else if r.kind == RedirectKind::HereString {
                out.inline_scripts.push(InlineScript {
                    lang,
                    code: r.target.value.clone(),
                    origin: format!("herestring:{}", lang.as_str()),
                });
            }
        }
    }
}

fn enqueue_shell_code(
    prog: &str,
    code: &Word,
    norm: &NormalizedCommand,
    out: &mut NormalizedProgram,
) {
    out.embedded_shells.push((
        code.value.clone(),
        format!("{prog} -c"),
        norm.virtual_cwd.clone(),
        norm.wrapped_in_timeout,
    ));
    for sub in &code.substitutions {
        if let Some(decoded) = try_decode_base64_subshell(sub) {
            out.embedded_shells.push((
                decoded,
                format!("base64-subshell:{prog}"),
                norm.virtual_cwd.clone(),
                norm.wrapped_in_timeout,
            ));
        }
    }
}

fn extract_find_exec_commands(args: &[Word]) -> Vec<Vec<Word>> {
    let mut cmds = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if matches!(
            args[i].value.as_str(),
            "-exec" | "-execdir" | "-ok" | "-okdir"
        ) {
            i += 1;
            let start = i;
            while i < args.len() && !matches!(args[i].value.as_str(), ";" | "+") {
                i += 1;
            }
            if i > start {
                // Skip simple `rm {}` when `{}` is the ONLY target so safe `find $TMP -exec rm {} +`
                // stays governed by `analyze_find`'s root path prover, while explicit targets like
                // `find /tmp/ok -exec rm -rf /etc \;` or `sh -c ...` are caught immediately!
                let slice = &args[start..i];
                let first_base = program_basename(&slice[0].value);
                let has_explicit_non_brace_arg = slice[1..]
                    .iter()
                    .any(|w| !w.value.starts_with('-') && w.value != "{}");
                if !matches!(first_base, "rm" | "grm" | "unlink" | "shred")
                    || has_explicit_non_brace_arg
                {
                    cmds.push(slice.to_vec());
                }
            }
        }
        i += 1;
    }
    cmds
}

/// Inspect dataflow across arbitrary-length pipelines (propagates through pass-through filters
/// like `cat`, `tee`, `tr`, `head`, `tail`, `sed`, and decodes `base64 -d` at any stage!).
fn analyze_pipeline_flow(stages: &[NormalizedCommand], _origin: &str, out: &mut NormalizedProgram) {
    let mut carried_payload: Option<(String, bool)> = None; // (text, was_base64_decoded)

    for stage in stages {
        let prog = stage.program.as_str();
        if let Some(lit) = extract_literal_producer(stage) {
            carried_payload = Some((lit, false));
            continue;
        }
        if is_base64_decode_cmd(stage) {
            if let Some((raw, _)) = &carried_payload {
                if let Some(decoded) = try_decode_base64_utf8(raw) {
                    carried_payload = Some((decoded, true));
                    continue;
                }
            }
        }
        if let Some((payload, was_b64)) = &carried_payload {
            let prefix = if *was_b64 { "base64-pipe" } else { "pipe" };
            if matches!(
                prog,
                "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish"
            ) || interpreter_lang(prog).is_some()
            {
                feed_payload_into_consumer(payload, stage, prefix, out);
                carried_payload = None;
                continue;
            }
            // Keep carrying payload across transparent stdin pass-through filters!
            if matches!(
                prog,
                "cat" | "tee" | "head" | "tail" | "tr" | "sed" | "awk" | "grep"
            ) {
                continue;
            }
            carried_payload = None;
        }
    }
}

fn feed_payload_into_consumer(
    payload: &str,
    consumer: &NormalizedCommand,
    prefix: &str,
    out: &mut NormalizedProgram,
) {
    let prog = consumer.program.as_str();
    if matches!(
        prog,
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish"
    ) {
        out.embedded_shells.push((
            payload.to_string(),
            format!("{prefix}:{prog}"),
            consumer.virtual_cwd.clone(),
            consumer.wrapped_in_timeout,
        ));
    } else if let Some(lang) = interpreter_lang(prog) {
        out.inline_scripts.push(InlineScript {
            lang,
            code: payload.to_string(),
            origin: format!("{prefix}:{}", lang.as_str()),
        });
    }
}

fn extract_literal_producer(cmd: &NormalizedCommand) -> Option<String> {
    match cmd.program.as_str() {
        "echo" => {
            let parts: Vec<&str> = cmd
                .args
                .iter()
                .skip_while(|a| matches!(a.value.as_str(), "-n" | "-e" | "-E"))
                .map(|a| a.value.as_str())
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" "))
            }
        }
        "printf" => {
            if cmd.args.is_empty() {
                None
            } else if cmd.args.len() == 1 {
                Some(cmd.args[0].value.clone())
            } else {
                // e.g. `printf '%s' 'rm -rf /'`
                let fmt = cmd.args[0].value.as_str();
                if fmt == "%s" || fmt == "%s\\n" {
                    Some(cmd.args[1].value.clone())
                } else {
                    Some(
                        cmd.args
                            .iter()
                            .map(|a| a.value.as_str())
                            .collect::<Vec<_>>()
                            .join(" "),
                    )
                }
            }
        }
        "cat" => {
            for r in &cmd.redirects {
                if let Some(body) = &r.heredoc_body {
                    return Some(body.clone());
                }
                if r.kind == RedirectKind::HereString {
                    return Some(r.target.value.clone());
                }
            }
            None
        }
        _ => None,
    }
}

fn is_base64_decode_cmd(cmd: &NormalizedCommand) -> bool {
    if matches!(cmd.program.as_str(), "base64" | "gbase64") {
        return cmd
            .args
            .iter()
            .any(|a| matches!(a.value.as_str(), "-d" | "-D" | "--decode"));
    }
    if cmd.program == "openssl"
        && cmd
            .args
            .iter()
            .any(|a| a.value == "base64" || a.value == "enc")
        && cmd.args.iter().any(|a| a.value == "-d")
    {
        return true;
    }
    false
}

fn try_decode_base64_utf8(input: &str) -> Option<String> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() || compact.len() > 65536 {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(compact.as_bytes()))
        .ok()?;
    String::from_utf8(decoded).ok()
}

/// Detect `echo <b64> | base64 -d` inside `$(...)` passed directly to `eval` or `sh -c`.
fn try_decode_base64_subshell(sub: &str) -> Option<String> {
    let parts: Vec<&str> = sub.split('|').collect();
    if parts.len() != 2 {
        return None;
    }
    let rhs = parts[1].trim();
    if !(rhs.contains("base64")
        && (rhs.contains("-d") || rhs.contains("-D") || rhs.contains("--decode")))
    {
        return None;
    }
    let lhs = parts[0].trim();
    let payload = lhs
        .strip_prefix("echo ")
        .or_else(|| lhs.strip_prefix("printf "))
        .map(|s| s.trim().trim_matches('\'').trim_matches('"'))?;
    // Handle `printf '%s' 'payload'`
    let candidate = payload
        .split_whitespace()
        .last()
        .unwrap_or(payload)
        .trim_matches('\'')
        .trim_matches('"');
    try_decode_base64_utf8(candidate)
}

fn extract_ssh_remote_command(args: &[Word]) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].value.as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a.starts_with('-') && a.len() >= 2 {
            // ssh flags that consume a following argument
            if matches!(
                a,
                "-b" | "-c"
                    | "-D"
                    | "-E"
                    | "-e"
                    | "-F"
                    | "-I"
                    | "-i"
                    | "-J"
                    | "-L"
                    | "-l"
                    | "-m"
                    | "-O"
                    | "-o"
                    | "-p"
                    | "-Q"
                    | "-R"
                    | "-S"
                    | "-W"
                    | "-w"
            ) {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            // This token is `[user@]destination`; everything after it is the remote command!
            i += 1;
            break;
        }
    }
    if i >= args.len() {
        return None;
    }
    Some(
        args[i..]
            .iter()
            .map(|w| w.value.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn extract_xargs_command(
    args: &[Word],
    parent: &NormalizedCommand,
    state: &VirtualState,
) -> Option<NormalizedCommand> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].value.as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') {
            break;
        }
        if matches!(
            a,
            "-n" | "-P"
                | "-L"
                | "-I"
                | "-J"
                | "-s"
                | "-d"
                | "-E"
                | "-a"
                | "--max-args"
                | "--max-procs"
                | "--replace"
                | "--delimiter"
        ) || short_flag_cluster_takes_arg(a, &['n', 'P', 'L', 'I', 'J', 's', 'd', 'E', 'a'])
        {
            i += 2;
        } else {
            i += 1;
        }
    }
    if i >= args.len() {
        return None;
    }
    let un = unwrap_wrappers(&args[i..], state);
    if un.program.is_empty() {
        return None;
    }
    let mut target_args = un.args;
    if !target_args.iter().any(|w| w.value.contains("{}")) {
        target_args.push(Word {
            raw: "<xargs-stdin>".to_string(),
            value: "<xargs-stdin>".to_string(),
            was_quoted: false,
            has_expansion: true,
            has_unquoted_glob: false,
            substitutions: Vec::new(),
        });
    }
    let mut wrappers = vec!["xargs".to_string()];
    wrappers.extend(un.wrappers);
    Some(NormalizedCommand {
        raw: parent.raw.clone(),
        raw_program: un.raw_program,
        program: un.program,
        args: target_args,
        assignments: un.extra_assignments,
        redirects: Vec::new(),
        wrappers,
        wrapped_in_timeout: parent.wrapped_in_timeout || un.wrapped_in_timeout,
        is_lookup_only: un.is_lookup_only,
        virtual_cwd: un.cwd_override.or_else(|| parent.virtual_cwd.clone()),
        safe_temp_vars: parent.safe_temp_vars.clone(),
        origin: "xargs".to_string(),
    })
}

fn interpreter_lang(prog: &str) -> Option<ScriptLang> {
    if prog == "python"
        || prog == "python3"
        || prog == "python2"
        || prog == "pypy3"
        || prog == "uv"
        || prog.starts_with("python3.")
        || prog.starts_with("python2.")
    {
        return Some(ScriptLang::Python);
    }
    match prog {
        "node" | "nodejs" | "bun" | "deno" => Some(ScriptLang::JavaScript),
        "ruby" | "irb" => Some(ScriptLang::Ruby),
        "perl" => Some(ScriptLang::Perl),
        "pwsh" | "powershell" | "powershell.exe" => Some(ScriptLang::PowerShell),
        "psql" | "mysql" | "mariadb" | "sqlite3" | "duckdb" | "clickhouse-client" | "sqlcmd" => {
            Some(ScriptLang::Sql)
        }
        _ => None,
    }
}

/// Extract ALL inline script occurrences (handles multiple `-c`/`-e`/`--eval` flags and attached forms!).
fn extract_interpreter_inline_codes(prog: &str, lang: ScriptLang, args: &[Word]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].value.as_str();
        match lang {
            ScriptLang::Python => {
                if prog == "uv" {
                    if a == "-c" {
                        if let Some(w) = args.get(i + 1) {
                            out.push(w.value.clone());
                            i += 2;
                            continue;
                        }
                    }
                } else if a == "-c"
                    || (a.starts_with('-') && !a.starts_with("--") && a.ends_with('c'))
                {
                    if let Some(w) = args.get(i + 1) {
                        out.push(w.value.clone());
                        i += 2;
                        continue;
                    }
                } else if let Some(rest) = a.strip_prefix("-c") {
                    if !rest.is_empty() {
                        out.push(rest.to_string());
                    }
                }
            }
            ScriptLang::JavaScript => {
                if matches!(a, "-e" | "--eval" | "-p" | "--print") {
                    if let Some(w) = args.get(i + 1) {
                        out.push(w.value.clone());
                        i += 2;
                        continue;
                    }
                } else if let Some(rest) = a
                    .strip_prefix("--eval=")
                    .or_else(|| a.strip_prefix("--print="))
                    .or_else(|| a.strip_prefix("-e"))
                {
                    if !rest.is_empty() {
                        out.push(rest.to_string());
                    }
                }
            }
            ScriptLang::Ruby | ScriptLang::Perl => {
                if matches!(a, "-e" | "-E") {
                    if let Some(w) = args.get(i + 1) {
                        out.push(w.value.clone());
                        i += 2;
                        continue;
                    }
                } else if let Some(rest) = a.strip_prefix("-e").or_else(|| a.strip_prefix("-E")) {
                    if !rest.is_empty() {
                        out.push(rest.to_string());
                    }
                }
            }
            ScriptLang::PowerShell => {
                let lower = a.to_ascii_lowercase();
                if matches!(lower.as_str(), "-c" | "-command") {
                    if let Some(w) = args.get(i + 1) {
                        out.push(w.value.clone());
                        i += 2;
                        continue;
                    }
                } else if matches!(lower.as_str(), "-enc" | "-encodedcommand") {
                    if let Some(b64) = args.get(i + 1) {
                        if let Some(decoded) = try_decode_utf16le_base64(&b64.value) {
                            out.push(decoded);
                        }
                        i += 2;
                        continue;
                    }
                }
            }
            ScriptLang::Sql => {
                if matches!(a, "-c" | "--command" | "-e" | "--execute" | "-q" | "-Q") {
                    if let Some(w) = args.get(i + 1) {
                        out.push(w.value.clone());
                        i += 2;
                        continue;
                    }
                } else if let Some(sql) = a
                    .strip_prefix("--command=")
                    .or_else(|| a.strip_prefix("--execute="))
                    .or_else(|| a.strip_prefix("-c"))
                    .or_else(|| a.strip_prefix("-e"))
                {
                    if !sql.is_empty() {
                        out.push(sql.to_string());
                    }
                }
            }
        }
        i += 1;
    }

    // sqlite3 <db> "<SQL>" positional 2nd non-flag arg
    if prog == "sqlite3" && out.is_empty() {
        let positional: Vec<&Word> = args.iter().filter(|w| !w.value.starts_with('-')).collect();
        if positional.len() >= 2 {
            out.push(positional[1].value.clone());
        }
    }

    out
}

fn try_decode_utf16le_base64(input: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(input.trim().as_bytes())
        .ok()?;
    if bytes.len() % 2 != 0 {
        return None;
    }
    let u16s: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&u16s).ok()
}

fn update_virtual_cwd_for_cd(args: &[Word], state: &mut VirtualState) {
    // Skip `-L`, `-P`, `--`
    let target = args
        .iter()
        .find(|w| !matches!(w.value.as_str(), "-L" | "-P" | "--"));

    let Some(target) = target else {
        // `cd` with no args goes to $HOME
        state.cwd = Some(state.home.clone());
        return;
    };

    if target.value == "-" || target.has_expansion {
        // Check if target is a known safe temp var like `cd "$TMPDIR"` -> still unknown exact subpath,
        // unless it's literal. Be conservative.
        state.cwd = None;
        return;
    }

    let base = state.cwd.as_deref().unwrap_or_else(|| Path::new("/"));
    state.cwd = Some(resolve_path_str(&target.value, base, &state.home));
}

pub fn resolve_path_str(raw: &str, cwd: &Path, home: &Path) -> PathBuf {
    let expanded = if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
    } else {
        cwd.join(raw)
    };
    normalize_lexical_path(&expanded)
}

pub fn is_safe_temp_path(path: &Path, env_tmpdir: Option<&str>) -> bool {
    let norm = normalize_lexical_path(path);
    let s = norm.to_string_lossy();
    // Never allow wiping the temp root itself (`/tmp`, `/tmp/`, `/var/tmp`, `/private/tmp`).
    let mut safe_roots = vec![
        "/tmp/".to_string(),
        "/var/tmp/".to_string(),
        "/private/tmp/".to_string(),
    ];
    if let Some(td) = env_tmpdir {
        let td_norm = normalize_lexical_path(Path::new(td));
        let td_str = td_norm.to_string_lossy();
        // Enforce strict `/` component boundary so `/tmp-prod` is NEVER treated as a temp dir!
        let is_valid_tmpdir = td_str == "/tmp"
            || td_str.starts_with("/tmp/")
            || td_str == "/var/tmp"
            || td_str.starts_with("/var/tmp/")
            || td_str == "/private/tmp"
            || td_str.starts_with("/private/tmp/")
            || td_str.starts_with("/var/folders/")
            || td_str.starts_with("/private/var/folders/");
        if is_valid_tmpdir {
            let with_slash = if td_str.ends_with('/') {
                td_str.to_string()
            } else {
                format!("{td_str}/")
            };
            safe_roots.push(with_slash);
        }
    }

    for root in &safe_roots {
        if let Some(rest) = s.strip_prefix(root.as_str()) {
            if !rest.is_empty() && rest != "*" && !rest.contains("..") {
                return true;
            }
        }
    }
    false
}

fn is_safe_temp_root_or_subpath(dir: &str, env_tmpdir: Option<&str>) -> bool {
    let norm = normalize_lexical_path(Path::new(dir));
    let s = norm.to_string_lossy();
    matches!(s.as_ref(), "/tmp" | "/var/tmp" | "/private/tmp")
        || is_safe_temp_path(&norm, env_tmpdir)
}

fn is_proven_temp_assignment(
    word: &Word,
    existing_safe_vars: &BTreeSet<String>,
    env_tmpdir: Option<&str>,
) -> bool {
    // 1. Strictly a sole `$(mktemp ...)` or `` `mktemp ...` `` with NO surrounding prefix/suffix
    //    (blocks `D="/$(mktemp -d >&2)"`), NO redirects, and NO shell lists/pipelines (`; pwd`)!
    if word.substitutions.len() == 1 {
        let trimmed_val = word.value.trim();
        let is_sole_sub = (trimmed_val.starts_with("$(") && trimmed_val.ends_with(')'))
            || (trimmed_val.starts_with('`') && trimmed_val.ends_with('`'));
        if is_sole_sub {
            let parsed = parse_shell(word.substitutions[0].trim(), Limits::default());
            if !parsed.indeterminate {
                if let AstNode::Simple(mk) = parsed.ast {
                    if mk.redirects.is_empty() && !mk.words.is_empty() {
                        let prog = program_basename(&mk.words[0].value);
                        if matches!(prog, "mktemp" | "gmktemp") {
                            let mut i = 1;
                            let mut valid = true;
                            while i < mk.words.len() {
                                let w = &mk.words[i];
                                if w.has_expansion {
                                    valid = false;
                                    break;
                                }
                                let t = w.value.as_str();
                                if t == "-p" {
                                    if let Some(dir) = mk.words.get(i + 1) {
                                        if dir.has_expansion
                                            || !is_safe_temp_root_or_subpath(&dir.value, env_tmpdir)
                                        {
                                            valid = false;
                                            break;
                                        }
                                    } else {
                                        valid = false;
                                        break;
                                    }
                                    i += 2;
                                    continue;
                                }
                                if let Some(dir) = t.strip_prefix("--tmpdir=") {
                                    if !dir.is_empty()
                                        && !is_safe_temp_root_or_subpath(dir, env_tmpdir)
                                    {
                                        valid = false;
                                        break;
                                    }
                                } else if !t.starts_with('-')
                                    && t.contains('/')
                                    && !is_safe_temp_path(Path::new(t), env_tmpdir)
                                {
                                    valid = false;
                                    break;
                                }
                                i += 1;
                            }
                            if valid {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Literal path under `/tmp/...` or `/var/tmp/...`
    if !word.has_expansion && !word.has_unquoted_glob {
        return is_safe_temp_path(Path::new(&word.value), env_tmpdir);
    }

    // 3. Derived from an existing proven temp var: `SUB="$D/build"` (without `..` or secondary vars)
    if is_path_under_safe_temp_var(&word.value, existing_safe_vars) {
        return true;
    }

    false
}

pub fn is_path_under_safe_temp_var(val: &str, safe_temp_vars: &BTreeSet<String>) -> bool {
    if val.contains("..") {
        return false;
    }
    if let Some((var_name, tail)) = extract_leading_var_ref_and_tail(val) {
        // Reject secondary expansions like `$D/$P/$P/etc`!
        if tail.contains('$') || tail.contains('`') || tail.contains("..") {
            return false;
        }
        if safe_temp_vars.contains(var_name) {
            return true;
        }
    }
    false
}

pub fn extract_exact_var_ref(s: &str) -> Option<&str> {
    if let Some(rest) = s.strip_prefix("${") {
        let name = rest.strip_suffix('}')?;
        if is_valid_ident(name) {
            return Some(name);
        }
    } else if let Some(name) = s.strip_prefix('$') {
        if is_valid_ident(name) {
            return Some(name);
        }
    }
    None
}

fn extract_leading_var_ref_and_tail(s: &str) -> Option<(&str, &str)> {
    if let Some(rest) = s.strip_prefix("${") {
        let close = rest.find('}')?;
        let name = &rest[..close];
        let after = &rest[close + 1..];
        if is_valid_ident(name) && (after.is_empty() || after.starts_with('/')) {
            return Some((name, after));
        }
    } else if let Some(rest) = s.strip_prefix('$') {
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let name = &rest[..end];
        let after = &rest[end..];
        if is_valid_ident(name) && (after.is_empty() || after.starts_with('/')) {
            return Some((name, after));
        }
    }
    None
}

pub fn program_basename(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
}

fn is_valid_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_short_flag_containing(arg: &str, ch: char) -> bool {
    if !arg.starts_with('-') || arg.starts_with("--") || arg.len() < 2 {
        return false;
    }
    arg[1..].contains(ch)
}

fn is_fork_bomb_function(name: &str, body: &AstNode) -> bool {
    if name.is_empty() {
        return false;
    }
    // Check if body contains a pipeline that invokes `name` twice (e.g. `: | : &` or `f | f &`).
    fn check(node: &AstNode, name: &str) -> bool {
        match node {
            AstNode::Pipeline { commands, .. } => {
                let self_calls = commands
                    .iter()
                    .filter(|c| matches!(c, AstNode::Simple(s) if s.words.first().map(|w| w.value.as_str()) == Some(name)))
                    .count();
                self_calls >= 2
            }
            AstNode::Group(inner) | AstNode::Subshell(inner) => check(inner, name),
            AstNode::List { first, rest } => {
                check(first, name) || rest.iter().any(|(_, n)| check(n, name))
            }
            _ => false,
        }
    }
    check(body, name)
}

fn is_infinite_busy_loop(condition: &AstNode, body: &AstNode) -> bool {
    let cond_always_true = matches!(
        condition,
        AstNode::Simple(s)
            if s.words.len() == 1
                && matches!(s.words[0].value.as_str(), ":" | "true")
    );
    if !cond_always_true {
        return false;
    }
    // Body is a pure no-op busy loop (`:` or `true`) with no sleep/break/read
    matches!(
        body,
        AstNode::Simple(s)
            if s.words.len() == 1
                && matches!(s.words[0].value.as_str(), ":" | "true")
    )
}

fn ast_summary(node: &AstNode) -> String {
    match node {
        AstNode::Simple(s) => s.raw.clone(),
        AstNode::Pipeline { commands, .. } => commands
            .iter()
            .map(ast_summary)
            .collect::<Vec<_>>()
            .join(" | "),
        AstNode::List { first, rest } => {
            let mut s = ast_summary(first);
            for (_, n) in rest {
                s.push_str("; ");
                s.push_str(&ast_summary(n));
            }
            s
        }
        AstNode::Group(n) => format!("{{ {}; }}", ast_summary(n)),
        AstNode::Subshell(n) => format!("({})", ast_summary(n)),
        _ => "...".to_string(),
    }
}
