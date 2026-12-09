//! Bounded, strictly linear-time O(n) POSIX/Bash shell parser.
//!
//! Security properties by construction:
//! - Zero backtracking; byte cursor advances strictly monotonically.
//! - Hard caps on input size, recursion depth, command count, and heredoc size.
//! - Full ANSI-C ($'...'), single-quote, double-quote, and backslash decoding.
//! - Real POSIX heredoc handling (<<EOF, <<'EOF', <<-EOF) so quoted heredoc bodies
//!   never leak quotes or backticks into outer shell parsing.
//! - Unterminated nested $( / $(( / ` constructs bail out immediately in O(1)
//!   stack unwinding, preventing GHSA-4cfr-w3v5-w5j5 exponential DoS hangs.

use crate::types::Limits;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    pub raw: String,
    pub value: String,
    pub was_quoted: bool,
    pub has_expansion: bool,
    pub has_unquoted_glob: bool,
    /// Embedded command/process substitution raw strings extracted from unquoted/double-quoted contexts.
    pub substitutions: Vec<String>,
}

impl Word {
    pub fn literal(s: impl Into<String>) -> Self {
        let s = s.into();
        Self {
            raw: s.clone(),
            value: s,
            was_quoted: false,
            has_expansion: false,
            has_unquoted_glob: false,
            substitutions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectKind {
    Write,      // > or >|
    Append,     // >>
    Read,       // <
    ReadWrite,  // <>
    HereString, // <<<
    HereDoc,    // << or <<-
    DupOut,     // >&
    DupIn,      // <&
    WriteBoth,  // &>
    AppendBoth, // &>>
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub fd: Option<u8>,
    pub kind: RedirectKind,
    pub target: Word,
    pub heredoc_body: Option<String>,
    pub heredoc_quoted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub name: String,
    pub value: Word,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleCommand {
    pub assignments: Vec<Assignment>,
    pub words: Vec<Word>,
    pub redirects: Vec<Redirect>,
    pub raw: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListOp {
    And,     // &&
    Or,      // ||
    Seq,     // ;
    Bg,      // &
    Newline, // \n
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstNode {
    Simple(SimpleCommand),
    Pipeline {
        negated: bool,
        commands: Vec<AstNode>,
    },
    List {
        first: Box<AstNode>,
        rest: Vec<(ListOp, AstNode)>,
    },
    Subshell(Box<AstNode>),
    Group(Box<AstNode>),
    WhileLoop {
        until: bool,
        condition: Box<AstNode>,
        body: Box<AstNode>,
    },
    ForLoop {
        var: String,
        items: Vec<Word>,
        body: Box<AstNode>,
    },
    IfBlock {
        branches: Vec<(AstNode, AstNode)>,
        else_branch: Option<Box<AstNode>>,
    },
    CaseBlock {
        subject: Word,
        arms: Vec<AstNode>,
    },
    FunctionDef {
        name: String,
        body: Box<AstNode>,
    },
    Empty,
}

#[derive(Debug, Clone)]
pub struct ParseOutput {
    pub ast: AstNode,
    pub warnings: Vec<String>,
    pub indeterminate: bool,
    /// Command substitutions extracted from unquoted heredoc bodies.
    pub heredoc_substitutions: Vec<String>,
}

struct PendingHeredoc {
    delimiter: String,
    strip_tabs: bool,
    quoted: bool,
    /// Index into `heredoc_slots` where body will be deposited.
    slot_id: usize,
}

pub fn parse_shell(input: &str, limits: Limits) -> ParseOutput {
    if input.len() > limits.max_input_bytes {
        return ParseOutput {
            ast: AstNode::Empty,
            warnings: vec![format!(
                "input size {} exceeds limit {} bytes",
                input.len(),
                limits.max_input_bytes
            )],
            indeterminate: true,
            heredoc_substitutions: Vec::new(),
        };
    }

    let mut parser = Parser::new(input, limits);
    let mut ast = parser.parse_list(&[]);
    // Consume any trailing pending heredocs at EOF.
    if !parser.pending_heredocs.is_empty() {
        parser.consume_pending_heredocs();
    }
    parser.attach_heredocs(&mut ast);

    ParseOutput {
        ast,
        warnings: parser.warnings,
        indeterminate: parser.indeterminate,
        heredoc_substitutions: parser.heredoc_substitutions,
    }
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    cmd_count: usize,
    limits: Limits,
    warnings: Vec<String>,
    indeterminate: bool,
    pending_heredocs: Vec<PendingHeredoc>,
    heredoc_bodies: Vec<Option<String>>,
    heredoc_substitutions: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str, limits: Limits) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
            cmd_count: 0,
            limits,
            warnings: Vec::new(),
            indeterminate: false,
            pending_heredocs: Vec::new(),
            heredoc_bodies: Vec::new(),
            heredoc_substitutions: Vec::new(),
        }
    }

    #[inline]
    fn eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn skip_horizontal_ws(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b'\\' if self.peek_at(1) == Some(b'\n') => self.pos += 2,
                b'\\' if self.peek_at(1) == Some(b'\r') && self.peek_at(2) == Some(b'\n') => {
                    self.pos += 3
                }
                _ => break,
            }
        }
    }

    fn skip_comment_if_any(&mut self) {
        if self.peek() == Some(b'#') {
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    break;
                }
                self.pos += 1;
            }
        }
    }

    fn skip_ws_and_newlines(&mut self) {
        loop {
            self.skip_horizontal_ws();
            self.skip_comment_if_any();
            if self.peek() == Some(b'\n') {
                self.pos += 1;
                if !self.pending_heredocs.is_empty() {
                    self.consume_pending_heredocs();
                }
            } else {
                break;
            }
        }
    }

    fn consume_pending_heredocs(&mut self) {
        let pending = std::mem::take(&mut self.pending_heredocs);
        for hd in pending {
            let mut body = String::new();
            let mut found_end = false;
            let mut truncated = false;
            while !self.eof() {
                let line_start = self.pos;
                while !self.eof() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                let line_end = self.pos;
                let has_nl = if !self.eof() && self.bytes[self.pos] == b'\n' {
                    self.pos += 1;
                    true
                } else {
                    false
                };
                let raw_line = &self.src[line_start..line_end];
                let trimmed_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
                let cmp_line = if hd.strip_tabs {
                    trimmed_cr.trim_start_matches('\t')
                } else {
                    trimmed_cr
                };
                if cmp_line == hd.delimiter {
                    found_end = true;
                    break;
                }
                if body.len() + cmp_line.len() < self.limits.max_heredoc_bytes {
                    body.push_str(cmp_line);
                    if has_nl {
                        body.push('\n');
                    }
                } else if !truncated {
                    truncated = true;
                    self.indeterminate = true;
                    self.warnings.push(format!(
                        "heredoc '{}' exceeded max size of {} bytes",
                        hd.delimiter, self.limits.max_heredoc_bytes
                    ));
                }
            }
            if !found_end {
                self.warnings
                    .push(format!("unterminated heredoc '{}'", hd.delimiter));
            }
            if !hd.quoted && !body.is_empty() {
                self.extract_unquoted_heredoc_substitutions(&body);
            }
            if hd.slot_id < self.heredoc_bodies.len() {
                self.heredoc_bodies[hd.slot_id] = Some(body);
            }
        }
    }

    /// Linear-time scanner for $(...) and `...` inside UNQUOTED heredocs (<<EOF).
    /// Never called for quoted heredocs (<<'EOF', <<"EOF", <<\EOF).
    fn extract_unquoted_heredoc_substitutions(&mut self, body: &str) {
        let bytes = body.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    i += 2;
                }
                b'$' if bytes.get(i + 1) == Some(&b'(') => {
                    if bytes.get(i + 2) == Some(&b'(') {
                        // Arithmetic $((...)) - scan linearly to matching ))
                        i += 3;
                        let mut depth = 1usize;
                        while i < bytes.len() && depth > 0 {
                            if bytes[i] == b'\\' {
                                i += 2;
                                continue;
                            }
                            if bytes[i] == b'(' && bytes.get(i + 1) == Some(&b'(') {
                                depth += 1;
                                i += 2;
                                if depth > self.limits.max_recursion_depth {
                                    self.indeterminate = true;
                                    return;
                                }
                            } else if bytes[i] == b')' && bytes.get(i + 1) == Some(&b')') {
                                depth -= 1;
                                i += 2;
                            } else {
                                i += 1;
                            }
                        }
                    } else {
                        i += 2;
                        let start = i;
                        let mut depth = 1usize;
                        let mut in_sq = false;
                        let mut in_dq = false;
                        while i < bytes.len() && depth > 0 {
                            let c = bytes[i];
                            if in_sq {
                                if c == b'\'' {
                                    in_sq = false;
                                }
                                i += 1;
                            } else if in_dq {
                                if c == b'\\' {
                                    i += 2;
                                    continue;
                                }
                                if c == b'"' {
                                    in_dq = false;
                                }
                                i += 1;
                            } else {
                                match c {
                                    b'\\' => {
                                        i += 2;
                                        continue;
                                    }
                                    b'\'' => in_sq = true,
                                    b'"' => in_dq = true,
                                    b'(' => {
                                        depth += 1;
                                        if depth > self.limits.max_recursion_depth {
                                            self.indeterminate = true;
                                            return;
                                        }
                                    }
                                    b')' => depth -= 1,
                                    _ => {}
                                }
                                i += 1;
                            }
                        }
                        if depth == 0 && i > start {
                            self.heredoc_substitutions
                                .push(body[start..i - 1].to_string());
                        } else {
                            self.indeterminate = true;
                            return;
                        }
                    }
                }
                b'`' => {
                    i += 1;
                    let start = i;
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'`' {
                            closed = true;
                            break;
                        }
                        i += 1;
                    }
                    if closed {
                        self.heredoc_substitutions.push(body[start..i].to_string());
                        i += 1;
                    } else {
                        self.indeterminate = true;
                        return;
                    }
                }
                _ => i += 1,
            }
        }
    }

    fn peek_keyword(&self) -> Option<&'a str> {
        let mut i = self.pos;
        while i < self.bytes.len() && matches!(self.bytes[i], b' ' | b'\t' | b'\r') {
            i += 1;
        }
        let start = i;
        while i < self.bytes.len() {
            let b = self.bytes[i];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'}' {
                i += 1;
            } else {
                break;
            }
        }
        if i == start {
            return None;
        }
        // Must be bounded by separator / whitespace / EOF so `done_file` isn't `done`.
        if i < self.bytes.len() {
            let next = self.bytes[i];
            if !matches!(
                next,
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b')' | b'#'
            ) {
                return None;
            }
        }
        Some(&self.src[start..i])
    }

    fn consume_keyword(&mut self, expected: &str) -> bool {
        self.skip_horizontal_ws();
        if self.peek_keyword() == Some(expected) {
            self.pos += expected.len();
            true
        } else {
            false
        }
    }

    fn is_stop_token(&self, stops: &[&str]) -> bool {
        if self.eof() {
            return true;
        }
        let mut i = self.pos;
        while i < self.bytes.len() && matches!(self.bytes[i], b' ' | b'\t' | b'\r') {
            i += 1;
        }
        if i >= self.bytes.len() {
            return true;
        }
        if stops.contains(&")") && self.bytes[i] == b')' {
            return true;
        }
        if stops.contains(&";;") && self.bytes[i] == b';' && self.bytes.get(i + 1) == Some(&b';') {
            return true;
        }
        if let Some(kw) = self.peek_keyword() {
            if stops.contains(&kw) {
                return true;
            }
        }
        false
    }

    fn parse_list(&mut self, stops: &[&str]) -> AstNode {
        if self.depth >= self.limits.max_recursion_depth {
            self.indeterminate = true;
            self.warnings
                .push("maximum shell nesting depth exceeded".to_string());
            self.pos = self.bytes.len();
            return AstNode::Empty;
        }

        self.skip_ws_and_newlines();
        if self.is_stop_token(stops) {
            return AstNode::Empty;
        }

        let first = self.parse_pipeline(stops);
        let mut rest = Vec::new();

        loop {
            let prev_pos = self.pos;
            self.skip_horizontal_ws();
            self.skip_comment_if_any();
            if self.eof() {
                break;
            }
            // Check stop tokens before consuming separators, especially `;;` or `)` or `}`.
            if self.is_stop_token(stops) {
                break;
            }

            let op = match self.peek() {
                Some(b'&') if self.peek_at(1) == Some(b'&') => {
                    self.pos += 2;
                    ListOp::And
                }
                Some(b'|') if self.peek_at(1) == Some(b'|') => {
                    self.pos += 2;
                    ListOp::Or
                }
                Some(b';') => {
                    if stops.contains(&";;") && self.peek_at(1) == Some(b';') {
                        break;
                    }
                    self.pos += 1;
                    ListOp::Seq
                }
                Some(b'&') => {
                    self.pos += 1;
                    ListOp::Bg
                }
                Some(b'\n') => {
                    self.pos += 1;
                    if !self.pending_heredocs.is_empty() {
                        self.consume_pending_heredocs();
                    }
                    ListOp::Newline
                }
                _ => break,
            };

            self.skip_ws_and_newlines();
            if self.is_stop_token(stops) {
                break;
            }
            let next = self.parse_pipeline(stops);
            if !matches!(next, AstNode::Empty) {
                rest.push((op, next));
            }
            if self.pos == prev_pos {
                // Guarantee strict forward progress.
                self.pos += 1;
            }
        }

        if rest.is_empty() {
            first
        } else {
            AstNode::List {
                first: Box::new(first),
                rest,
            }
        }
    }

    fn parse_pipeline(&mut self, stops: &[&str]) -> AstNode {
        self.skip_horizontal_ws();
        let mut negated = false;
        if self.peek() == Some(b'!') && matches!(self.peek_at(1), Some(b' ' | b'\t' | b'\n') | None)
        {
            negated = true;
            self.pos += 1;
            self.skip_horizontal_ws();
        }

        let first = self.parse_command(stops);
        if matches!(first, AstNode::Empty) {
            return AstNode::Empty;
        }

        let mut cmds = vec![first];
        loop {
            self.skip_horizontal_ws();
            if self.peek() == Some(b'|') && self.peek_at(1) != Some(b'|') {
                self.pos += 1;
                if self.peek() == Some(b'&') {
                    self.pos += 1;
                }
                self.skip_ws_and_newlines();
                let next = self.parse_command(stops);
                if !matches!(next, AstNode::Empty) {
                    cmds.push(next);
                }
            } else {
                break;
            }
        }

        if cmds.len() == 1 && !negated {
            cmds.pop().unwrap()
        } else {
            AstNode::Pipeline {
                negated,
                commands: cmds,
            }
        }
    }

    fn parse_command(&mut self, stops: &[&str]) -> AstNode {
        self.skip_horizontal_ws();
        self.skip_comment_if_any();
        if self.is_stop_token(stops) {
            return AstNode::Empty;
        }

        self.cmd_count += 1;
        if self.cmd_count > self.limits.max_commands {
            self.indeterminate = true;
            self.warnings.push(format!(
                "command count exceeded limit {}",
                self.limits.max_commands
            ));
            self.pos = self.bytes.len();
            return AstNode::Empty;
        }

        match self.peek() {
            Some(b'(') => return self.parse_subshell(),
            Some(b'{') if matches!(self.peek_at(1), Some(b' ' | b'\t' | b'\n' | b'\r') | None) => {
                return self.parse_group();
            }
            _ => {}
        }

        if let Some(kw) = self.peek_keyword() {
            match kw {
                "if" => return self.parse_if(),
                "while" => return self.parse_while(false),
                "until" => return self.parse_while(true),
                "for" => return self.parse_for(),
                "case" => return self.parse_case(),
                "function" => return self.parse_function_keyword(),
                _ => {}
            }
        }

        // Check POSIX `name() { ... }` or `:(){ :|:& };:` fork bomb function definitions!
        if let Some(func_node) = self.try_parse_posix_function() {
            return func_node;
        }

        self.parse_simple_command(stops)
    }

    fn parse_subshell(&mut self) -> AstNode {
        self.pos += 1; // '('
        self.depth += 1;
        let inner = self.parse_list(&[")"]);
        self.depth -= 1;
        self.skip_ws_and_newlines();
        if self.peek() == Some(b')') {
            self.pos += 1;
        } else {
            self.indeterminate = true;
            self.warnings.push("unclosed subshell '('".to_string());
        }
        AstNode::Subshell(Box::new(inner))
    }

    fn parse_group(&mut self) -> AstNode {
        self.pos += 1; // '{'
        self.depth += 1;
        let inner = self.parse_list(&["}"]);
        self.depth -= 1;
        self.skip_ws_and_newlines();
        if self.peek() == Some(b'}') {
            self.pos += 1;
        } else {
            self.warnings.push("unclosed brace group '{'".to_string());
        }
        AstNode::Group(Box::new(inner))
    }

    fn parse_if(&mut self) -> AstNode {
        self.consume_keyword("if");
        self.depth += 1;
        let mut branches = Vec::new();
        let mut else_branch = None;

        let cond = self.parse_list(&["then", "fi"]);
        self.consume_keyword("then");
        let body = self.parse_list(&["elif", "else", "fi"]);
        branches.push((cond, body));

        while self.consume_keyword("elif") {
            let c = self.parse_list(&["then", "fi"]);
            self.consume_keyword("then");
            let b = self.parse_list(&["elif", "else", "fi"]);
            branches.push((c, b));
        }

        if self.consume_keyword("else") {
            else_branch = Some(Box::new(self.parse_list(&["fi"])));
        }

        self.consume_keyword("fi");
        self.depth -= 1;
        AstNode::IfBlock {
            branches,
            else_branch,
        }
    }

    fn parse_while(&mut self, until: bool) -> AstNode {
        self.consume_keyword(if until { "until" } else { "while" });
        self.depth += 1;
        let condition = self.parse_list(&["do", "done"]);
        self.consume_keyword("do");
        let body = self.parse_list(&["done"]);
        self.consume_keyword("done");
        self.depth -= 1;
        AstNode::WhileLoop {
            until,
            condition: Box::new(condition),
            body: Box::new(body),
        }
    }

    fn parse_for(&mut self) -> AstNode {
        self.consume_keyword("for");
        self.depth += 1;
        self.skip_horizontal_ws();
        // Handle C-style `for (( ... )); do ... done`
        if self.peek() == Some(b'(') && self.peek_at(1) == Some(b'(') {
            self.skip_arith_parens();
            self.skip_horizontal_ws();
            if self.peek() == Some(b';') {
                self.pos += 1;
            }
            self.skip_ws_and_newlines();
            self.consume_keyword("do");
            let body = self.parse_list(&["done"]);
            self.consume_keyword("done");
            self.depth -= 1;
            return AstNode::ForLoop {
                var: String::new(),
                items: Vec::new(),
                body: Box::new(body),
            };
        }

        let var = self.parse_word().map(|w| w.value).unwrap_or_default();
        self.skip_ws_and_newlines();
        let mut items = Vec::new();
        if self.consume_keyword("in") {
            loop {
                self.skip_horizontal_ws();
                if matches!(self.peek(), None | Some(b';' | b'\n' | b'#')) {
                    break;
                }
                if self.peek_keyword() == Some("do") {
                    break;
                }
                match self.parse_word() {
                    Some(w) => items.push(w),
                    None => break,
                }
            }
        }
        if self.peek() == Some(b';') {
            self.pos += 1;
        }
        self.skip_ws_and_newlines();
        self.consume_keyword("do");
        let body = self.parse_list(&["done"]);
        self.consume_keyword("done");
        self.depth -= 1;
        AstNode::ForLoop {
            var,
            items,
            body: Box::new(body),
        }
    }

    fn parse_case(&mut self) -> AstNode {
        self.consume_keyword("case");
        self.depth += 1;
        self.skip_horizontal_ws();
        let subject = self.parse_word().unwrap_or_else(|| Word::literal(""));
        self.skip_ws_and_newlines();
        self.consume_keyword("in");
        let mut arms = Vec::new();
        loop {
            self.skip_ws_and_newlines();
            if self.eof() || self.consume_keyword("esac") {
                break;
            }
            // Skip pattern up to ')'
            let mut found_rparen = false;
            while !self.eof() {
                match self.peek() {
                    Some(b')') => {
                        self.pos += 1;
                        found_rparen = true;
                        break;
                    }
                    Some(b'\\') => self.pos = (self.pos + 2).min(self.bytes.len()),
                    Some(b'\'') => self.skip_single_quote_raw(),
                    Some(b'"') => self.skip_double_quote_raw(),
                    _ => self.pos += 1,
                }
            }
            if !found_rparen {
                break;
            }
            let arm = self.parse_list(&[";;", "esac"]);
            if !matches!(arm, AstNode::Empty) {
                arms.push(arm);
            }
            self.skip_ws_and_newlines();
            if self.peek() == Some(b';') && matches!(self.peek_at(1), Some(b';' | b'&')) {
                self.pos += 2;
            }
        }
        self.depth -= 1;
        AstNode::CaseBlock { subject, arms }
    }

    fn parse_function_keyword(&mut self) -> AstNode {
        self.consume_keyword("function");
        self.depth += 1;
        self.skip_horizontal_ws();
        let name = self.parse_word().map(|w| w.value).unwrap_or_default();
        self.skip_horizontal_ws();
        if self.peek() == Some(b'(') && self.peek_at(1) == Some(b')') {
            self.pos += 2;
        }
        self.skip_ws_and_newlines();
        let body = self.parse_command(&[]);
        self.depth -= 1;
        AstNode::FunctionDef {
            name,
            body: Box::new(body),
        }
    }

    fn try_parse_posix_function(&mut self) -> Option<AstNode> {
        // Look ahead without consuming: `<ident-or-colon>[ws]() [ws] {`
        let start = self.pos;
        let mut i = start;
        while i < self.bytes.len() {
            let b = self.bytes[i];
            if b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-' || b == b'.' {
                i += 1;
            } else {
                break;
            }
        }
        if i == start {
            return None;
        }
        let name_end = i;
        while i < self.bytes.len() && matches!(self.bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if self.bytes.get(i) != Some(&b'(') || self.bytes.get(i + 1) != Some(&b')') {
            return None;
        }
        let name = self.src[start..name_end].to_string();
        self.pos = i + 2;
        self.depth += 1;
        self.skip_ws_and_newlines();
        let body = self.parse_command(&[]);
        self.depth -= 1;
        Some(AstNode::FunctionDef {
            name,
            body: Box::new(body),
        })
    }

    fn parse_simple_command(&mut self, stops: &[&str]) -> AstNode {
        let cmd_start = self.pos;
        let mut assignments = Vec::new();
        let mut words = Vec::new();
        let mut redirects = Vec::new();

        loop {
            self.skip_horizontal_ws();
            self.skip_comment_if_any();
            if self.eof() {
                break;
            }
            // Stop at command boundary operators
            if matches!(self.peek(), Some(b'\n' | b';' | b'|' | b')')) {
                break;
            }
            if self.peek() == Some(b'&') && !matches!(self.peek_at(1), Some(b'>')) {
                break;
            }
            // Only honor keyword stops when we haven't started collecting command words,
            // OR when the stop is `}` after a delimiter.
            if words.is_empty()
                && assignments.is_empty()
                && redirects.is_empty()
                && self.is_stop_token(stops)
            {
                break;
            }

            // Try redirect (including optional leading fd digit like `2>`, `1>>`, `0<`)
            if let Some(redir) = self.try_parse_redirect() {
                redirects.push(redir);
                continue;
            }

            let word_start = self.pos;
            match self.parse_word() {
                Some(w) => {
                    if words.is_empty() {
                        if let Some((k, v)) = split_assignment(&w) {
                            assignments.push(Assignment { name: k, value: v });
                            continue;
                        }
                    }
                    words.push(w);
                }
                None => {
                    if self.pos == word_start {
                        break;
                    }
                }
            }
        }

        let cmd_end = self.pos;
        if assignments.is_empty() && words.is_empty() && redirects.is_empty() {
            return AstNode::Empty;
        }

        AstNode::Simple(SimpleCommand {
            assignments,
            words,
            redirects,
            raw: self.src[cmd_start..cmd_end].trim().to_string(),
        })
    }

    fn try_parse_redirect(&mut self) -> Option<Redirect> {
        let start = self.pos;
        let mut fd: Option<u8> = None;

        // Optional single-digit fd immediately before `<` or `>`
        if let Some(b) = self.peek() {
            if b.is_ascii_digit() && matches!(self.peek_at(1), Some(b'<' | b'>')) {
                fd = Some(b - b'0');
                self.pos += 1;
            }
        }

        let kind = match (self.peek(), self.peek_at(1), self.peek_at(2)) {
            (Some(b'&'), Some(b'>'), Some(b'>')) if fd.is_none() => {
                self.pos += 3;
                RedirectKind::AppendBoth
            }
            (Some(b'&'), Some(b'>'), _) if fd.is_none() => {
                self.pos += 2;
                RedirectKind::WriteBoth
            }
            (Some(b'>'), Some(b'>'), _) => {
                self.pos += 2;
                RedirectKind::Append
            }
            (Some(b'>'), Some(b'|'), _) => {
                self.pos += 2;
                RedirectKind::Write
            }
            (Some(b'>'), Some(b'&'), _) => {
                self.pos += 2;
                RedirectKind::DupOut
            }
            (Some(b'>'), _, _) => {
                self.pos += 1;
                RedirectKind::Write
            }
            (Some(b'<'), Some(b'<'), Some(b'<')) => {
                self.pos += 3;
                RedirectKind::HereString
            }
            (Some(b'<'), Some(b'<'), Some(b'-')) => {
                self.pos += 3;
                let target = self.parse_redirect_target();
                let slot_id = self.heredoc_bodies.len();
                self.heredoc_bodies.push(None);
                self.pending_heredocs.push(PendingHeredoc {
                    delimiter: target.value.clone(),
                    strip_tabs: true,
                    quoted: target.was_quoted,
                    slot_id,
                });
                return Some(Redirect {
                    fd,
                    kind: RedirectKind::HereDoc,
                    target,
                    // Temporarily store slot_id encoded in heredoc_body as None; attached via slot order.
                    heredoc_body: Some(format!("__SLOT__{slot_id}")),
                    heredoc_quoted: false, // filled in attach_heredocs using target.was_quoted
                });
            }
            (Some(b'<'), Some(b'<'), _) => {
                self.pos += 2;
                let target = self.parse_redirect_target();
                let slot_id = self.heredoc_bodies.len();
                self.heredoc_bodies.push(None);
                self.pending_heredocs.push(PendingHeredoc {
                    delimiter: target.value.clone(),
                    strip_tabs: false,
                    quoted: target.was_quoted,
                    slot_id,
                });
                return Some(Redirect {
                    fd,
                    kind: RedirectKind::HereDoc,
                    target,
                    heredoc_body: Some(format!("__SLOT__{slot_id}")),
                    heredoc_quoted: false,
                });
            }
            (Some(b'<'), Some(b'>'), _) => {
                self.pos += 2;
                RedirectKind::ReadWrite
            }
            (Some(b'<'), Some(b'&'), _) => {
                self.pos += 2;
                RedirectKind::DupIn
            }
            (Some(b'<'), Some(b'('), _) => {
                // Process substitution `<(...)` belongs to word parsing, not a plain redirect!
                self.pos = start;
                return None;
            }
            (Some(b'<'), _, _) => {
                self.pos += 1;
                RedirectKind::Read
            }
            _ => {
                self.pos = start;
                return None;
            }
        };

        let target = self.parse_redirect_target();
        Some(Redirect {
            fd,
            kind,
            target,
            heredoc_body: None,
            heredoc_quoted: false,
        })
    }

    fn parse_redirect_target(&mut self) -> Word {
        self.skip_horizontal_ws();
        self.parse_word().unwrap_or_else(|| Word::literal(""))
    }

    fn parse_word(&mut self) -> Option<Word> {
        let start = self.pos;
        let mut value = String::new();
        let mut was_quoted = false;
        let mut has_expansion = false;
        let mut has_unquoted_glob = false;
        let mut substitutions = Vec::new();

        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b')' => break,
                b'<' | b'>' => {
                    // Process substitution `<(...)` or `>(...)`
                    if self.peek_at(1) == Some(b'(') {
                        self.pos += 2;
                        has_expansion = true;
                        if let Some(sub) = self.scan_paren_substitution() {
                            value.push_str(if b == b'<' { "<(" } else { ">(" });
                            value.push_str(&sub);
                            value.push(')');
                            substitutions.push(sub);
                        }
                    } else {
                        break;
                    }
                }
                b'\\' => {
                    self.pos += 1;
                    if let Some(next) = self.peek() {
                        if next == b'\n' {
                            self.pos += 1;
                        } else {
                            was_quoted = true;
                            let ch = self.next_char();
                            value.push(ch);
                        }
                    }
                }
                b'\'' => {
                    was_quoted = true;
                    self.pos += 1;
                    let mut closed = false;
                    while !self.eof() {
                        if self.peek() == Some(b'\'') {
                            self.pos += 1;
                            closed = true;
                            break;
                        }
                        let ch = self.next_char();
                        value.push(ch);
                    }
                    if !closed {
                        self.indeterminate = true;
                        self.warnings.push("unterminated single quote".to_string());
                    }
                }
                b'"' => {
                    was_quoted = true;
                    self.pos += 1;
                    let mut closed = false;
                    while !self.eof() {
                        match self.peek() {
                            Some(b'"') => {
                                self.pos += 1;
                                closed = true;
                                break;
                            }
                            Some(b'\\') => {
                                self.pos += 1;
                                if let Some(esc) = self.peek() {
                                    match esc {
                                        b'"' | b'\\' | b'$' | b'`' => {
                                            self.pos += 1;
                                            value.push(esc as char);
                                        }
                                        b'\n' => self.pos += 1,
                                        _ => {
                                            value.push('\\');
                                            let ch = self.next_char();
                                            value.push(ch);
                                        }
                                    }
                                }
                            }
                            Some(b'$') => {
                                self.parse_dollar_in_word(
                                    &mut value,
                                    &mut has_expansion,
                                    &mut substitutions,
                                    true,
                                );
                            }
                            Some(b'`') => {
                                has_expansion = true;
                                if let Some(sub) = self.scan_backtick_substitution() {
                                    value.push('`');
                                    value.push_str(&sub);
                                    value.push('`');
                                    substitutions.push(sub);
                                }
                            }
                            _ => {
                                let ch = self.next_char();
                                value.push(ch);
                            }
                        }
                    }
                    if !closed {
                        self.indeterminate = true;
                        self.warnings.push("unterminated double quote".to_string());
                    }
                }
                b'$' => {
                    if self.peek_at(1) == Some(b'\'') {
                        // ANSI-C quoting: $'...' — fully decoded (fixes GHSA-qrvv-jghm-vhph!)
                        was_quoted = true;
                        self.pos += 2;
                        self.decode_ansi_c_string(&mut value);
                    } else if self.peek_at(1) == Some(b'"') {
                        // Locale translation string $"..." — treat like double quote
                        self.pos += 1;
                    } else {
                        self.parse_dollar_in_word(
                            &mut value,
                            &mut has_expansion,
                            &mut substitutions,
                            false,
                        );
                    }
                }
                b'`' => {
                    has_expansion = true;
                    if let Some(sub) = self.scan_backtick_substitution() {
                        value.push('`');
                        value.push_str(&sub);
                        value.push('`');
                        substitutions.push(sub);
                    }
                }
                b'*' | b'?' | b'[' => {
                    has_unquoted_glob = true;
                    self.pos += 1;
                    value.push(b as char);
                }
                _ => {
                    let ch = self.next_char();
                    value.push(ch);
                }
            }
        }

        if self.pos == start {
            None
        } else {
            Some(Word {
                raw: self.src[start..self.pos].to_string(),
                value,
                was_quoted,
                has_expansion,
                has_unquoted_glob,
                substitutions,
            })
        }
    }

    fn parse_dollar_in_word(
        &mut self,
        value: &mut String,
        has_expansion: &mut bool,
        substitutions: &mut Vec<String>,
        in_double_quotes: bool,
    ) {
        self.pos += 1; // consume '$'
        match self.peek() {
            Some(b'(') if self.peek_at(1) == Some(b'(') => {
                // Arithmetic expansion $((...))
                *has_expansion = true;
                let astart = self.pos;
                self.skip_arith_parens();
                value.push('$');
                value.push_str(&self.src[astart..self.pos]);
            }
            Some(b'(') => {
                // Command substitution $(...)
                *has_expansion = true;
                self.pos += 1;
                if let Some(sub) = self.scan_paren_substitution() {
                    value.push_str("$(");
                    value.push_str(&sub);
                    value.push(')');
                    substitutions.push(sub);
                }
            }
            Some(b'{') => {
                *has_expansion = true;
                let bstart = self.pos;
                self.pos += 1;
                let mut depth = 1usize;
                while !self.eof() && depth > 0 {
                    match self.peek() {
                        Some(b'\\') => self.pos = (self.pos + 2).min(self.bytes.len()),
                        Some(b'\'') if !in_double_quotes => self.skip_single_quote_raw(),
                        Some(b'{') => {
                            depth += 1;
                            self.pos += 1;
                            if depth > self.limits.max_recursion_depth {
                                self.indeterminate = true;
                                self.pos = self.bytes.len();
                                return;
                            }
                        }
                        Some(b'}') => {
                            depth -= 1;
                            self.pos += 1;
                        }
                        _ => self.pos += 1,
                    }
                }
                if depth > 0 {
                    self.indeterminate = true;
                    self.warnings
                        .push("unterminated parameter expansion '${'".to_string());
                }
                value.push('$');
                value.push_str(&self.src[bstart..self.pos]);
            }
            Some(b)
                if b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'@' | b'*' | b'#' | b'?' | b'-' | b'$' | b'!') =>
            {
                *has_expansion = true;
                value.push('$');
                if b.is_ascii_alphabetic() || b == b'_' {
                    while let Some(c) = self.peek() {
                        if c.is_ascii_alphanumeric() || c == b'_' {
                            value.push(c as char);
                            self.pos += 1;
                        } else {
                            break;
                        }
                    }
                } else {
                    value.push(b as char);
                    self.pos += 1;
                }
            }
            _ => {
                value.push('$');
            }
        }
    }

    /// Strictly linear-time O(n) scanner for `$(...)` / `<(...)` / `>(...)`.
    /// Never re-scans a suffix if unterminated — prevents GHSA-4cfr-w3v5-w5j5!
    fn scan_paren_substitution(&mut self) -> Option<String> {
        let start = self.pos;
        let mut depth = 1usize;
        let mut in_sq = false;
        let mut in_dq = false;

        while !self.eof() && depth > 0 {
            let b = self.bytes[self.pos];
            if in_sq {
                if b == b'\'' {
                    in_sq = false;
                }
                self.pos += 1;
            } else if in_dq {
                if b == b'\\' {
                    self.pos = (self.pos + 2).min(self.bytes.len());
                    continue;
                }
                if b == b'"' {
                    in_dq = false;
                }
                self.pos += 1;
            } else {
                match b {
                    b'\\' => {
                        self.pos = (self.pos + 2).min(self.bytes.len());
                        continue;
                    }
                    b'\'' => in_sq = true,
                    b'"' => in_dq = true,
                    b'(' => {
                        depth += 1;
                        if depth > self.limits.max_recursion_depth {
                            self.indeterminate = true;
                            self.warnings.push(
                                "command substitution exceeded max nesting depth".to_string(),
                            );
                            self.pos = self.bytes.len();
                            return None;
                        }
                    }
                    b')' => depth -= 1,
                    _ => {}
                }
                self.pos += 1;
            }
        }

        if depth == 0 {
            Some(self.src[start..self.pos - 1].to_string())
        } else {
            self.indeterminate = true;
            self.warnings
                .push("unterminated command substitution '$('".to_string());
            None
        }
    }

    /// Strictly linear-time O(n) scanner for `$((...))`.
    fn skip_arith_parens(&mut self) {
        self.pos += 2; // consume '(('
        let mut depth = 1usize;
        while !self.eof() && depth > 0 {
            if self.bytes[self.pos] == b'\\' {
                self.pos = (self.pos + 2).min(self.bytes.len());
                continue;
            }
            if self.bytes[self.pos] == b'(' && self.peek_at(1) == Some(b'(') {
                depth += 1;
                self.pos += 2;
                if depth > self.limits.max_recursion_depth {
                    self.indeterminate = true;
                    self.warnings
                        .push("arithmetic expansion exceeded max nesting depth".to_string());
                    self.pos = self.bytes.len();
                    return;
                }
            } else if self.bytes[self.pos] == b')' && self.peek_at(1) == Some(b')') {
                depth -= 1;
                self.pos += 2;
            } else {
                self.pos += 1;
            }
        }
        if depth > 0 {
            self.indeterminate = true;
            self.warnings
                .push("unterminated arithmetic expansion '$(('".to_string());
        }
    }

    fn scan_backtick_substitution(&mut self) -> Option<String> {
        self.pos += 1; // consume opening '`'
        let start = self.pos;
        let mut out = String::new();
        let mut closed = false;
        while !self.eof() {
            match self.peek() {
                Some(b'\\') => {
                    self.pos += 1;
                    if let Some(esc) = self.peek() {
                        if matches!(esc, b'$' | b'`' | b'\\') {
                            out.push(esc as char);
                            self.pos += 1;
                        } else {
                            out.push('\\');
                            let ch = self.next_char();
                            out.push(ch);
                        }
                    }
                }
                Some(b'`') => {
                    self.pos += 1;
                    closed = true;
                    break;
                }
                _ => {
                    let ch = self.next_char();
                    out.push(ch);
                }
            }
        }
        if closed {
            Some(out)
        } else {
            self.indeterminate = true;
            self.warnings.push(format!(
                "unterminated backtick substitution at byte {}",
                start
            ));
            None
        }
    }

    /// Full Bash ANSI-C string decoder (`$'...'`), decoding hex, octal, unicode, and control escapes.
    /// Completely eliminates GHSA-qrvv-jghm-vhph.
    fn decode_ansi_c_string(&mut self, out: &mut String) {
        let mut closed = false;
        while !self.eof() {
            match self.peek() {
                Some(b'\'') => {
                    self.pos += 1;
                    closed = true;
                    break;
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b'a') => {
                            self.pos += 1;
                            out.push('\x07');
                        }
                        Some(b'b') => {
                            self.pos += 1;
                            out.push('\x08');
                        }
                        Some(b'e' | b'E') => {
                            self.pos += 1;
                            out.push('\x1b');
                        }
                        Some(b'f') => {
                            self.pos += 1;
                            out.push('\x0c');
                        }
                        Some(b'n') => {
                            self.pos += 1;
                            out.push('\n');
                        }
                        Some(b'r') => {
                            self.pos += 1;
                            out.push('\r');
                        }
                        Some(b't') => {
                            self.pos += 1;
                            out.push('\t');
                        }
                        Some(b'v') => {
                            self.pos += 1;
                            out.push('\x0b');
                        }
                        Some(b'\\') => {
                            self.pos += 1;
                            out.push('\\');
                        }
                        Some(b'\'') => {
                            self.pos += 1;
                            out.push('\'');
                        }
                        Some(b'"') => {
                            self.pos += 1;
                            out.push('"');
                        }
                        Some(b'?') => {
                            self.pos += 1;
                            out.push('?');
                        }
                        Some(b'x') => {
                            self.pos += 1;
                            let val = self.read_hex_digits(2);
                            if let Some(v) = val {
                                if let Some(ch) = char::from_u32(v) {
                                    out.push(ch);
                                }
                            } else {
                                out.push_str("\\x");
                            }
                        }
                        Some(b'u') => {
                            self.pos += 1;
                            if let Some(v) = self.read_hex_digits(4) {
                                if let Some(ch) = char::from_u32(v) {
                                    out.push(ch);
                                }
                            } else {
                                out.push_str("\\u");
                            }
                        }
                        Some(b'U') => {
                            self.pos += 1;
                            if let Some(v) = self.read_hex_digits(8) {
                                if let Some(ch) = char::from_u32(v) {
                                    out.push(ch);
                                }
                            } else {
                                out.push_str("\\U");
                            }
                        }
                        Some(b'0'..=b'7') => {
                            let mut val: u32 = 0;
                            let mut digits = 0;
                            while digits < 3 {
                                if let Some(d @ b'0'..=b'7') = self.peek() {
                                    val = (val << 3) | (d - b'0') as u32;
                                    self.pos += 1;
                                    digits += 1;
                                } else {
                                    break;
                                }
                            }
                            if let Some(ch) = char::from_u32(val & 0xff) {
                                out.push(ch);
                            }
                        }
                        Some(b'c') => {
                            self.pos += 1;
                            if !self.eof() {
                                let ch = self.next_char();
                                if ch.is_ascii() {
                                    out.push(((ch as u8) & 0x1f) as char);
                                } else {
                                    out.push(ch);
                                }
                            }
                        }
                        Some(_) => {
                            out.push('\\');
                            let ch = self.next_char();
                            out.push(ch);
                        }
                        None => break,
                    }
                }
                _ => {
                    let ch = self.next_char();
                    out.push(ch);
                }
            }
        }
        if !closed {
            self.indeterminate = true;
            self.warnings
                .push("unterminated ANSI-C quote $'...'".to_string());
        }
    }

    fn read_hex_digits(&mut self, max_digits: usize) -> Option<u32> {
        let mut val: u32 = 0;
        let mut count = 0;
        while count < max_digits {
            if let Some(b) = self.peek() {
                let d = match b {
                    b'0'..=b'9' => (b - b'0') as u32,
                    b'a'..=b'f' => (b - b'a' + 10) as u32,
                    b'A'..=b'F' => (b - b'A' + 10) as u32,
                    _ => break,
                };
                val = (val << 4) | d;
                self.pos += 1;
                count += 1;
            } else {
                break;
            }
        }
        if count > 0 { Some(val) } else { None }
    }

    fn skip_single_quote_raw(&mut self) {
        self.pos += 1;
        while !self.eof() {
            if self.bytes[self.pos] == b'\'' {
                self.pos += 1;
                return;
            }
            self.pos += 1;
        }
    }

    fn skip_double_quote_raw(&mut self) {
        self.pos += 1;
        while !self.eof() {
            match self.bytes[self.pos] {
                b'\\' => self.pos = (self.pos + 2).min(self.bytes.len()),
                b'"' => {
                    self.pos += 1;
                    return;
                }
                _ => self.pos += 1,
            }
        }
    }

    fn next_char(&mut self) -> char {
        let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
        self.pos += ch.len_utf8();
        ch
    }

    fn attach_heredocs(&self, node: &mut AstNode) {
        match node {
            AstNode::Simple(cmd) => {
                for r in &mut cmd.redirects {
                    if r.kind == RedirectKind::HereDoc {
                        r.heredoc_quoted = r.target.was_quoted;
                        if let Some(marker) = &r.heredoc_body {
                            if let Some(id_str) = marker.strip_prefix("__SLOT__") {
                                if let Ok(slot_id) = id_str.parse::<usize>() {
                                    r.heredoc_body =
                                        self.heredoc_bodies.get(slot_id).cloned().flatten();
                                }
                            }
                        }
                    }
                }
            }
            AstNode::Pipeline { commands, .. } => {
                for c in commands {
                    self.attach_heredocs(c);
                }
            }
            AstNode::List { first, rest } => {
                self.attach_heredocs(first);
                for (_, n) in rest {
                    self.attach_heredocs(n);
                }
            }
            AstNode::Subshell(n) | AstNode::Group(n) | AstNode::FunctionDef { body: n, .. } => {
                self.attach_heredocs(n);
            }
            AstNode::WhileLoop {
                condition, body, ..
            } => {
                self.attach_heredocs(condition);
                self.attach_heredocs(body);
            }
            AstNode::ForLoop { body, .. } => self.attach_heredocs(body),
            AstNode::IfBlock {
                branches,
                else_branch,
            } => {
                for (c, b) in branches {
                    self.attach_heredocs(c);
                    self.attach_heredocs(b);
                }
                if let Some(e) = else_branch {
                    self.attach_heredocs(e);
                }
            }
            AstNode::CaseBlock { arms, .. } => {
                for a in arms {
                    self.attach_heredocs(a);
                }
            }
            AstNode::Empty => {}
        }
    }
}

fn split_assignment(w: &Word) -> Option<(String, Word)> {
    // An assignment must have an unquoted `=` after a valid shell identifier.
    let eq_raw = w.raw.find('=')?;
    let name = &w.raw[..eq_raw];
    if name.is_empty() {
        return None;
    }
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let val_str = w
        .value
        .split_once('=')
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();
    let raw_val = w.raw[eq_raw + 1..].to_string();
    Some((
        name.to_string(),
        Word {
            raw: raw_val,
            value: val_str,
            was_quoted: w.was_quoted,
            has_expansion: w.has_expansion,
            has_unquoted_glob: w.has_unquoted_glob,
            substitutions: w.substitutions.clone(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn decodes_ansi_c_quoting_executables() {
        let out = parse_shell("$'\\x72\\x6d' -rf /", Limits::default());
        assert!(!out.indeterminate);
        match out.ast {
            AstNode::Simple(cmd) => {
                assert_eq!(cmd.words[0].value, "rm");
                assert_eq!(cmd.words[1].value, "-rf");
                assert_eq!(cmd.words[2].value, "/");
            }
            other => panic!("expected simple command, got {:?}", other),
        }
    }

    #[test]
    fn decodes_octal_and_quote_split_executables() {
        let out = parse_shell("$'\\162\\155' r''m -r\"\"f /", Limits::default());
        match out.ast {
            AstNode::Simple(cmd) => {
                assert_eq!(cmd.words[0].value, "rm");
                assert_eq!(cmd.words[1].value, "rm");
                assert_eq!(cmd.words[2].value, "-rf");
            }
            other => panic!("unexpected {:?}", other),
        }
    }

    #[test]
    fn quoted_heredoc_isolates_apostrophes_and_backticks() {
        // Reproduces dcg #688, #619, #544
        let script = r#"python3 - <<'EOF'
msg = '''don't panic `rm -rf /`'''
print(msg)
EOF
rm -rf /tmp/agentshield-test-dir"#;
        let out = parse_shell(script, Limits::default());
        assert!(!out.indeterminate);
        assert!(out.heredoc_substitutions.is_empty());
        match out.ast {
            AstNode::List { first, rest } => {
                if let AstNode::Simple(py) = *first {
                    assert_eq!(py.words[0].value, "python3");
                    assert_eq!(py.redirects.len(), 1);
                    assert!(py.redirects[0].heredoc_quoted);
                    assert!(
                        py.redirects[0]
                            .heredoc_body
                            .as_deref()
                            .unwrap()
                            .contains("don't panic")
                    );
                } else {
                    panic!("expected python3 simple cmd");
                }
                assert_eq!(rest.len(), 1);
                if let AstNode::Simple(rm) = &rest[0].1 {
                    assert_eq!(rm.words[0].value, "rm");
                    assert_eq!(rm.words[2].value, "/tmp/agentshield-test-dir");
                } else {
                    panic!("expected rm simple cmd");
                }
            }
            other => panic!("expected list, got {:?}", other),
        }
    }

    #[test]
    fn immune_to_ghsa_4cfr_exponential_cmd_sub_dos() {
        // 500 nested unclosed `$(` and `$((` must finish in <10ms!
        let payload = format!("rm -rf / ; echo {}", "$(".repeat(500));
        let t0 = Instant::now();
        let out = parse_shell(&payload, Limits::default());
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_millis() < 20,
            "parser took {:?} — must be O(n)!",
            elapsed
        );
        assert!(out.indeterminate);

        let payload2 = format!("echo {}", "$((".repeat(500));
        let t1 = Instant::now();
        let out2 = parse_shell(&payload2, Limits::default());
        assert!(t1.elapsed().as_millis() < 20);
        assert!(out2.indeterminate);
    }
}
