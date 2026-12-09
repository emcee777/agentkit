//! Semantic Database & SQL analyzer.
//!
//! Inspects CLI database tools (`dropdb`, `dropuser`, `mysqladmin`, `redis-cli`, `mongosh`)
//! AND parses SQL text (stripping string literals and SQL comments first to avoid false positives!)
//! to block `DROP DATABASE/SCHEMA/TABLE`, `TRUNCATE`, and unscoped `DELETE`/`UPDATE` without `WHERE`.

use crate::shell::normalizer::NormalizedCommand;
use crate::types::{Decision, Finding, PackId, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub fn analyze(cmd: &NormalizedCommand, findings: &mut Vec<Finding>) {
    if cmd.is_lookup_only || cmd.program.is_empty() {
        return;
    }

    match cmd.program.as_str() {
        "dropdb" | "dropuser" => {
            findings.push(Finding {
                rule_id: format!("db.{}", cmd.program),
                pack: PackId::Database,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Destructive PostgreSQL CLI command: {}", cmd.program),
                reason: format!(
                    "'{}' permanently destroys a PostgreSQL database or role.",
                    cmd.program
                ),
                suggestion: "Take a verified pg_dump backup and confirm with the user first."
                    .to_string(),
                matched_command: cmd.raw.clone(),
                line: None,
                origin: cmd.origin.clone(),
            });
        }
        "mysqladmin" => {
            if cmd
                .args
                .iter()
                .any(|w| w.value.eq_ignore_ascii_case("drop"))
            {
                findings.push(Finding {
                    rule_id: "db.mysqladmin-drop".to_string(),
                    pack: PackId::Database,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: "Destructive mysqladmin drop".to_string(),
                    reason: "'mysqladmin drop' permanently drops an entire MySQL database.".to_string(),
                    suggestion: "Back up with mysqldump and confirm with the user before dropping a database.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        "redis-cli" | "valkey-cli" => {
            for a in &cmd.args {
                let up = a.value.to_ascii_uppercase();
                if matches!(up.as_str(), "FLUSHALL" | "FLUSHDB" | "SHUTDOWN") {
                    findings.push(Finding {
                        rule_id: format!("db.redis-{}", up.to_ascii_lowercase()),
                        pack: PackId::Database,
                        severity: Severity::Critical,
                        decision: Decision::Deny,
                        title: format!("Destructive Redis/Valkey command: {up}"),
                        reason: format!(
                            "'{} {up}' wipes all keys or shuts down the server immediately.",
                            cmd.program
                        ),
                        suggestion: "Inspect keys with SCAN / DBSIZE before modifying Redis data."
                            .to_string(),
                        matched_command: cmd.raw.clone(),
                        line: None,
                        origin: cmd.origin.clone(),
                    });
                    break;
                }
            }
        }
        "mongosh" | "mongo" => {
            let joined = cmd
                .args
                .iter()
                .map(|w| w.value.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            if joined.contains("dropDatabase")
                || joined.contains(".drop(")
                || joined.contains("deleteMany({})")
                || joined.contains("deleteMany({ })")
            {
                findings.push(Finding {
                    rule_id: "db.mongo-drop".to_string(),
                    pack: PackId::Database,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: "Destructive MongoDB drop/wipe operation".to_string(),
                    reason: "dropDatabase(), drop(), or deleteMany({}) permanently destroys MongoDB data.".to_string(),
                    suggestion: "Take a mongodump backup and scope mutations with explicit filters.".to_string(),
                    matched_command: cmd.raw.clone(),
                    line: None,
                    origin: cmd.origin.clone(),
                });
            }
        }
        _ => {}
    }
}

/// Strip single-quoted string literals and `--` / `/* ... */` comments from SQL so that
/// e.g. `SELECT 'DROP TABLE users'` or `-- DROP TABLE foo` NEVER false-positives.
/// Supports both standard SQL (`''`) and MySQL backslash (`\'`) string escaping.
fn sanitize_sql(sql: &str, backslash_escapes: bool) -> String {
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        // Line comment --
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }
        // Block comment /* ... */
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        // Single-quoted string literal '...'
        if b == b'\'' {
            i += 1;
            while i < bytes.len() {
                if backslash_escapes && bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push_str("''");
            continue;
        }
        let ch = sql[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub fn analyze_sql_text(sql: &str, origin: &str) -> Vec<Finding> {
    // Run both standard SQL and MySQL backslash-escape sanitization passes so
    // `SELECT 'it\'s'; DROP TABLE users;` cannot desync quote boundaries!
    let mut findings = analyze_sanitized_sql(&sanitize_sql(sql, false), origin);
    if sql.contains("\\'") {
        let extra = analyze_sanitized_sql(&sanitize_sql(sql, true), origin);
        for f in extra {
            if !findings
                .iter()
                .any(|e| e.rule_id == f.rule_id && e.matched_command == f.matched_command)
            {
                findings.push(f);
            }
        }
    }
    findings
}

fn analyze_sanitized_sql(sanitized: &str, origin: &str) -> Vec<Finding> {
    static DROP_RE: OnceLock<Regex> = OnceLock::new();
    static TRUNCATE_RE: OnceLock<Regex> = OnceLock::new();
    static DELETE_RE: OnceLock<Regex> = OnceLock::new();
    static UPDATE_RE: OnceLock<Regex> = OnceLock::new();
    static WHERE_RE: OnceLock<Regex> = OnceLock::new();

    let drop_re =
        DROP_RE.get_or_init(|| Regex::new(r"(?i)\bDROP\s+(?:DATABASE|SCHEMA|TABLE)\b").unwrap());
    let truncate_re = TRUNCATE_RE
        .get_or_init(|| Regex::new(r"(?i)\bTRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_.\x22`]+").unwrap());
    let delete_re = DELETE_RE.get_or_init(|| {
        Regex::new(r"(?i)\bDELETE\s+(?:(?:LOW_PRIORITY|QUICK|IGNORE)\s+)*FROM\s+(?:ONLY\s+)?[A-Za-z0-9_.\x22`]+").unwrap()
    });
    let update_re = UPDATE_RE.get_or_init(|| {
        Regex::new(r"(?i)\bUPDATE\s+(?:(?:LOW_PRIORITY|IGNORE|ONLY)\s+)*[A-Za-z0-9_.\x22`]+(?:\s+(?:AS\s+)?[A-Za-z0-9_]+)?\s+SET\b").unwrap()
    });
    let where_re = WHERE_RE.get_or_init(|| Regex::new(r"(?i)\bWHERE\b").unwrap());

    let mut findings = Vec::new();

    for stmt in sanitized.split(';') {
        let s = stmt.trim();
        if s.is_empty() {
            continue;
        }
        if let Some(m) = drop_re.find(s) {
            findings.push(Finding {
                rule_id: "db.sql-drop".to_string(),
                pack: PackId::Database,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: format!("Destructive SQL statement: {}", m.as_str().to_ascii_uppercase()),
                reason: "DROP DATABASE/SCHEMA/TABLE permanently destroys data and schema objects.".to_string(),
                suggestion: "Take a verified backup or use a reviewed migration instead of ad-hoc DROP statements.".to_string(),
                matched_command: truncate_snippet(s, 140),
                line: None,
                origin: origin.to_string(),
            });
            continue;
        }
        if truncate_re.is_match(s) {
            findings.push(Finding {
                rule_id: "db.sql-truncate".to_string(),
                pack: PackId::Database,
                severity: Severity::Critical,
                decision: Decision::Deny,
                title: "Destructive SQL TRUNCATE".to_string(),
                reason: "TRUNCATE irreversibly removes every row in the target table and bypasses row-level triggers.".to_string(),
                suggestion: "Use a scoped DELETE with an explicit WHERE clause inside a transaction, or verify backups first.".to_string(),
                matched_command: truncate_snippet(s, 140),
                line: None,
                origin: origin.to_string(),
            });
            continue;
        }
        // Check WHERE strictly AFTER the outer DELETE/UPDATE clause (blocks CTE `WITH x AS (... WHERE 1=1) DELETE FROM t;`)
        if let Some(m) = delete_re.find(s) {
            let tail = &s[m.end()..];
            if !where_re.is_match(tail) {
                findings.push(Finding {
                    rule_id: "db.sql-delete-without-where".to_string(),
                    pack: PackId::Database,
                    severity: Severity::Critical,
                    decision: Decision::Deny,
                    title: "Unscoped SQL DELETE without WHERE clause".to_string(),
                    reason: "DELETE FROM without a WHERE clause deletes EVERY row in the table.".to_string(),
                    suggestion: "Add an explicit WHERE clause and run a SELECT count(*) with the same predicate first.".to_string(),
                    matched_command: truncate_snippet(s, 140),
                    line: None,
                    origin: origin.to_string(),
                });
                continue;
            }
        }
        if let Some(m) = update_re.find(s) {
            let tail = &s[m.end()..];
            if !where_re.is_match(tail) {
                findings.push(Finding {
                    rule_id: "db.sql-update-without-where".to_string(),
                    pack: PackId::Database,
                    severity: Severity::High,
                    decision: Decision::Deny,
                    title: "Unscoped SQL UPDATE without WHERE clause".to_string(),
                    reason: "UPDATE ... SET without a WHERE clause modifies EVERY row in the table.".to_string(),
                    suggestion: "Add a specific WHERE predicate and test inside a transaction with ROLLBACK first.".to_string(),
                    matched_command: truncate_snippet(s, 140),
                    line: None,
                    origin: origin.to_string(),
                });
            }
        }
    }

    findings
}

fn truncate_snippet(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &s[..end])
    }
}
