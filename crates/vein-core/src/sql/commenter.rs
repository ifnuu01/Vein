//! Trailing `sqlcommenter` extraction and Simple `Query` `INSERT` literal extraction.

use serde::{Deserialize, Serialize};
use sqlparser::ast::{DollarQuotedString, Expr, Insert, SetExpr, Statement, UnaryOperator, Value};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use std::collections::BTreeMap;

/// Attributes parsed from trailing `sqlcommenter` comments (`/*route='...',traceparent='...'*/`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlCommenter {
    pub attributes: BTreeMap<String, String>,
}

impl SqlCommenter {
    #[must_use]
    pub fn traceparent(&self) -> Option<&str> {
        self.attributes.get("traceparent").map(String::as_str)
    }

    #[must_use]
    pub fn route(&self) -> Option<&str> {
        self.attributes.get("route").map(String::as_str)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attributes.is_empty()
    }
}

/// Extracts `sqlcommenter` key/value attributes from trailing SQL block comments.
///
/// Supports trailing comments before or after an optional semicolon, e.g.:
/// `SELECT 1 /*route='%2Fapi%2Forders',traceparent='00-abc-def-01'*/;`
#[must_use]
pub fn extract_sqlcommenter(sql: &str) -> SqlCommenter {
    let mut out = SqlCommenter::default();
    let mut tail = sql.trim_end();
    if let Some(stripped) = tail.strip_suffix(';') {
        tail = stripped.trim_end();
    }

    while let Some(before_end) = tail.strip_suffix("*/") {
        let Some(open_idx) = before_end.rfind("/*") else {
            break;
        };
        let comment_body = before_end[open_idx + 2..].trim();
        let parsed = parse_sqlcommenter_body(comment_body);
        if parsed.is_empty() {
            break;
        }
        for (k, v) in parsed {
            out.attributes.entry(k).or_insert(v);
        }
        tail = before_end[..open_idx].trim_end();
    }

    out
}

/// Extracts raw literal values from Simple `Query` `INSERT ... VALUES (...)`
/// statements for computing `params_hmac` before values are discarded.
///
/// Returns `None` if `sql` does not contain an `INSERT` with literal `VALUES`.
#[must_use]
pub fn extract_insert_literals(sql: &str) -> Option<Vec<Option<Vec<u8>>>> {
    let dialect = PostgreSqlDialect {};
    let statements = Parser::parse_sql(&dialect, sql).ok()?;
    let mut values = Vec::new();
    let mut found_insert_values = false;

    for stmt in &statements {
        collect_insert_literals_from_stmt(stmt, &mut values, &mut found_insert_values);
    }

    if found_insert_values && !values.is_empty() {
        Some(values)
    } else {
        None
    }
}

fn collect_insert_literals_from_stmt(
    stmt: &Statement,
    out: &mut Vec<Option<Vec<u8>>>,
    found: &mut bool,
) {
    match stmt {
        Statement::Insert(ins) => collect_insert_literals(ins, out, found),
        Statement::Query(query) => {
            if let Some(with) = &query.with {
                for cte in &with.cte_tables {
                    if let SetExpr::Insert(inner) = cte.query.body.as_ref() {
                        collect_insert_literals_from_stmt(inner, out, found);
                    }
                }
            }
            if let SetExpr::Insert(inner) = query.body.as_ref() {
                collect_insert_literals_from_stmt(inner, out, found);
            }
        }
        _ => {}
    }
}

fn collect_insert_literals(ins: &Insert, out: &mut Vec<Option<Vec<u8>>>, found: &mut bool) {
    let Some(source) = &ins.source else {
        return;
    };
    let SetExpr::Values(values) = source.body.as_ref() else {
        return;
    };
    for row in &values.rows {
        for expr in &row.content {
            if let Some(val) = extract_expr_literal(expr) {
                *found = true;
                out.push(val);
            }
        }
    }
}

fn extract_expr_literal(expr: &Expr) -> Option<Option<Vec<u8>>> {
    match expr {
        Expr::Value(v) => match &v.value {
            Value::Null => Some(None),
            Value::Number(n, _) => Some(Some(n.as_bytes().to_vec())),
            Value::SingleQuotedString(s)
            | Value::DollarQuotedString(DollarQuotedString { value: s, .. })
            | Value::EscapedStringLiteral(s)
            | Value::NationalStringLiteral(s)
            | Value::HexStringLiteral(s) => Some(Some(s.as_bytes().to_vec())),
            Value::Boolean(b) => Some(Some(if *b {
                b"true".to_vec()
            } else {
                b"false".to_vec()
            })),
            _ => None,
        },
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr: inner,
        } => {
            if let Expr::Value(v) = inner.as_ref()
                && let Value::Number(n, _) = &v.value
            {
                return Some(Some(format!("-{n}").into_bytes()));
            }
            None
        }
        Expr::Cast { expr: inner, .. } | Expr::Nested(inner) => extract_expr_literal(inner),
        _ => None,
    }
}

fn parse_sqlcommenter_body(body: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let Some((key, after_eq)) = parse_commenter_key(body, bytes, i) else {
            return Vec::new();
        };
        let Some((val, next_pos)) = parse_commenter_quoted_value(body, bytes, after_eq) else {
            return Vec::new();
        };
        pairs.push((key, percent_decode(&val)));
        i = next_pos;
    }

    if pairs
        .iter()
        .any(|(k, _)| matches!(k.to_ascii_uppercase().as_str(), "SELECT" | "FROM"))
    {
        return Vec::new();
    }

    pairs
}

fn parse_commenter_key(body: &str, bytes: &[u8], start: usize) -> Option<(String, usize)> {
    let mut i = start;
    while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
        i += 1;
    }
    if bytes.get(i) != Some(&b'=') {
        return None;
    }
    let key = body[start..i].trim();
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return None;
    }
    Some((key.to_owned(), i + 1))
}

fn parse_commenter_quoted_value(body: &str, bytes: &[u8], mut i: usize) -> Option<(String, usize)> {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if bytes.get(i) != Some(&b'\'') {
        return None;
    }
    i += 1;

    let mut raw_val = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\'') {
            raw_val.push('\'');
            i += 2;
            continue;
        }
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                raw_val.push('\'');
                i += 2;
                continue;
            }
            return Some((raw_val, i + 1));
        }
        let ch = body[i..].chars().next()?;
        raw_val.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            decoded.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(decoded).unwrap_or_else(|_| input.to_owned())
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
