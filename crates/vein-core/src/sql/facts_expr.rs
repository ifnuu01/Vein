//! Literal-sensitive, JSONB, lock-clause, and expression-walking helpers
//! for PostgreSQL AST fact extraction.

use super::facts::{FactAccumulator, SqlFacts, StatementKind};
use sqlparser::ast::{
    AccessExpr, BinaryOperator, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, LimitClause,
    LockType, Query, Statement, Subscript, Value,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};
use std::collections::HashSet;

/// Extracts an unsigned integer literal from a top-level `OFFSET` expression.
pub(super) fn query_offset_value(query: &Query) -> Option<u64> {
    match &query.limit_clause {
        Some(LimitClause::LimitOffset {
            offset: Some(off), ..
        }) => extract_u64_literal(&off.value),
        Some(LimitClause::OffsetCommaLimit { offset, .. }) => extract_u64_literal(offset),
        Some(LimitClause::LimitOffset { offset: None, .. }) | None => None,
    }
}

pub(super) fn extract_u64_literal(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Nested(inner) => extract_u64_literal(inner),
        Expr::Value(val) => match &val.value {
            Value::Number(raw, _) => raw.replace('_', "").parse::<u64>().ok(),
            _ => None,
        },
        _ => None,
    }
}

/// Returns `true` when `query.locks` requests an update lock (`FOR UPDATE`).
pub(super) fn query_has_for_update(query: &Query) -> bool {
    query
        .locks
        .iter()
        .any(|lock| lock.lock_type == LockType::Update)
}

/// Returns `true` for PostgreSQL JSONB operators (`->`, `->>`, `#>`, `#>>`, `@>`, `<@`, `?`, `?&`, `?|`).
pub(super) const fn is_jsonb_binary_op(op: &BinaryOperator) -> bool {
    matches!(
        op,
        BinaryOperator::Arrow
            | BinaryOperator::LongArrow
            | BinaryOperator::HashArrow
            | BinaryOperator::HashLongArrow
            | BinaryOperator::AtArrow
            | BinaryOperator::ArrowAt
            | BinaryOperator::Question
            | BinaryOperator::QuestionAnd
            | BinaryOperator::QuestionPipe
    )
}

/// Returns `true` if `pattern` is a string literal starting with `%` (e.g. `'%foo'`).
pub(super) fn is_leading_wildcard_pattern(pattern: &Expr) -> bool {
    match pattern {
        Expr::Nested(inner) | Expr::Cast { expr: inner, .. } => is_leading_wildcard_pattern(inner),
        Expr::Value(val) => match &val.value {
            Value::SingleQuotedString(s)
            | Value::DoubleQuotedString(s)
            | Value::EscapedStringLiteral(s)
            | Value::UnicodeStringLiteral(s)
            | Value::NationalStringLiteral(s) => s.starts_with('%'),
            Value::DollarQuotedString(dq) => dq.value.starts_with('%'),
            _ => false,
        },
        _ => false,
    }
}

/// Returns `true` for numeric or string literals (excluding booleans, NULL, and placeholders).
pub(super) const fn is_counted_literal(value: &Value) -> bool {
    matches!(
        value,
        Value::Number(_, _)
            | Value::SingleQuotedString(_)
            | Value::DoubleQuotedString(_)
            | Value::DollarQuotedString(_)
            | Value::EscapedStringLiteral(_)
            | Value::UnicodeStringLiteral(_)
            | Value::NationalStringLiteral(_)
            | Value::SingleQuotedByteStringLiteral(_)
            | Value::DoubleQuotedByteStringLiteral(_)
            | Value::TripleSingleQuotedString(_)
            | Value::TripleDoubleQuotedString(_)
            | Value::TripleSingleQuotedByteStringLiteral(_)
            | Value::TripleDoubleQuotedByteStringLiteral(_)
            | Value::SingleQuotedRawStringLiteral(_)
            | Value::DoubleQuotedRawStringLiteral(_)
            | Value::TripleSingleQuotedRawStringLiteral(_)
            | Value::TripleDoubleQuotedRawStringLiteral(_)
            | Value::QuoteDelimitedStringLiteral(_)
            | Value::NationalQuoteDelimitedStringLiteral(_)
            | Value::HexStringLiteral(_)
    )
}

/// `sqlparser` 0.64 supports `FOR UPDATE` and `FOR SHARE` in `parse_lock`, but rejects
/// PostgreSQL's `FOR NO KEY UPDATE` / `FOR KEY SHARE`. When primary parsing fails, rewrite
/// non-string/non-comment `FOR NO KEY UPDATE` token sequences to `FOR UPDATE` and retry.
pub(super) fn try_parse_pg_for_no_key_update(
    dialect: &PostgreSqlDialect,
    sql: &str,
) -> Option<Vec<Statement>> {
    let tokens = Tokenizer::new(dialect, sql).tokenize().ok()?;
    let mut non_ws: Vec<(usize, &Token)> = tokens
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            !matches!(
                t,
                Token::Whitespace(
                    Whitespace::Space
                        | Whitespace::Newline
                        | Whitespace::Tab
                        | Whitespace::SingleLineComment { .. }
                        | Whitespace::MultiLineComment(_)
                ) | Token::EOF
            )
        })
        .collect();

    let mut skip_indices: Vec<usize> = Vec::new();
    for win in non_ws.windows(4) {
        if is_unquoted_word(win[0].1, "for")
            && is_unquoted_word(win[1].1, "no")
            && is_unquoted_word(win[2].1, "key")
            && is_unquoted_word(win[3].1, "update")
        {
            skip_indices.push(win[1].0);
            skip_indices.push(win[2].0);
        }
    }
    if skip_indices.is_empty() {
        return None;
    }

    non_ws.clear();
    let mut rewritten = String::with_capacity(sql.len());
    for (idx, tok) in tokens.iter().enumerate() {
        if skip_indices.contains(&idx) || matches!(tok, Token::EOF) {
            continue;
        }
        rewritten.push_str(&tok.to_string());
    }
    Parser::parse_sql(dialect, &rewritten).ok()
}

fn is_unquoted_word(token: &Token, expected_lower: &str) -> bool {
    matches!(
        token,
        Token::Word(w) if w.quote_style.is_none() && w.value.eq_ignore_ascii_case(expected_lower)
    )
}

impl FactAccumulator {
    pub(super) fn walk_expr_node(
        &mut self,
        expr: &Expr,
        track_where_cols: bool,
        count_literals: bool,
    ) {
        match expr {
            Expr::Identifier(ident) => {
                if track_where_cols {
                    self.record_where_column(ident);
                }
            }
            Expr::CompoundIdentifier(parts) => {
                if track_where_cols && let Some(last) = parts.last() {
                    self.record_where_column(last);
                }
            }
            Expr::Value(val) => {
                if count_literals && is_counted_literal(&val.value) {
                    self.record_dynamic_literal();
                }
            }
            Expr::BinaryOp { left, op, right } => {
                if is_jsonb_binary_op(op) {
                    self.mark_jsonb_operator();
                }
                if matches!(
                    op,
                    BinaryOperator::PGLikeMatch
                        | BinaryOperator::PGILikeMatch
                        | BinaryOperator::PGNotLikeMatch
                        | BinaryOperator::PGNotILikeMatch
                ) && is_leading_wildcard_pattern(right)
                {
                    self.mark_leading_wildcard_like();
                }
                self.walk_expr_node(left, track_where_cols, count_literals);
                self.walk_expr_node(right, track_where_cols, count_literals);
            }
            Expr::AnyOp { left, right, .. }
            | Expr::AllOp { left, right, .. }
            | Expr::IsDistinctFrom(left, right)
            | Expr::IsNotDistinctFrom(left, right) => {
                self.walk_expr_node(left, track_where_cols, count_literals);
                self.walk_expr_node(right, track_where_cols, count_literals);
            }
            Expr::UnaryOp { expr: inner, .. }
            | Expr::Nested(inner)
            | Expr::IsNull(inner)
            | Expr::IsNotNull(inner)
            | Expr::IsTrue(inner)
            | Expr::IsFalse(inner)
            | Expr::IsNotTrue(inner)
            | Expr::IsNotFalse(inner)
            | Expr::IsUnknown(inner)
            | Expr::IsNotUnknown(inner)
            | Expr::Cast { expr: inner, .. }
            | Expr::Collate { expr: inner, .. } => {
                self.walk_expr_node(inner, track_where_cols, count_literals);
            }
            Expr::AtTimeZone {
                timestamp,
                time_zone,
            } => {
                self.walk_expr_node(timestamp, track_where_cols, count_literals);
                self.walk_expr_node(time_zone, false, false);
            }
            Expr::In {
                expr: inner,
                target,
                ..
            } => {
                self.walk_expr_node(inner, track_where_cols, count_literals);
                self.walk_in_target_node(target, track_where_cols, count_literals);
            }
            Expr::Between {
                expr: inner,
                low,
                high,
                ..
            } => {
                self.walk_expr_node(inner, track_where_cols, count_literals);
                self.walk_expr_node(low, track_where_cols, count_literals);
                self.walk_expr_node(high, track_where_cols, count_literals);
            }
            Expr::Like {
                expr: inner,
                pattern,
                escape_char,
                ..
            }
            | Expr::ILike {
                expr: inner,
                pattern,
                escape_char,
                ..
            } => {
                if is_leading_wildcard_pattern(pattern) {
                    self.mark_leading_wildcard_like();
                }
                self.walk_expr_node(inner, track_where_cols, count_literals);
                self.walk_expr_node(pattern, track_where_cols, count_literals);
                if let Some(esc) = escape_char {
                    self.walk_expr_node(esc, false, false);
                }
            }
            Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
                self.walk_query(subquery, false);
            }
            Expr::Case {
                operand,
                conditions,
                else_result,
                ..
            } => {
                if let Some(op) = operand {
                    self.walk_expr_node(op, track_where_cols, count_literals);
                }
                for branch in conditions {
                    self.walk_expr_node(&branch.condition, track_where_cols, count_literals);
                    self.walk_expr_node(&branch.result, track_where_cols, count_literals);
                }
                if let Some(el) = else_result {
                    self.walk_expr_node(el, track_where_cols, count_literals);
                }
            }
            Expr::Function(func) => {
                self.walk_function_args(&func.args, track_where_cols, count_literals);
                self.walk_function_args(&func.parameters, false, false);
                if let Some(filter) = &func.filter {
                    self.walk_expr_node(filter, false, count_literals);
                }
            }
            Expr::Tuple(items) => {
                for item in items {
                    self.walk_expr_node(item, track_where_cols, count_literals);
                }
            }
            Expr::Array(arr) => {
                for item in &arr.elem {
                    self.walk_expr_node(item, track_where_cols, count_literals);
                }
            }
            Expr::CompoundFieldAccess { root, access_chain } => {
                self.walk_expr_node(root, track_where_cols, count_literals);
                for acc in access_chain {
                    if let AccessExpr::Subscript(Subscript::Index { index }) = acc {
                        self.walk_expr_node(index, false, false);
                    }
                }
            }
            _ => {}
        }
    }

    fn walk_function_args(
        &mut self,
        args: &FunctionArguments,
        track_where_cols: bool,
        count_literals: bool,
    ) {
        match args {
            FunctionArguments::None => {}
            FunctionArguments::Subquery(subquery) => self.walk_query(subquery, false),
            FunctionArguments::List(list) => {
                for arg in &list.args {
                    let arg_expr = match arg {
                        FunctionArg::Unnamed(e)
                        | FunctionArg::Named { arg: e, .. }
                        | FunctionArg::ExprNamed { arg: e, .. } => e,
                    };
                    if let FunctionArgExpr::Expr(e) = arg_expr {
                        self.walk_expr_node(e, track_where_cols, count_literals);
                    }
                }
            }
        }
    }
}

pub(super) fn higher_impact_kind(a: StatementKind, b: StatementKind) -> StatementKind {
    if kind_priority(b) > kind_priority(a) {
        b
    } else {
        a
    }
}

const fn kind_priority(kind: StatementKind) -> u8 {
    match kind {
        StatementKind::Other => 0,
        StatementKind::Select => 1,
        StatementKind::Insert => 2,
        StatementKind::Update => 3,
        StatementKind::Delete => 4,
        StatementKind::Ddl => 5,
    }
}

pub(super) fn merge_facts(mut a: SqlFacts, b: SqlFacts) -> SqlFacts {
    let prio_a = kind_priority(a.kind);
    let prio_b = kind_priority(b.kind);
    let kind = higher_impact_kind(a.kind, b.kind);
    let has_where = if prio_b > prio_a {
        b.has_where
    } else if prio_a > prio_b {
        a.has_where
    } else if matches!(kind, StatementKind::Update | StatementKind::Delete) {
        a.has_where && b.has_where
    } else {
        a.has_where || b.has_where
    };

    let mut seen: HashSet<String> = a.tables.iter().cloned().collect();
    for tbl in b.tables {
        if seen.insert(tbl.clone()) {
            a.tables.push(tbl);
        }
    }
    let mut seen_writes: HashSet<String> = a.write_tables.iter().cloned().collect();
    for tbl in b.write_tables {
        if seen_writes.insert(tbl.clone()) {
            a.write_tables.push(tbl);
        }
    }
    let mut seen_cols: HashSet<String> = a.where_columns.iter().cloned().collect();
    for col in b.where_columns {
        if seen_cols.insert(col.clone()) {
            a.where_columns.push(col);
        }
    }
    if a.insert_columns.is_empty() {
        a.insert_columns = b.insert_columns;
    }

    SqlFacts {
        kind,
        tables: a.tables,
        write_tables: a.write_tables,
        has_where,
        has_limit: a.has_limit || b.has_limit,
        insert_columns: a.insert_columns,
        ddl_kind: a.ddl_kind.or(b.ddl_kind),
        where_columns: a.where_columns,
        has_ctes: a.has_ctes || b.has_ctes,
        has_wildcard_projection: a.has_wildcard_projection || b.has_wildcard_projection,
        offset_value: match (a.offset_value, b.offset_value) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (x, y) => x.or(y),
        },
        has_leading_wildcard_like: a.has_leading_wildcard_like || b.has_leading_wildcard_like,
        has_for_update: a.has_for_update || b.has_for_update,
        has_jsonb_operator: a.has_jsonb_operator || b.has_jsonb_operator,
        dynamic_literal_predicates: a.dynamic_literal_predicates + b.dynamic_literal_predicates,
    }
}
