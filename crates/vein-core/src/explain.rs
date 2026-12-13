//! Read-only SQL validation and PostgreSQL `EXPLAIN (FORMAT JSON)` plan analyzer.

use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    Expr, InTarget, Query, Select, SelectItem, SetExpr, Statement, TableFactor, TableWithJoins,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer};
use std::collections::BTreeSet;

/// Row-count threshold above which a `Seq Scan` triggers a missing-index recommendation.
pub const SEQ_SCAN_ROWS_THRESHOLD: u64 = 1000;
/// Total-cost threshold above which a `Seq Scan` triggers a missing-index recommendation.
pub const SEQ_SCAN_COST_THRESHOLD: f64 = 100.0;

/// Single `Seq Scan` node extracted from a PostgreSQL `EXPLAIN (FORMAT JSON)` plan tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainSeqScan {
    pub relation: String,
    pub estimated_rows: u64,
    pub total_cost: f64,
    pub filter: Option<String>,
}

/// Summary extracted from a PostgreSQL `EXPLAIN (FORMAT JSON)` output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExplainSummary {
    pub total_cost: f64,
    pub seq_scans: Vec<ExplainSeqScan>,
    pub has_seq_scan_warning: bool,
    pub recommendation: Option<String>,
}

/// Validates that `sql` is strictly a single read-only `SELECT` query suitable for `EXPLAIN`.
///
/// Rejects empty SQL, multi-statement strings, DDL/DML (`INSERT`/`UPDATE`/`DELETE`/`DROP`/etc.),
/// write CTEs (`WITH d AS (DELETE ...) SELECT ...`), `SELECT INTO`, and locking clauses
/// (`FOR UPDATE`/`FOR SHARE`).
pub fn validate_explainable_select(sql: &str) -> Result<String, String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err("SQL query cannot be empty".to_owned());
    }

    let dialect = PostgreSqlDialect {};
    let (statements, effective_sql) = match Parser::parse_sql(&dialect, trimmed) {
        Ok(stmts) => (stmts, trimmed.to_owned()),
        Err(first_err) => {
            let Some(rewritten) = rewrite_question_placeholders(trimmed) else {
                return Err(format!("invalid PostgreSQL query: {first_err}"));
            };
            let stmts = Parser::parse_sql(&dialect, &rewritten)
                .map_err(|err| format!("invalid PostgreSQL query: {err}"))?;
            (stmts, rewritten)
        }
    };

    if statements.is_empty() {
        return Err("SQL query cannot be empty".to_owned());
    }
    if statements.len() > 1 {
        return Err("multi-statement SQL is not allowed for read-only EXPLAIN".to_owned());
    }

    let Some(first) = statements.first() else {
        return Err("SQL query cannot be empty".to_owned());
    };

    match first {
        Statement::Query(query) => validate_query(query)?,
        _ => return Err("only single read-only SELECT queries are allowed for EXPLAIN".to_owned()),
    }

    let clean = effective_sql.trim_end_matches(';').trim();
    if clean.is_empty() {
        return Err("SQL query cannot be empty".to_owned());
    }
    Ok(clean.to_owned())
}

fn rewrite_question_placeholders(sql: &str) -> Option<String> {
    let dialect = PostgreSqlDialect {};
    let tokens = Tokenizer::new(&dialect, sql).tokenize().ok()?;
    let mut out = String::with_capacity(sql.len() + 16);
    let mut param_idx = 0usize;
    let mut i = 0usize;
    let mut replaced = false;

    while i < tokens.len() {
        let tok = &tokens[i];
        if matches!(tok, Token::EOF) {
            break;
        }
        // Handle Vein's collapsed IN-list placeholder `(?+)` -> `($N)`.
        if matches!(tok, Token::LParen)
            && tokens.get(i + 1).is_some_and(is_question_token)
            && matches!(tokens.get(i + 2), Some(Token::Plus))
            && matches!(tokens.get(i + 3), Some(Token::RParen))
        {
            param_idx += 1;
            out.push_str(&format!("(${param_idx})"));
            i += 4;
            replaced = true;
            continue;
        }
        if is_question_token(tok) {
            param_idx += 1;
            out.push_str(&format!("${param_idx}"));
            replaced = true;
        } else {
            out.push_str(&tok.to_string());
        }
        i += 1;
    }

    replaced.then_some(out)
}

fn is_question_token(tok: &Token) -> bool {
    matches!(tok, Token::Placeholder(s) if s == "?") || tok.to_string() == "?"
}

fn validate_query(query: &Query) -> Result<(), String> {
    if !query.locks.is_empty() {
        return Err(
            "locking clauses (e.g. FOR UPDATE) are not allowed in read-only EXPLAIN".to_owned(),
        );
    }

    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            validate_query(&cte.query)?;
        }
    }

    validate_set_expr(&query.body)
}

fn validate_set_expr(body: &SetExpr) -> Result<(), String> {
    match body {
        SetExpr::Select(select) => validate_select(select),
        SetExpr::Query(inner) => validate_query(inner),
        SetExpr::SetOperation { left, right, .. } => {
            validate_set_expr(left)?;
            validate_set_expr(right)
        }
        SetExpr::Values(_) | SetExpr::Table(_) => Ok(()),
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => Err(
            "write operations (INSERT/UPDATE/DELETE/MERGE) are not allowed in read-only EXPLAIN"
                .to_owned(),
        ),
    }
}

fn validate_select(select: &Select) -> Result<(), String> {
    if select.into.is_some() {
        return Err("SELECT INTO is not allowed in read-only EXPLAIN".to_owned());
    }

    for twj in &select.from {
        validate_table_with_joins(twj)?;
    }

    for item in &select.projection {
        match item {
            SelectItem::UnnamedExpr(expr)
            | SelectItem::ExprWithAlias { expr, .. }
            | SelectItem::ExprWithAliases { expr, .. } => validate_expr(expr)?,
            SelectItem::QualifiedWildcard(_, _) | SelectItem::Wildcard(_) => {}
        }
    }

    if let Some(selection) = &select.selection {
        validate_expr(selection)?;
    }
    if let Some(having) = &select.having {
        validate_expr(having)?;
    }

    Ok(())
}

fn validate_table_with_joins(twj: &TableWithJoins) -> Result<(), String> {
    validate_table_factor(&twj.relation)?;
    for join in &twj.joins {
        validate_table_factor(&join.relation)?;
    }
    Ok(())
}

fn validate_table_factor(factor: &TableFactor) -> Result<(), String> {
    match factor {
        TableFactor::Derived { subquery, .. } => validate_query(subquery),
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => validate_table_with_joins(table_with_joins),
        _ => Ok(()),
    }
}

fn validate_expr(expr: &Expr) -> Result<(), String> {
    match expr {
        Expr::Subquery(subquery) | Expr::Exists { subquery, .. } => validate_query(subquery),
        Expr::BinaryOp { left, right, .. } => {
            validate_expr(left)?;
            validate_expr(right)
        }
        Expr::UnaryOp { expr, .. }
        | Expr::Nested(expr)
        | Expr::Cast { expr, .. }
        | Expr::IsNull(expr)
        | Expr::IsNotNull(expr) => validate_expr(expr),
        Expr::In { expr, target, .. } => {
            validate_expr(expr)?;
            match target {
                InTarget::List(list) => {
                    for item in list {
                        validate_expr(item)?;
                    }
                    Ok(())
                }
                InTarget::Subquery(subquery) => validate_query(subquery),
                InTarget::Unnest(arr) => validate_expr(arr),
                InTarget::Table { .. } => Ok(()),
            }
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            validate_expr(expr)?;
            validate_expr(low)?;
            validate_expr(high)
        }
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(op) = operand {
                validate_expr(op)?;
            }
            for cw in conditions {
                validate_expr(&cw.condition)?;
                validate_expr(&cw.result)?;
            }
            if let Some(el) = else_result {
                validate_expr(el)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Parses PostgreSQL `EXPLAIN (FORMAT JSON)` output into an [`ExplainSummary`].
pub fn parse_explain_json(raw_json: &str) -> Result<ExplainSummary, String> {
    let parsed: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|err| format!("invalid EXPLAIN JSON: {err}"))?;

    let root_obj = match &parsed {
        serde_json::Value::Array(items) => items
            .first()
            .and_then(|v| v.as_object())
            .ok_or_else(|| "EXPLAIN JSON array is missing plan entry".to_owned())?,
        serde_json::Value::Object(obj) => obj,
        _ => return Err("EXPLAIN JSON must be an array or object".to_owned()),
    };

    let plan = root_obj
        .get("Plan")
        .ok_or_else(|| "EXPLAIN JSON is missing root `Plan` object".to_owned())?;

    let total_cost = plan
        .get("Total Cost")
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);

    let mut seq_scans = Vec::new();
    collect_seq_scans(plan, &mut seq_scans);

    let mut flagged_relations = BTreeSet::new();
    for scan in &seq_scans {
        if scan.estimated_rows >= SEQ_SCAN_ROWS_THRESHOLD
            || scan.total_cost >= SEQ_SCAN_COST_THRESHOLD
        {
            flagged_relations.insert(scan.relation.clone());
        }
    }

    let has_seq_scan_warning = !flagged_relations.is_empty();
    let recommendation = if has_seq_scan_warning {
        let tables: Vec<String> = flagged_relations.into_iter().collect();
        Some(format!(
            "missing-index-seq-scan: consider indexing filter columns on {}",
            tables.join(", ")
        ))
    } else {
        None
    };

    Ok(ExplainSummary {
        total_cost,
        seq_scans,
        has_seq_scan_warning,
        recommendation,
    })
}

fn collect_seq_scans(node: &serde_json::Value, out: &mut Vec<ExplainSeqScan>) {
    if node.get("Node Type").and_then(serde_json::Value::as_str) == Some("Seq Scan") {
        let relation = node
            .get("Relation Name")
            .and_then(serde_json::Value::as_str)
            .or_else(|| node.get("Alias").and_then(serde_json::Value::as_str))
            .unwrap_or("unknown")
            .to_owned();
        let estimated_rows = extract_u64_field(node.get("Plan Rows"));
        let total_cost = node
            .get("Total Cost")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or(0.0);
        let filter = node
            .get("Filter")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        out.push(ExplainSeqScan {
            relation,
            estimated_rows,
            total_cost,
            filter,
        });
    }

    if let Some(children) = node.get("Plans").and_then(serde_json::Value::as_array) {
        for child in children {
            collect_seq_scans(child, out);
        }
    }
}

fn extract_u64_field(val: Option<&serde_json::Value>) -> u64 {
    let Some(v) = val else {
        return 0;
    };
    if let Some(n) = v.as_u64() {
        return n;
    }
    if let Some(f) = v.as_f64() {
        if !f.is_finite() || f <= 0.0 {
            return 0;
        }
        return format!("{:.0}", f.round())
            .parse::<u64>()
            .unwrap_or(u64::MAX);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_accepts_read_only_selects_and_rejects_writes_and_multi_statements() {
        assert_eq!(
            validate_explainable_select("  SELECT id, email FROM users WHERE id = $1; "),
            Ok("SELECT id, email FROM users WHERE id = $1".to_owned())
        );
        assert!(validate_explainable_select("SELECT id FROM users WHERE id = ?").is_ok());
        assert!(
            validate_explainable_select(
                "WITH active AS (SELECT id FROM users WHERE active = true) SELECT * FROM active"
            )
            .is_ok()
        );
        assert!(
            validate_explainable_select("SELECT id FROM users UNION ALL SELECT id FROM admins")
                .is_ok()
        );

        assert!(validate_explainable_select("").is_err());
        assert!(validate_explainable_select("DELETE FROM users WHERE id = 1").is_err());
        assert!(validate_explainable_select("INSERT INTO users (name) VALUES ('a')").is_err());
        assert!(validate_explainable_select("UPDATE users SET name = 'a' WHERE id = 1").is_err());
        assert!(validate_explainable_select("DROP TABLE users").is_err());
        assert!(validate_explainable_select("SELECT * FROM users FOR UPDATE").is_err());
        assert!(validate_explainable_select("SELECT * INTO tmp_users FROM users").is_err());
        assert!(
            validate_explainable_select(
                "WITH d AS (DELETE FROM users RETURNING id) SELECT * FROM d"
            )
            .is_err()
        );
        assert!(validate_explainable_select("SELECT 1; DROP TABLE x").is_err());
    }

    #[test]
    fn parse_explain_json_detects_high_cost_seq_scan_and_clean_index_scan() {
        let seq_json = r#"[{
            "Plan": {
                "Node Type": "Limit",
                "Total Cost": 425.5,
                "Plan Rows": 20,
                "Plans": [{
                    "Node Type": "Seq Scan",
                    "Relation Name": "orders",
                    "Total Cost": 420.25,
                    "Plan Rows": 15000,
                    "Filter": "(customer_id = 42)"
                }]
            }
        }]"#;
        let summary = parse_explain_json(seq_json).unwrap();
        assert!((summary.total_cost - 425.5).abs() < f64::EPSILON);
        assert!(summary.has_seq_scan_warning);
        assert_eq!(summary.seq_scans.len(), 1);
        assert_eq!(summary.seq_scans[0].relation, "orders");
        assert_eq!(summary.seq_scans[0].estimated_rows, 15000);
        assert_eq!(
            summary.seq_scans[0].filter.as_deref(),
            Some("(customer_id = 42)")
        );
        assert!(
            summary
                .recommendation
                .as_deref()
                .is_some_and(|r| r.contains("missing-index-seq-scan") && r.contains("orders"))
        );

        let idx_json = r#"[{
            "Plan": {
                "Node Type": "Index Scan",
                "Index Name": "orders_pkey",
                "Relation Name": "orders",
                "Total Cost": 8.45,
                "Plan Rows": 1
            }
        }]"#;
        let clean = parse_explain_json(idx_json).unwrap();
        assert!((clean.total_cost - 8.45).abs() < f64::EPSILON);
        assert!(!clean.has_seq_scan_warning);
        assert!(clean.seq_scans.is_empty());
        assert_eq!(clean.recommendation, None);
    }
}
