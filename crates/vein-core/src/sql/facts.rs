//! PostgreSQL AST fact extraction (statement kind, tables, WHERE/LIMIT, INSERT columns, DDL, CTEs).

use super::SqlDialect;
use super::facts_expr::{
    higher_impact_kind, merge_facts, query_has_for_update, query_offset_value,
    try_parse_pg_for_no_key_update,
};
use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    CopySource, Cte, Delete, FromTable, Ident, Insert, LimitClause, ObjectName, ObjectNamePart,
    OnConflictAction, OnInsert, Query, Select, SelectItem, SetExpr, Statement, TableObject, Update,
    UpdateTableFromKind,
};
use sqlparser::dialect::{MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;
use std::collections::HashSet;

/// High-level SQL statement classification extracted from the PostgreSQL AST.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    Select,
    Insert,
    Update,
    Delete,
    Ddl,
    Other,
}

/// Specific DDL category for runtime DDL detection (`runtime-ddl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DdlKind {
    Create,
    Alter,
    Drop,
    Truncate,
    Other,
}

/// Structural SQL facts extracted from a parsed PostgreSQL AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlFacts {
    pub kind: StatementKind,
    /// Physical tables touched, with schema-qualified and quoted names resolved
    /// (e.g. `"public"."orders"` -> `"orders"`, `"drizzle"."__drizzle_migrations"` -> `"drizzle.__drizzle_migrations"`).
    /// CTE aliases are excluded while CTE bodies are walked.
    pub tables: Vec<String>,
    /// Target physical tables written to by `INSERT`, `UPDATE`, `DELETE`, or DDL statements.
    /// Excludes tables only read in `SELECT` / `FROM` / `USING` sub-clauses.
    pub write_tables: Vec<String>,
    pub has_where: bool,
    pub has_limit: bool,
    pub insert_columns: Vec<String>,
    pub ddl_kind: Option<DdlKind>,
    /// Unqualified column names referenced inside `WHERE` predicates.
    pub where_columns: Vec<String>,
    pub has_ctes: bool,
    /// `true` for `SELECT *` or `SELECT t.*` (including subqueries/CTEs); `false` for `COUNT(*)`.
    #[serde(default)]
    pub has_wildcard_projection: bool,
    /// Numeric literal value from a top-level `OFFSET N` clause.
    #[serde(default)]
    pub offset_value: Option<u64>,
    /// `true` when `LIKE`/`ILIKE` uses a literal pattern starting with `%` (pre-normalization).
    #[serde(default)]
    pub has_leading_wildcard_like: bool,
    /// `true` when `Query.locks` requests an update lock (`FOR UPDATE` / `FOR NO KEY UPDATE`).
    #[serde(default)]
    pub has_for_update: bool,
    /// `true` when any expression uses a PostgreSQL JSONB operator (`->`, `->>`, `#>`, `#>>`, `@>`, `<@`, `?`, `?&`, `?|`).
    #[serde(default)]
    pub has_jsonb_operator: bool,
    /// Count of non-boolean, non-NULL string/number literals in `WHERE` / `SET` / `VALUES` predicates.
    #[serde(default)]
    pub dynamic_literal_predicates: usize,
}

/// Parses `sql` with `PostgreSqlDialect` and extracts [`SqlFacts`].
///
/// Returns `None` on parse failure or empty SQL — never guesses.
#[must_use]
pub fn extract_sql_facts(sql: &str) -> Option<SqlFacts> {
    extract_sql_facts_for_dialect(sql, SqlDialect::Postgres)
}

/// Parses `sql` with the requested SQL dialect and extracts [`SqlFacts`].
///
/// Returns `None` on parse failure or empty SQL — never guesses.
#[must_use]
pub fn extract_sql_facts_for_dialect(sql: &str, dialect: SqlDialect) -> Option<SqlFacts> {
    let statements = match dialect {
        SqlDialect::Postgres => {
            let pg = PostgreSqlDialect {};
            match Parser::parse_sql(&pg, sql) {
                Ok(stmts) => stmts,
                Err(_) => try_parse_pg_for_no_key_update(&pg, sql)?,
            }
        }
        SqlDialect::Mysql => {
            let mysql = MySqlDialect {};
            Parser::parse_sql(&mysql, sql).ok()?
        }
    };
    if statements.is_empty() {
        return None;
    }

    let mut combined: Option<SqlFacts> = None;
    for stmt in &statements {
        let mut acc = FactAccumulator::default();
        acc.walk_statement(stmt);
        let facts = acc.finish();
        combined = Some(match combined {
            None => facts,
            Some(prev) => merge_facts(prev, facts),
        });
    }
    combined
}

#[derive(Default)]
pub(super) struct FactAccumulator {
    kind: Option<StatementKind>,
    ddl_kind: Option<DdlKind>,
    tables: Vec<String>,
    seen_tables: HashSet<String>,
    write_tables: Vec<String>,
    seen_write_tables: HashSet<String>,
    cte_names: HashSet<String>,
    has_where: bool,
    has_limit: bool,
    insert_columns: Vec<String>,
    where_columns: Vec<String>,
    seen_where_columns: HashSet<String>,
    has_ctes: bool,
    has_wildcard_projection: bool,
    offset_value: Option<u64>,
    has_leading_wildcard_like: bool,
    has_for_update: bool,
    has_jsonb_operator: bool,
    dynamic_literal_predicates: usize,
}

impl FactAccumulator {
    pub(super) fn mark_jsonb_operator(&mut self) {
        self.has_jsonb_operator = true;
    }

    pub(super) fn mark_leading_wildcard_like(&mut self) {
        self.has_leading_wildcard_like = true;
    }

    pub(super) fn record_dynamic_literal(&mut self) {
        self.dynamic_literal_predicates = self.dynamic_literal_predicates.saturating_add(1);
    }
    pub(super) fn set_kind(&mut self, kind: StatementKind) {
        self.kind = Some(match self.kind {
            None => kind,
            Some(existing) => higher_impact_kind(existing, kind),
        });
    }

    pub(super) fn set_ddl_kind(&mut self, ddl_kind: DdlKind) {
        self.ddl_kind = Some(ddl_kind);
    }

    pub(super) fn record_table(&mut self, obj: &ObjectName) {
        if let Some(resolved) = resolve_object_name(obj)
            && !self.cte_names.contains(&resolved.to_ascii_lowercase())
            && self.seen_tables.insert(resolved.clone())
        {
            self.tables.push(resolved);
        }
    }

    pub(super) fn record_write_table(&mut self, obj: &ObjectName) {
        if let Some(resolved) = resolve_object_name(obj)
            && !self.cte_names.contains(&resolved.to_ascii_lowercase())
        {
            if self.seen_tables.insert(resolved.clone()) {
                self.tables.push(resolved.clone());
            }
            if self.seen_write_tables.insert(resolved.clone()) {
                self.write_tables.push(resolved);
            }
        }
    }

    pub(super) fn record_where_column(&mut self, ident: &Ident) {
        let name = normalize_ident(ident);
        if self.seen_where_columns.insert(name.clone()) {
            self.where_columns.push(name);
        }
    }

    fn walk_statement(&mut self, stmt: &Statement) {
        match stmt {
            Statement::Query(query) => self.walk_query(query, true),
            Statement::Insert(ins) => {
                self.set_kind(StatementKind::Insert);
                self.walk_insert(ins);
            }
            Statement::Update(upd) => {
                self.set_kind(StatementKind::Update);
                self.walk_update(upd);
            }
            Statement::Delete(del) => {
                self.set_kind(StatementKind::Delete);
                self.walk_delete(del);
            }
            Statement::Copy { source, .. } => {
                self.set_kind(StatementKind::Other);
                match source {
                    CopySource::Table { table_name, .. } => self.record_table(table_name),
                    CopySource::Query(query) => self.walk_query(query, false),
                }
            }
            other => self.walk_ddl_or_other(other),
        }
    }

    pub(super) fn walk_query(&mut self, query: &Query, is_top_level: bool) {
        if let Some(with) = &query.with {
            self.has_ctes = true;
            for cte in &with.cte_tables {
                let alias = normalize_ident(&cte.alias.name).to_ascii_lowercase();
                self.cte_names.insert(alias);
            }
            for cte in &with.cte_tables {
                self.walk_cte(cte);
            }
        }

        if is_top_level && query_has_limit(query) {
            self.has_limit = true;
        }
        if is_top_level && self.offset_value.is_none() {
            self.offset_value = query_offset_value(query);
        }
        if query_has_for_update(query) {
            self.has_for_update = true;
        }

        self.walk_set_expr(&query.body, is_top_level);
    }

    fn walk_cte(&mut self, cte: &Cte) {
        match cte.query.body.as_ref() {
            SetExpr::Update(stmt) | SetExpr::Delete(stmt) | SetExpr::Insert(stmt) => {
                self.walk_statement(stmt);
            }
            _ => self.walk_query(&cte.query, false),
        }
    }

    fn walk_set_expr(&mut self, body: &SetExpr, is_top_level: bool) {
        match body {
            SetExpr::Select(select) => {
                if is_top_level {
                    self.set_kind(StatementKind::Select);
                }
                self.walk_select(select, is_top_level);
            }
            SetExpr::Query(inner) => self.walk_query(inner, is_top_level),
            SetExpr::SetOperation { left, right, .. } => {
                if is_top_level {
                    self.set_kind(StatementKind::Select);
                }
                self.walk_set_expr(left, is_top_level);
                self.walk_set_expr(right, is_top_level);
            }
            SetExpr::Insert(stmt) | SetExpr::Update(stmt) | SetExpr::Delete(stmt) => {
                self.walk_statement(stmt);
            }
            SetExpr::Values(values) => {
                if is_top_level {
                    self.set_kind(StatementKind::Other);
                }
                for row in &values.rows {
                    for expr in row.iter() {
                        self.walk_set_or_values_expr(expr);
                    }
                }
            }
            SetExpr::Merge(_) => {
                if is_top_level {
                    self.set_kind(StatementKind::Other);
                }
            }
            SetExpr::Table(tbl) => {
                if is_top_level {
                    self.set_kind(StatementKind::Select);
                }
                if let Some(name) = &tbl.table_name {
                    let obj = ObjectName(vec![ObjectNamePart::Identifier(name.clone())]);
                    self.record_table(&obj);
                }
            }
        }
    }

    fn walk_select(&mut self, select: &Select, is_top_level: bool) {
        for twj in &select.from {
            self.walk_table_with_joins(twj);
        }
        if let Some(selection) = &select.selection {
            if is_top_level
                && !matches!(
                    self.kind,
                    Some(StatementKind::Update | StatementKind::Delete)
                )
            {
                self.has_where = true;
            }
            self.walk_where_expr(selection);
        }
        for item in &select.projection {
            match item {
                SelectItem::UnnamedExpr(expr)
                | SelectItem::ExprWithAlias { expr, .. }
                | SelectItem::ExprWithAliases { expr, .. } => self.walk_expr_subqueries(expr),
                SelectItem::QualifiedWildcard(_, _) | SelectItem::Wildcard(_) => {
                    self.has_wildcard_projection = true;
                }
            }
        }
        if let Some(having) = &select.having {
            self.walk_expr_subqueries(having);
        }
    }

    fn walk_insert(&mut self, ins: &Insert) {
        if let TableObject::TableName(name) = &ins.table {
            self.record_write_table(name);
        }
        for col in &ins.columns {
            if let Some(col_name) = last_ident_name(col) {
                self.insert_columns.push(col_name);
            }
        }
        if let Some(source) = &ins.source {
            self.walk_query(source, false);
        }
        for assignment in &ins.assignments {
            self.walk_set_or_values_expr(&assignment.value);
        }
        if let Some(on_insert) = &ins.on {
            match on_insert {
                OnInsert::DuplicateKeyUpdate(assignments) => {
                    for assignment in assignments {
                        self.walk_set_or_values_expr(&assignment.value);
                    }
                }
                OnInsert::OnConflict(conflict) => {
                    if let OnConflictAction::DoUpdate(do_update) = &conflict.action {
                        for assignment in &do_update.assignments {
                            self.walk_set_or_values_expr(&assignment.value);
                        }
                        if let Some(sel) = &do_update.selection {
                            self.walk_where_expr(sel);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn walk_update(&mut self, upd: &Update) {
        self.record_write_table_factor(&upd.table.relation);
        self.walk_table_with_joins(&upd.table);
        if let Some(from) = &upd.from {
            let tables = match from {
                UpdateTableFromKind::BeforeSet(t) | UpdateTableFromKind::AfterSet(t) => t,
            };
            for twj in tables {
                self.walk_table_with_joins(twj);
            }
        }
        for assignment in &upd.assignments {
            self.walk_set_or_values_expr(&assignment.value);
        }
        if let Some(selection) = &upd.selection {
            self.has_where = true;
            self.walk_where_expr(selection);
        }
        if upd.limit.is_some() {
            self.has_limit = true;
        }
    }

    fn walk_delete(&mut self, del: &Delete) {
        for tbl in &del.tables {
            self.record_write_table(tbl);
        }
        let from_tables = match &del.from {
            FromTable::WithFromKeyword(t) | FromTable::WithoutKeyword(t) => t,
        };
        if del.tables.is_empty()
            && let Some(first) = from_tables.first()
        {
            self.record_write_table_factor(&first.relation);
        }
        for twj in from_tables {
            self.walk_table_with_joins(twj);
        }
        if let Some(using) = &del.using {
            for twj in using {
                self.walk_table_with_joins(twj);
            }
        }
        if let Some(selection) = &del.selection {
            self.has_where = true;
            self.walk_where_expr(selection);
        }
        if del.limit.is_some() {
            self.has_limit = true;
        }
    }

    fn finish(self) -> SqlFacts {
        SqlFacts {
            kind: self.kind.unwrap_or(StatementKind::Other),
            tables: self.tables,
            write_tables: self.write_tables,
            has_where: self.has_where,
            has_limit: self.has_limit,
            insert_columns: self.insert_columns,
            ddl_kind: self.ddl_kind,
            where_columns: self.where_columns,
            has_ctes: self.has_ctes,
            has_wildcard_projection: self.has_wildcard_projection,
            offset_value: self.offset_value,
            has_leading_wildcard_like: self.has_leading_wildcard_like,
            has_for_update: self.has_for_update,
            has_jsonb_operator: self.has_jsonb_operator,
            dynamic_literal_predicates: self.dynamic_literal_predicates,
        }
    }
}

fn query_has_limit(query: &Query) -> bool {
    if query.fetch.is_some() {
        return true;
    }
    match &query.limit_clause {
        Some(LimitClause::LimitOffset { limit, .. }) => limit.is_some(),
        Some(LimitClause::OffsetCommaLimit { .. }) => true,
        None => false,
    }
}

fn resolve_object_name(obj: &ObjectName) -> Option<String> {
    let idents: Vec<String> = obj
        .0
        .iter()
        .filter_map(ObjectNamePart::as_ident)
        .map(normalize_ident)
        .collect();

    match idents.as_slice() {
        [] => None,
        [table] => Some(table.clone()),
        [schema, table] | [_, schema, table] => {
            if schema.eq_ignore_ascii_case("public") {
                Some(table.clone())
            } else {
                Some(format!("{schema}.{table}"))
            }
        }
        many => many.last().cloned(),
    }
}

fn last_ident_name(obj: &ObjectName) -> Option<String> {
    obj.0
        .iter()
        .rev()
        .find_map(ObjectNamePart::as_ident)
        .map(normalize_ident)
}

fn normalize_ident(ident: &Ident) -> String {
    if ident.quote_style.is_some() {
        ident.value.clone()
    } else {
        ident.value.to_ascii_lowercase()
    }
}
