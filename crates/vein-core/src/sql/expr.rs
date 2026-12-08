//! Expression and WHERE-predicate walking helpers for PostgreSQL AST fact extraction.

use super::facts::FactAccumulator;
use sqlparser::ast::{Expr, InTarget, TableFactor, TableWithJoins};

impl FactAccumulator {
    pub(super) fn record_write_table_factor(&mut self, factor: &TableFactor) {
        if let TableFactor::Table { name, .. } = factor {
            self.record_write_table(name);
        }
    }

    pub(super) fn walk_table_with_joins(&mut self, twj: &TableWithJoins) {
        self.walk_table_factor(&twj.relation);
        for join in &twj.joins {
            self.walk_table_factor(&join.relation);
        }
    }

    pub(super) fn walk_table_factor(&mut self, factor: &TableFactor) {
        match factor {
            TableFactor::Table { name, .. } => self.record_table(name),
            TableFactor::Derived { subquery, .. } => self.walk_query(subquery, false),
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => self.walk_table_with_joins(table_with_joins),
            _ => {}
        }
    }

    pub(super) fn walk_where_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::Identifier(ident) => self.record_where_column(ident),
            Expr::CompoundIdentifier(parts) => {
                if let Some(last) = parts.last() {
                    self.record_where_column(last);
                }
            }
            Expr::BinaryOp { left, right, .. }
            | Expr::AnyOp { left, right, .. }
            | Expr::AllOp { left, right, .. } => {
                self.walk_where_expr(left);
                self.walk_where_expr(right);
            }
            Expr::UnaryOp { expr: inner, .. }
            | Expr::Nested(inner)
            | Expr::IsNull(inner)
            | Expr::IsNotNull(inner)
            | Expr::IsTrue(inner)
            | Expr::IsFalse(inner)
            | Expr::Cast { expr: inner, .. } => self.walk_where_expr(inner),
            Expr::In {
                expr: inner,
                target,
                ..
            } => {
                self.walk_where_expr(inner);
                self.walk_in_target(target, true);
            }
            Expr::Between {
                expr: inner,
                low,
                high,
                ..
            } => {
                self.walk_where_expr(inner);
                self.walk_where_expr(low);
                self.walk_where_expr(high);
            }
            Expr::Like {
                expr: inner,
                pattern,
                ..
            }
            | Expr::ILike {
                expr: inner,
                pattern,
                ..
            } => {
                self.walk_where_expr(inner);
                self.walk_where_expr(pattern);
            }
            Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
                self.walk_query(subquery, false);
            }
            _ => self.walk_expr_subqueries(expr),
        }
    }

    fn walk_in_target(&mut self, target: &InTarget, track_where_cols: bool) {
        match target {
            InTarget::List(list) => {
                for item in list {
                    if track_where_cols {
                        self.walk_where_expr(item);
                    } else {
                        self.walk_expr_subqueries(item);
                    }
                }
            }
            InTarget::Subquery(subquery) => self.walk_query(subquery, false),
            InTarget::Unnest(arr) => {
                if track_where_cols {
                    self.walk_where_expr(arr);
                } else {
                    self.walk_expr_subqueries(arr);
                }
            }
            InTarget::Table { name, .. } => self.record_table(name),
        }
    }

    pub(super) fn walk_expr_subqueries(&mut self, expr: &Expr) {
        match expr {
            Expr::Subquery(subquery) | Expr::Exists { subquery, .. } => {
                self.walk_query(subquery, false);
            }
            Expr::In {
                expr: inner,
                target,
                ..
            } => {
                self.walk_expr_subqueries(inner);
                self.walk_in_target(target, false);
            }
            Expr::BinaryOp { left, right, .. } => {
                self.walk_expr_subqueries(left);
                self.walk_expr_subqueries(right);
            }
            Expr::UnaryOp { expr: inner, .. }
            | Expr::Nested(inner)
            | Expr::Cast { expr: inner, .. } => self.walk_expr_subqueries(inner),
            Expr::Case {
                operand,
                conditions,
                else_result,
                ..
            } => {
                if let Some(op) = operand {
                    self.walk_expr_subqueries(op);
                }
                for branch in conditions {
                    self.walk_expr_subqueries(&branch.condition);
                    self.walk_expr_subqueries(&branch.result);
                }
                if let Some(el) = else_result {
                    self.walk_expr_subqueries(el);
                }
            }
            _ => {}
        }
    }
}
