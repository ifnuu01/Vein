//! Table-factor, JOIN, and IN-target walking helpers for PostgreSQL AST fact extraction.

use super::facts::FactAccumulator;
use sqlparser::ast::{Expr, InTarget, JoinConstraint, JoinOperator, TableFactor, TableWithJoins};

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
            if let Some(expr) = join_constraint_on_expr(&join.join_operator) {
                self.walk_expr_node(expr, false, false);
            }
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
        self.walk_expr_node(expr, true, true);
    }

    pub(super) fn walk_set_or_values_expr(&mut self, expr: &Expr) {
        self.walk_expr_node(expr, false, true);
    }

    pub(super) fn walk_expr_subqueries(&mut self, expr: &Expr) {
        self.walk_expr_node(expr, false, false);
    }

    pub(super) fn walk_in_target_node(
        &mut self,
        target: &InTarget,
        track_where_cols: bool,
        count_literals: bool,
    ) {
        match target {
            InTarget::List(list) => {
                for item in list {
                    self.walk_expr_node(item, track_where_cols, count_literals);
                }
            }
            InTarget::Subquery(subquery) => self.walk_query(subquery, false),
            InTarget::Unnest(arr) => self.walk_expr_node(arr, track_where_cols, count_literals),
            InTarget::Table { name, .. } => self.record_table(name),
        }
    }
}

const fn join_constraint_on_expr(op: &JoinOperator) -> Option<&Expr> {
    let constraint = match op {
        JoinOperator::Join(c)
        | JoinOperator::Inner(c)
        | JoinOperator::Left(c)
        | JoinOperator::LeftOuter(c)
        | JoinOperator::Right(c)
        | JoinOperator::RightOuter(c)
        | JoinOperator::FullOuter(c)
        | JoinOperator::CrossJoin(c)
        | JoinOperator::Semi(c)
        | JoinOperator::LeftSemi(c)
        | JoinOperator::RightSemi(c)
        | JoinOperator::Anti(c)
        | JoinOperator::LeftAnti(c)
        | JoinOperator::RightAnti(c)
        | JoinOperator::StraightJoin(c) => c,
        JoinOperator::CrossApply
        | JoinOperator::OuterApply
        | JoinOperator::AsOf { .. }
        | JoinOperator::ArrayJoin
        | JoinOperator::LeftArrayJoin
        | JoinOperator::InnerArrayJoin => {
            return None;
        }
    };
    match constraint {
        JoinConstraint::On(expr) => Some(expr),
        _ => None,
    }
}
