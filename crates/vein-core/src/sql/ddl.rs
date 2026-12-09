//! DDL and miscellaneous SQL statement walking helpers for PostgreSQL AST fact extraction.

use super::facts::{DdlKind, FactAccumulator, StatementKind};
use sqlparser::ast::Statement;

impl FactAccumulator {
    pub(super) fn walk_ddl_or_other(&mut self, stmt: &Statement) {
        match stmt {
            Statement::Truncate(trunc) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Truncate);
                for target in &trunc.table_names {
                    self.record_write_table(&target.name);
                }
            }
            Statement::CreateTable(ct) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Create);
                self.record_write_table(&ct.name);
                if let Some(query) = &ct.query {
                    self.walk_query(query, false);
                }
            }
            Statement::CreateIndex(ci) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Create);
                self.record_write_table(&ci.table_name);
            }
            Statement::CreateView(cv) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Create);
                self.record_write_table(&cv.name);
                self.walk_query(&cv.query, false);
            }
            Statement::CreateSchema { .. }
            | Statement::CreateDatabase { .. }
            | Statement::CreateFunction(_)
            | Statement::CreateTrigger(_)
            | Statement::CreateProcedure { .. }
            | Statement::CreateSequence { .. }
            | Statement::CreateDomain(_)
            | Statement::CreateType { .. }
            | Statement::CreateExtension(_)
            | Statement::CreateRole(_)
            | Statement::CreatePolicy(_)
            | Statement::CreateRule(_)
            | Statement::CreateForeignTable(_) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Create);
            }
            Statement::AlterTable(at) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Alter);
                self.record_write_table(&at.name);
            }
            Statement::AlterView(av) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Alter);
                self.record_write_table(&av.name);
            }
            Statement::AlterIndex { name, .. } => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Alter);
                self.record_write_table(name);
            }
            Statement::AlterSchema(_)
            | Statement::AlterFunction(_)
            | Statement::AlterType(_)
            | Statement::AlterRole { .. }
            | Statement::AlterPolicy(_)
            | Statement::AlterTrigger(_) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Alter);
            }
            Statement::Drop { names, .. } => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Drop);
                for name in names {
                    self.record_write_table(name);
                }
            }
            Statement::DropFunction(_)
            | Statement::DropDomain(_)
            | Statement::DropProcedure { .. }
            | Statement::DropPolicy(_)
            | Statement::DropRule(_)
            | Statement::DropExtension(_)
            | Statement::DropTrigger(_) => {
                self.set_kind(StatementKind::Ddl);
                self.set_ddl_kind(DdlKind::Drop);
            }
            _ => self.set_kind(StatementKind::Other),
        }
    }
}
