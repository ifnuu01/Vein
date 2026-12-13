//! Core domain types, configuration, and redaction engine for Vein.
//!
//! This crate is strictly free of OS-specific APIs so it remains portable and
//! pure across all targets.

pub mod budget;
pub mod catalog;
pub mod compare;
pub mod config;
pub mod correlate;
pub mod event;
pub mod explain;
pub mod otlp;
pub mod redact;
pub mod route;
pub mod rules;
pub mod sql;
pub mod view;
