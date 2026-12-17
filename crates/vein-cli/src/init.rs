//! Stack-aware `vein.yml` scaffolding (`vein init`) and ORM `sqlcommenter` guidance.

use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use thiserror::Error;
use vein_core::config::{DEFAULT_MAX_BODY_BYTES, VeinConfig};

/// Backend ORM / driver stacks recognized by `vein init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DetectedStack {
    Prisma,
    Drizzle,
    TypeOrm,
    SqlAlchemy,
    Pgx,
    NodePostgres,
    Generic,
}

impl DetectedStack {
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Prisma => "Prisma",
            Self::Drizzle => "Drizzle ORM",
            Self::TypeOrm => "TypeORM",
            Self::SqlAlchemy => "SQLAlchemy",
            Self::Pgx => "Go pgx",
            Self::NodePostgres => "node-postgres (pg)",
            Self::Generic => "Generic HTTP + PostgreSQL",
        }
    }

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Prisma => "prisma",
            Self::Drizzle => "drizzle",
            Self::TypeOrm => "typeorm",
            Self::SqlAlchemy => "sqlalchemy",
            Self::Pgx => "pgx",
            Self::NodePostgres => "node-postgres",
            Self::Generic => "generic",
        }
    }

    #[must_use]
    const fn priority_rank(self) -> u8 {
        match self {
            Self::Prisma => 0,
            Self::Drizzle => 1,
            Self::TypeOrm => 2,
            Self::SqlAlchemy => 3,
            Self::Pgx => 4,
            Self::NodePostgres => 5,
            Self::Generic => 6,
        }
    }
}

/// Summary of read-only workspace manifest scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackDetectionReport {
    pub primary: DetectedStack,
    pub detected: Vec<DetectedStack>,
    pub warnings: Vec<String>,
    pub suggested_dev_command: Option<String>,
    pub detected_files: Vec<String>,
}

/// Options accepted by [`run_init_in_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOptions {
    pub dir: PathBuf,
    pub force: bool,
    pub yes: bool,
}

/// Result produced by a successful [`run_init_in_dir`] execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOutcome {
    pub config_path: PathBuf,
    pub overwritten: bool,
    pub report: StackDetectionReport,
    pub summary: String,
}

/// Errors emitted by `vein init`.
#[derive(Debug, Error)]
pub enum InitError {
    #[error("`{}` already exists; pass `--force` to overwrite it safely", .0.display())]
    AlreadyExists(PathBuf),
    #[error("failed to read directory `{path}`: {source}")]
    ReadDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write `{path}`: {source}")]
    WriteConfig {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("generated vein.yml failed validation: {0}")]
    GeneratedConfigInvalid(#[from] vein_core::config::ConfigError),
}

/// Scans `dir` read-only for local framework/ORM manifests and builds a [`StackDetectionReport`].
#[must_use]
pub fn detect_stack(dir: &Path) -> StackDetectionReport {
    let mut found = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut detected_files = Vec::new();
    let mut suggested_dev_command = None;

    scan_node_manifests(
        dir,
        &mut found,
        &mut warnings,
        &mut detected_files,
        &mut suggested_dev_command,
    );
    scan_python_manifests(
        dir,
        &mut found,
        &mut warnings,
        &mut detected_files,
        &mut suggested_dev_command,
    );
    scan_go_manifest(
        dir,
        &mut found,
        &mut warnings,
        &mut detected_files,
        &mut suggested_dev_command,
    );

    if found.is_empty() {
        found.insert(DetectedStack::Generic);
    }

    let mut detected: Vec<DetectedStack> = found.into_iter().collect();
    detected.sort_by_key(|s| s.priority_rank());
    let primary = detected.first().copied().unwrap_or(DetectedStack::Generic);

    StackDetectionReport {
        primary,
        detected,
        warnings,
        suggested_dev_command,
        detected_files,
    }
}

/// Detects the repository stack, writes `vein.yml` (unless present without `--force`),
/// validates the generated YAML with `VeinConfig::from_yaml_str`, and formats guidance.
pub fn run_init_in_dir(options: &InitOptions) -> Result<InitOutcome, InitError> {
    if !options.dir.exists() {
        return Err(InitError::ReadDir {
            path: options.dir.clone(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "directory does not exist"),
        });
    }

    let config_path = options.dir.join("vein.yml");
    let existed = config_path.exists();
    if existed && !options.force {
        return Err(InitError::AlreadyExists(config_path));
    }

    let report = detect_stack(&options.dir);
    let yaml = render_vein_yml(&report);
    VeinConfig::from_yaml_str(&yaml)?;

    std::fs::write(&config_path, &yaml).map_err(|source| InitError::WriteConfig {
        path: config_path.clone(),
        source,
    })?;

    let summary = format_init_summary(&config_path, existed, options.yes, &report);
    Ok(InitOutcome {
        config_path,
        overwritten: existed,
        report,
        summary,
    })
}

/// Renders a stack-tailored `vein.yml` conforming strictly to [`VeinConfig`].
#[must_use]
pub fn render_vein_yml(report: &StackDetectionReport) -> String {
    let ignore_tables = recommended_ignore_tables(&report.detected);
    let mut out = String::with_capacity(1024);

    let stack_labels: Vec<&str> = report.detected.iter().map(|s| s.display_name()).collect();
    let _ = writeln!(
        out,
        "# Vein configuration (generated for: {})",
        stack_labels.join(", ")
    );
    let _ = writeln!(out, "# Run locally via: vein dev -- <your app command>");
    let _ = writeln!(out);
    let _ = writeln!(out, "ports:");
    let _ = writeln!(out, "  http: 4710");
    let _ = writeln!(out, "  pg: 5433");
    let _ = writeln!(out, "  ui: 4711");
    let _ = writeln!(out);
    let _ = writeln!(out, "upstream:");
    let _ = writeln!(out, "  # app: http://127.0.0.1:3000");
    let _ = writeln!(
        out,
        "  # postgres: postgres://postgres:postgres@127.0.0.1:5432/app"
    );
    let _ = writeln!(out, "  tls: auto");
    let _ = writeln!(out);
    let _ = writeln!(out, "ignore_tables:");
    for table in ignore_tables {
        let _ = writeln!(out, "  - {table}");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "limits:");
    let _ = writeln!(out, "  max_body_bytes: {DEFAULT_MAX_BODY_BYTES}");
    let _ = writeln!(out);
    let _ = writeln!(out, "noise:");
    let _ = writeln!(out, "  hmr: true");
    let _ = writeln!(out, "  static_assets: true");
    let _ = writeln!(out, "  next_static: true");
    let _ = writeln!(out);
    let _ = writeln!(out, "budgets:");
    let _ = writeln!(out, "  fail_on: high");

    out
}

/// Returns a 3-5 line copy-pasteable `sqlcommenter` snippet for the given stack.
#[must_use]
pub const fn sqlcommenter_snippet(stack: DetectedStack) -> (&'static str, &'static str) {
    match stack {
        DetectedStack::Prisma => (
            "Prisma query extension (schema.prisma previewFeatures = [\"sqlCommenter\"] or extension)",
            "const db = prisma.$extends({ query: { $allOperations: async ({ args, query }) => {\n  // Pair with traceparent/route middleware for 100% parallel SQL attribution:\n  // Prisma native sqlCommenter injects /*traceparent='...',route='...'*/ on every SQL query\n  return query(args);\n}}});",
        ),
        DetectedStack::Drizzle => (
            "Drizzle tagged SQL helper with route/traceparent comment",
            "import { sql } from \"drizzle-orm\";\nconst traced = (route: string, traceparent: string) =>\n  sql.raw(`/*route='${route}',traceparent='${traceparent}'*/`);\n// Append traced(req.path, req.headers.traceparent) or wrap pool.query for parallel routes.",
        ),
        DetectedStack::TypeOrm => (
            "TypeORM QueryRunner / DataSource comment tag",
            "await dataSource.createQueryBuilder(Order, \"o\")\n  .comment(`route='${req.path}',traceparent='${req.headers.traceparent ?? \"\"}'`)\n  .where(\"o.tenantId = :tid\", { tid })\n  .getMany();",
        ),
        DetectedStack::SqlAlchemy => (
            "SQLAlchemy before_cursor_execute sqlcommenter hook",
            "from sqlalchemy import event\n@event.listens_for(engine, \"before_cursor_execute\", retval=True)\ndef add_vein_comment(conn, cursor, statement, params, ctx, executemany):\n    tp = current_traceparent.get(\"\")\n    return f\"{statement} /*traceparent='{tp}',route='{current_route.get('')}'*/\", params",
        ),
        DetectedStack::Pgx => (
            "Go pgx QueryTracer / SQL comment helper",
            "func withVeinComment(ctx context.Context, sql string) string {\n    tp, route := TraceparentFrom(ctx), RouteFrom(ctx)\n    return fmt.Sprintf(\"%s /*traceparent='%s',route='%s'*/\", sql, tp, route)\n}",
        ),
        DetectedStack::NodePostgres => (
            "node-postgres (pg) pool.query comment wrapper",
            "function queryWithVein(pool, text, params, req) {\n  const tp = req.headers[\"traceparent\"] ?? \"\";\n  return pool.query(`${text} /*traceparent='${tp}',route='${req.route?.path ?? req.path}'*/`, params);\n}",
        ),
        DetectedStack::Generic => (
            "Generic SQL comment attribution format (sqlcommenter + W3C traceparent)",
            "-- Attach W3C traceparent or route metadata as a leading/trailing SQL comment:\nSELECT * FROM orders WHERE id = $1 /*traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',route='/api/orders'*/;",
        ),
    }
}

/// Formats human-friendly CLI summary output for `vein init`.
#[must_use]
pub fn format_init_summary(
    config_path: &Path,
    overwritten: bool,
    non_interactive: bool,
    report: &StackDetectionReport,
) -> String {
    let mut out = String::with_capacity(768);
    let action = if overwritten { "Overwrote" } else { "Created" };
    let detected_list: Vec<&str> = report.detected.iter().map(|s| s.display_name()).collect();
    let mode_note = if non_interactive { " (defaults)" } else { "" };

    let _ = writeln!(out, "{action} {}{mode_note}", config_path.display());
    let _ = writeln!(out, "Detected stack(s): {}", detected_list.join(", "));
    let _ = writeln!(out, "Primary preset: {}", report.primary.display_name());
    if !report.detected_files.is_empty() {
        let _ = writeln!(
            out,
            "Manifests scanned: {}",
            report.detected_files.join(", ")
        );
    }
    for warning in &report.warnings {
        let _ = writeln!(out, "Warning: {warning}");
    }

    let (snippet_title, snippet_body) = sqlcommenter_snippet(report.primary);
    let _ = writeln!(
        out,
        "\nOptional 100% parallel SQL attribution ({snippet_title}):"
    );
    let _ = writeln!(out, "{snippet_body}");

    let dev_cmd = report
        .suggested_dev_command
        .as_deref()
        .unwrap_or("vein dev -- <your start command>");
    let _ = writeln!(out, "\nNext steps:");
    let _ = writeln!(out, "  1. Run with auto-wired proxies: {dev_cmd}");
    let _ = writeln!(
        out,
        "  2. Inspect live flow canvas in the Web UI or run: vein check"
    );

    out
}

fn scan_node_manifests(
    dir: &Path,
    found: &mut BTreeSet<DetectedStack>,
    warnings: &mut Vec<String>,
    detected_files: &mut Vec<String>,
    suggested_dev_command: &mut Option<String>,
) {
    if dir.join("prisma").join("schema.prisma").is_file() {
        found.insert(DetectedStack::Prisma);
        detected_files.push("prisma/schema.prisma".to_owned());
    }

    let pkg_path = dir.join("package.json");
    if !pkg_path.is_file() {
        return;
    }
    detected_files.push("package.json".to_owned());

    let raw = match std::fs::read_to_string(&pkg_path) {
        Ok(content) => content,
        Err(err) => {
            warnings.push(format!("could not read package.json: {err}"));
            return;
        }
    };

    let json: Value = match serde_json::from_str(&raw) {
        Ok(val) => val,
        Err(err) => {
            warnings.push(format!(
                "package.json contains invalid JSON ({err}); falling back cleanly"
            ));
            return;
        }
    };

    for section in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(deps) = json.get(section).and_then(Value::as_object) {
            if deps.contains_key("prisma") || deps.contains_key("@prisma/client") {
                found.insert(DetectedStack::Prisma);
            }
            if deps.contains_key("drizzle-orm") {
                found.insert(DetectedStack::Drizzle);
            }
            if deps.contains_key("typeorm") {
                found.insert(DetectedStack::TypeOrm);
            }
            if deps.contains_key("pg") || deps.contains_key("postgres") {
                found.insert(DetectedStack::NodePostgres);
            }
        }
    }

    if suggested_dev_command.is_none()
        && let Some(scripts) = json.get("scripts").and_then(Value::as_object)
    {
        let runner = detect_node_runner(dir);
        if scripts.contains_key("dev") {
            *suggested_dev_command = Some(format!("vein dev -- {runner} run dev"));
        } else if scripts.contains_key("start") {
            *suggested_dev_command = Some(format!("vein dev -- {runner} run start"));
        }
    }
}

fn detect_node_runner(dir: &Path) -> &'static str {
    if dir.join("pnpm-lock.yaml").is_file() {
        "pnpm"
    } else if dir.join("yarn.lock").is_file() {
        "yarn"
    } else if dir.join("bun.lockb").is_file() || dir.join("bun.lock").is_file() {
        "bun"
    } else {
        "npm"
    }
}

fn scan_python_manifests(
    dir: &Path,
    found: &mut BTreeSet<DetectedStack>,
    warnings: &mut Vec<String>,
    detected_files: &mut Vec<String>,
    suggested_dev_command: &mut Option<String>,
) {
    for filename in ["pyproject.toml", "requirements.txt"] {
        let path = dir.join(filename);
        if !path.is_file() {
            continue;
        }
        detected_files.push(filename.to_owned());
        let raw = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(err) => {
                warnings.push(format!("could not read {filename}: {err}"));
                continue;
            }
        };
        let lower = raw.to_ascii_lowercase();
        if lower.contains("sqlalchemy") {
            found.insert(DetectedStack::SqlAlchemy);
            if suggested_dev_command.is_none() {
                if lower.contains("fastapi") || lower.contains("uvicorn") {
                    *suggested_dev_command =
                        Some("vein dev -- uvicorn main:app --reload".to_owned());
                } else {
                    *suggested_dev_command = Some("vein dev -- python main.py".to_owned());
                }
            }
        }
    }
}

fn scan_go_manifest(
    dir: &Path,
    found: &mut BTreeSet<DetectedStack>,
    warnings: &mut Vec<String>,
    detected_files: &mut Vec<String>,
    suggested_dev_command: &mut Option<String>,
) {
    let path = dir.join("go.mod");
    if !path.is_file() {
        return;
    }
    detected_files.push("go.mod".to_owned());
    let raw = match std::fs::read_to_string(&path) {
        Ok(c) => c,
        Err(err) => {
            warnings.push(format!("could not read go.mod: {err}"));
            return;
        }
    };
    if raw.contains("github.com/jackc/pgx") {
        found.insert(DetectedStack::Pgx);
        if suggested_dev_command.is_none() {
            *suggested_dev_command = Some("vein dev -- go run .".to_owned());
        }
    }
}

fn recommended_ignore_tables(detected: &[DetectedStack]) -> Vec<&'static str> {
    let mut tables = Vec::from(["session", "sessions"]);
    let mut push_unique = |name: &'static str| {
        if !tables.contains(&name) {
            tables.push(name);
        }
    };

    for stack in detected {
        match stack {
            DetectedStack::Prisma => push_unique("_prisma_migrations"),
            DetectedStack::Drizzle => {
                push_unique("__drizzle_migrations");
                push_unique("drizzle.__drizzle_migrations");
            }
            DetectedStack::TypeOrm => {
                push_unique("migrations");
                push_unique("typeorm_metadata");
            }
            DetectedStack::SqlAlchemy => push_unique("alembic_version"),
            DetectedStack::Pgx => {
                push_unique("schema_migrations");
                push_unique("goose_db_version");
            }
            DetectedStack::NodePostgres | DetectedStack::Generic => {}
        }
    }

    if !detected.iter().any(|s| {
        matches!(
            s,
            DetectedStack::Prisma
                | DetectedStack::Drizzle
                | DetectedStack::TypeOrm
                | DetectedStack::SqlAlchemy
                | DetectedStack::Pgx
        )
    }) {
        push_unique("_prisma_migrations");
        push_unique("__drizzle_migrations");
        push_unique("drizzle.__drizzle_migrations");
    }

    tables
}
