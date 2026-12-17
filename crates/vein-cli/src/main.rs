//! `vein` CLI entry point.

use clap::{Parser, Subcommand};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;
use vein_cli::capture::{CaptureCommand, run_capture_command};
use vein_cli::catalog::{CatalogFormatArg, run_catalog_command};
use vein_cli::check::run_check_command;
use vein_cli::compare::run_compare_command;
use vein_cli::daemon::{DaemonOptions, StartOutcome, StopOutcome, start_daemon, stop_daemon};
use vein_cli::demo::{DemoOptions, run_demo_command};
use vein_cli::dev_wrapper::{DevOptions, run_dev_command};
use vein_cli::explain::run_explain_command;
use vein_cli::export_otlp::run_export_otlp_command;
use vein_cli::findings::{PackArg, SeverityArg, run_findings_command};
use vein_cli::init::{InitOptions, run_init_in_dir};
use vein_cli::mcp::run_mcp_command;
use vein_cli::report::{ReportFormatArg, run_report_command};
use vein_cli::status::{collect_status, format_status};

#[derive(Debug, Parser)]
#[command(
    name = "vein",
    version,
    about = "Local runtime flow inspector and anti-pattern auditor"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the per-workspace Vein daemon.
    Start {
        /// Preferred local HTTP reverse-proxy port (127.0.0.1).
        #[arg(long)]
        http_port: Option<u16>,
        /// Preferred local PostgreSQL wire-proxy port (127.0.0.1).
        #[arg(long)]
        pg_port: Option<u16>,
        /// Preferred local UI/API port (127.0.0.1).
        #[arg(long)]
        ui_port: Option<u16>,
        /// Disable TLS certificate verification for upstream PostgreSQL (unsafe; emits a warning).
        #[arg(long)]
        insecure_upstream: bool,
    },
    /// Stop the running Vein daemon for the current workspace.
    Stop,
    /// Print daemon state, ports, upstreams, rolling-buffer size, and SQL parse-failure count.
    Status,
    /// Manage capture windows (start, stop, list, pin).
    Capture {
        #[command(subcommand)]
        command: CaptureCommand,
    },
    /// Compare two capture windows (`before` vs `after`) with per-route metrics and finding diffs.
    Compare {
        /// Baseline capture ID.
        before: String,
        /// New capture ID.
        after: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// List runtime findings ordered Critical -> High -> Performance.
    Findings {
        /// Optional capture ID (defaults to rolling buffer).
        #[arg(long)]
        capture: Option<String>,
        /// Minimum severity class to include.
        #[arg(long, value_enum)]
        min_severity: Option<SeverityArg>,
        /// Filter findings by audit pack (`security`, `integrity`, `performance`, `hygiene`, `ai-agentic`).
        #[arg(long, value_enum)]
        pack: Option<PackArg>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the thin stdio MCP bridge or print agent setup snippets (`--print-config`).
    Mcp {
        /// Print copy-pasteable MCP setup snippets for Claude Code, Cursor, and Antigravity.
        #[arg(long)]
        print_config: bool,
    },
    /// Generate a Markdown + Mermaid or single-file HTML audit report for a capture (single or `--vs` baseline diff).
    Report {
        /// Capture ID (or baseline capture ID when `--vs` is given).
        capture: String,
        /// Optional comparison ("After") capture ID.
        #[arg(long)]
        vs: Option<String>,
        /// Output format (`markdown` or `html`).
        #[arg(long, value_enum, default_value_t = ReportFormatArg::Markdown)]
        format: ReportFormatArg,
        /// Optional output file path (prints report to stdout when omitted).
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
    /// Export OpenTelemetry OTLP/JSON traces (`resourceSpans`) for a capture window.
    ExportOtlp {
        /// Capture ID to export.
        capture: String,
        /// Optional output file path (prints JSON to stdout when omitted).
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
    /// Evaluate `vein.yml` severity/budget gates and optional baseline regressions (exits 1 on failure).
    Check {
        /// Capture ID to evaluate (defaults to latest capture).
        #[arg(long)]
        capture: Option<String>,
        /// Optional baseline capture ID for regression comparison.
        #[arg(long)]
        baseline: Option<String>,
        /// Minimum severity class that fails the gate (`critical`, `high`, `performance`).
        #[arg(long, value_enum)]
        fail_on: Option<SeverityArg>,
        /// Emit machine-readable JSON.
        #[arg(long, conflicts_with = "markdown")]
        json: bool,
        /// Emit a Markdown summary report.
        #[arg(long, conflicts_with = "json")]
        markdown: bool,
    },
    /// Run an opt-in read-only PostgreSQL `EXPLAIN (FORMAT JSON)` on a `SELECT` query.
    Explain {
        /// Read-only `SELECT` SQL query to explain.
        sql: String,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Generate an auto-discovered API catalog (JSON, OpenAPI 3.1, or Security Exposure Matrix).
    Catalog {
        /// Optional capture ID (defaults to all recorded requests).
        #[arg(long)]
        capture: Option<String>,
        /// Output format (`json`, `openapi`, or `matrix`).
        #[arg(long, value_enum, default_value_t = CatalogFormatArg::Json)]
        format: CatalogFormatArg,
    },
    /// Launch an offline sandbox seeded with realistic before/after captures and open the UI.
    Demo {
        /// Do not attempt to open the default web browser automatically.
        #[arg(long)]
        no_open: bool,
        /// Preferred UI port (`127.0.0.1:<PORT>`). Fails if already in use.
        #[arg(long)]
        port: Option<u16>,
    },
    /// Run a dev command wrapped with auto-wired local HTTP + PG proxies and UI server.
    Dev {
        /// Preferred local HTTP reverse-proxy port (127.0.0.1).
        #[arg(long)]
        http_port: Option<u16>,
        /// Preferred local PostgreSQL wire-proxy port (127.0.0.1).
        #[arg(long)]
        pg_port: Option<u16>,
        /// Preferred local UI/API port (127.0.0.1).
        #[arg(long)]
        ui_port: Option<u16>,
        /// Target upstream HTTP app URL (e.g. `http://127.0.0.1:3000`).
        #[arg(long)]
        target_http: Option<String>,
        /// Override upstream PostgreSQL `DATABASE_URL` instead of env/`.env` discovery.
        #[arg(long)]
        database_url: Option<String>,
        /// Suppress automatic browser launch (UI URL is still printed and exported as `VEIN_UI_URL`).
        #[arg(long)]
        no_open: bool,
        /// Disable TLS certificate verification for upstream PostgreSQL (unsafe).
        #[arg(long)]
        insecure_upstream: bool,
        /// Command and arguments to execute (after `--`), e.g. `vein dev -- npm run dev`.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Detect project stack, scaffold a valid `vein.yml`, and print ORM `sqlcommenter` hints.
    Init {
        /// Overwrite an existing `vein.yml`.
        #[arg(long)]
        force: bool,
        /// Accept detected defaults without prompting (non-interactive mode).
        #[arg(long)]
        yes: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("failed to read current directory: {e}"))?;

    match cli.command {
        Command::Start {
            http_port,
            pg_port,
            ui_port,
            insecure_upstream,
        } => {
            if insecure_upstream {
                eprintln!(
                    "WARNING: --insecure-upstream disables PostgreSQL upstream TLS certificate verification."
                );
            }
            let outcome = start_daemon(DaemonOptions {
                start_dir: cwd,
                global_vein_dir: None,
                home_dir_override: None,
                http_port,
                pg_port,
                ui_port,
                insecure_upstream,
            })
            .await
            .map_err(|e| e.to_string())?;

            match outcome {
                StartOutcome::AlreadyRunning(info) => {
                    println!(
                        "already running on ports http={}, pg={}, ui={} (pid {})",
                        info.ports.http, info.ports.pg, info.ports.ui, info.pid
                    );
                    Ok(ExitCode::SUCCESS)
                }
                StartOutcome::Started {
                    daemon,
                    stale_notice,
                } => {
                    if let Some(notice) = stale_notice {
                        eprintln!("{notice}");
                    }
                    println!(
                        "vein daemon started (workspace_id={}, pid={})\n  http: http://127.0.0.1:{}\n  pg:   127.0.0.1:{}\n  ui:   http://127.0.0.1:{}",
                        daemon.info.workspace_id,
                        daemon.info.pid,
                        daemon.info.ports.http,
                        daemon.info.ports.pg,
                        daemon.info.ports.ui,
                    );
                    daemon.run_until_signal().await;
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        Command::Stop => match stop_daemon(&cwd).await.map_err(|e| e.to_string())? {
            StopOutcome::NotRunning => {
                println!("vein daemon is not running");
                Ok(ExitCode::SUCCESS)
            }
            StopOutcome::RemovedStale(pid) => {
                eprintln!("Notice: removed stale daemon.json (pid {pid} is no longer running)");
                Ok(ExitCode::SUCCESS)
            }
            StopOutcome::Stopped(pid) => {
                println!("stopped vein daemon (pid {pid})");
                Ok(ExitCode::SUCCESS)
            }
        },
        Command::Status => {
            let snapshot = collect_status(&cwd).await.map_err(|e| e.to_string())?;
            println!("{}", format_status(&snapshot));
            Ok(ExitCode::SUCCESS)
        }
        Command::Capture { command } => {
            let out = run_capture_command(&cwd, command).await?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Compare {
            before,
            after,
            json,
        } => {
            let out = run_compare_command(&cwd, &before, &after, json).await?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Findings {
            capture,
            min_severity,
            pack,
            json,
        } => {
            let out =
                run_findings_command(&cwd, capture.as_deref(), min_severity, pack, json).await?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Mcp { print_config } => {
            run_mcp_command(&cwd, print_config).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Report {
            capture,
            vs,
            format,
            output,
        } => {
            let out = run_report_command(&cwd, &capture, vs.as_deref(), format, output.as_deref())
                .await?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        Command::ExportOtlp { capture, output } => {
            let out = run_export_otlp_command(&cwd, &capture, output.as_deref()).await?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Check {
            capture,
            baseline,
            fail_on,
            json,
            markdown,
        } => {
            let outcome = run_check_command(
                &cwd,
                capture.as_deref(),
                baseline.as_deref(),
                fail_on,
                json,
                markdown,
            )
            .await?;
            println!("{}", outcome.output);
            if outcome.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::FAILURE)
            }
        }
        Command::Explain { sql, json } => {
            let out = run_explain_command(&cwd, &sql, json).await?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Catalog { capture, format } => {
            let out = run_catalog_command(&cwd, capture.as_deref(), format).await?;
            println!("{out}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Demo { no_open, port } => {
            run_demo_command(DemoOptions { no_open, port }).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Dev {
            http_port,
            pg_port,
            ui_port,
            target_http,
            database_url,
            no_open,
            insecure_upstream,
            command,
        } => {
            let code = run_dev_command(DevOptions {
                start_dir: cwd,
                command,
                http_port,
                pg_port,
                ui_port,
                target_http,
                database_url,
                no_open,
                insecure_upstream,
                global_vein_dir: None,
                home_dir_override: None,
            })
            .await?;
            Ok(code)
        }
        Command::Init { force, yes } => {
            let outcome = run_init_in_dir(&InitOptions {
                dir: cwd,
                force,
                yes,
            })
            .map_err(|e| e.to_string())?;
            print!("{}", outcome.summary);
            Ok(ExitCode::SUCCESS)
        }
    }
}
