//! `vein` CLI entry point.

use clap::{Parser, Subcommand};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;
use vein_cli::capture::{CaptureCommand, run_capture_command};
use vein_cli::compare::run_compare_command;
use vein_cli::daemon::{DaemonOptions, StartOutcome, StopOutcome, start_daemon, stop_daemon};
use vein_cli::findings::{PackArg, SeverityArg, run_findings_command};
use vein_cli::mcp::run_mcp_command;
use vein_cli::report::run_report_command;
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
    /// Generate a Markdown + Mermaid audit report for a capture (single or `--vs` baseline diff).
    Report {
        /// Capture ID (or baseline capture ID when `--vs` is given).
        capture: String,
        /// Optional comparison ("After") capture ID.
        #[arg(long)]
        vs: Option<String>,
        /// Optional output file path (prints Markdown to stdout when omitted).
        #[arg(long)]
        output: Option<std::path::PathBuf>,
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
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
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
                    Ok(())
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
                    Ok(())
                }
            }
        }
        Command::Stop => match stop_daemon(&cwd).await.map_err(|e| e.to_string())? {
            StopOutcome::NotRunning => {
                println!("vein daemon is not running");
                Ok(())
            }
            StopOutcome::RemovedStale(pid) => {
                eprintln!("Notice: removed stale daemon.json (pid {pid} is no longer running)");
                Ok(())
            }
            StopOutcome::Stopped(pid) => {
                println!("stopped vein daemon (pid {pid})");
                Ok(())
            }
        },
        Command::Status => {
            let snapshot = collect_status(&cwd).await.map_err(|e| e.to_string())?;
            println!("{}", format_status(&snapshot));
            Ok(())
        }
        Command::Capture { command } => {
            let out = run_capture_command(&cwd, command).await?;
            println!("{out}");
            Ok(())
        }
        Command::Compare {
            before,
            after,
            json,
        } => {
            let out = run_compare_command(&cwd, &before, &after, json).await?;
            println!("{out}");
            Ok(())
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
            Ok(())
        }
        Command::Mcp { print_config } => run_mcp_command(&cwd, print_config).await,
        Command::Report {
            capture,
            vs,
            output,
        } => {
            let out = run_report_command(&cwd, &capture, vs.as_deref(), output.as_deref()).await?;
            println!("{out}");
            Ok(())
        }
    }
}
