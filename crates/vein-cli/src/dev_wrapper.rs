//! Zero-config `vein dev -- <cmd...>` wrapper with read-only `DATABASE_URL` discovery,
//! URL rewriting, redacted banner output, child env injection, and clean shutdown.

use crate::daemon::{DaemonOptions, RunningDaemon, StartOutcome, start_daemon_with_overrides};
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use tempfile::TempDir;
use tokio::process::Command;
use vein_core::redact::redact_url_credentials;

/// Configuration options for `vein dev -- <cmd...>`.
#[derive(Debug, Clone)]
pub struct DevOptions {
    pub start_dir: PathBuf,
    pub command: Vec<String>,
    pub http_port: Option<u16>,
    pub pg_port: Option<u16>,
    pub ui_port: Option<u16>,
    pub target_http: Option<String>,
    pub database_url: Option<String>,
    pub no_open: bool,
    pub insecure_upstream: bool,
    pub global_vein_dir: Option<PathBuf>,
    pub home_dir_override: Option<PathBuf>,
}

/// Source from which `DATABASE_URL` was discovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseUrlSource {
    CliFlag,
    ProcessEnv,
    EnvFile(String),
}

/// Discovered upstream database connection details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDatabaseUrl {
    pub raw_url: String,
    pub source: DatabaseUrlSource,
}

/// Discovers `DATABASE_URL` in priority order: `--database-url` -> process env -> `.env.local` -> `.env`
/// without ever modifying files on disk.
#[must_use]
pub fn discover_database_url(
    start_dir: &Path,
    cli_override: Option<&str>,
) -> Option<DiscoveredDatabaseUrl> {
    if let Some(raw) = cli_override.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(DiscoveredDatabaseUrl {
            raw_url: raw.to_owned(),
            source: DatabaseUrlSource::CliFlag,
        });
    }

    if let Ok(env_val) = std::env::var("DATABASE_URL") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Some(DiscoveredDatabaseUrl {
                raw_url: trimmed.to_owned(),
                source: DatabaseUrlSource::ProcessEnv,
            });
        }
    }

    for filename in [".env.local", ".env"] {
        let candidate = start_dir.join(filename);
        if let Ok(content) = std::fs::read_to_string(&candidate)
            && let Some(val) = parse_env_var(&content, "DATABASE_URL")
        {
            return Some(DiscoveredDatabaseUrl {
                raw_url: val,
                source: DatabaseUrlSource::EnvFile(filename.to_owned()),
            });
        }
    }

    None
}

fn parse_env_var(content: &str, key: &str) -> Option<String> {
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let line = trimmed
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map_or(trimmed, str::trim_start);

        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if lhs.trim() != key {
            continue;
        }
        let val = rhs.trim();
        let unquoted = if let Some(inner) = val.strip_prefix('"') {
            inner.split_once('"').map_or(val, |(quoted, _)| quoted)
        } else if let Some(inner) = val.strip_prefix('\'') {
            inner.split_once('\'').map_or(val, |(quoted, _)| quoted)
        } else {
            val.split_once(" #").map_or(val, |(v, _)| v).trim_end()
        };
        if !unquoted.is_empty() {
            return Some(unquoted.to_owned());
        }
    }
    None
}

/// Rewrites `postgres://` or `postgresql://` URL host:port to `127.0.0.1:<proxy_port>` while
/// preserving scheme, percent-encoded credentials, database path, and query parameters.
pub fn rewrite_postgres_url_to_proxy(raw_url: &str, proxy_port: u16) -> Result<String, String> {
    let trimmed = raw_url.trim();
    let (scheme, after_scheme) = if let Some(rest) = trimmed.strip_prefix("postgresql://") {
        ("postgresql://", rest)
    } else if let Some(rest) = trimmed.strip_prefix("postgres://") {
        ("postgres://", rest)
    } else {
        return Err(
            "DATABASE_URL must use `postgres://` or `postgresql://` scheme to route through Vein PG proxy"
                .to_owned(),
        );
    };

    let split_idx = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (authority, suffix) = after_scheme.split_at(split_idx);

    let (userinfo_prefix, host_part) = match authority.rsplit_once('@') {
        Some((creds, host)) => (format!("{creds}@"), host),
        None => (String::new(), authority),
    };

    if host_part.trim().is_empty() {
        return Err("DATABASE_URL is missing a target host".to_owned());
    }

    Ok(format!(
        "{scheme}{userinfo_prefix}127.0.0.1:{proxy_port}{suffix}"
    ))
}

/// Rewrites `redis://` or `rediss://` URL host:port to `127.0.0.1:<proxy_port>`.
pub fn rewrite_redis_url_to_proxy(raw_url: &str, proxy_port: u16) -> Option<String> {
    let trimmed = raw_url.trim();
    let (scheme, after_scheme) = if let Some(rest) = trimmed.strip_prefix("redis://") {
        ("redis://", rest)
    } else {
        ("redis://", trimmed.strip_prefix("rediss://")?)
    };

    let split_idx = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (authority, suffix) = after_scheme.split_at(split_idx);
    let userinfo_prefix = match authority.rsplit_once('@') {
        Some((creds, _host)) => format!("{creds}@"),
        None => String::new(),
    };
    Some(format!(
        "{scheme}{userinfo_prefix}127.0.0.1:{proxy_port}{suffix}"
    ))
}

/// Rewrites `mysql://` or `mariadb://` URL host:port to `127.0.0.1:<proxy_port>`.
#[must_use]
pub fn rewrite_mysql_url_to_proxy(raw_url: &str, proxy_port: u16) -> Option<String> {
    let trimmed = raw_url.trim();
    let (scheme, after_scheme) = if let Some(rest) = trimmed.strip_prefix("mysql://") {
        ("mysql://", rest)
    } else {
        ("mariadb://", trimmed.strip_prefix("mariadb://")?)
    };

    let split_idx = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (authority, suffix) = after_scheme.split_at(split_idx);
    let userinfo_prefix = match authority.rsplit_once('@') {
        Some((creds, _host)) => format!("{creds}@"),
        None => String::new(),
    };
    Some(format!(
        "{scheme}{userinfo_prefix}127.0.0.1:{proxy_port}{suffix}"
    ))
}

/// Formats the startup banner for `vein dev`, masking any embedded database password.
#[must_use]
pub fn format_startup_banner(
    ui_url: &str,
    http_port: u16,
    pg_port: u16,
    upstream_db: Option<&str>,
    target_http: Option<&str>,
) -> String {
    let mut lines = vec![
        format!("Vein Dev ready -> UI: {ui_url}"),
        format!(
            "  HTTP proxy: http://127.0.0.1:{http_port} -> {}",
            target_http.unwrap_or("(unconfigured; set --target-http or upstream.app)")
        ),
    ];
    match upstream_db {
        Some(raw) => {
            let safe_target = redact_url_credentials(raw);
            lines.push(format!(
                "  PG proxy:   127.0.0.1:{pg_port} -> {safe_target} (DATABASE_URL auto-wired)"
            ));
        }
        None => {
            lines.push(format!(
                "  PG proxy:   127.0.0.1:{pg_port} (idle; DATABASE_URL not set, running HTTP-only mode)"
            ));
        }
    }
    lines.join("\n")
}

/// Runs `vein dev -- <cmd...>` and returns the wrapped child process exit code.
pub async fn run_dev_command(options: DevOptions) -> Result<ExitCode, String> {
    if options.command.is_empty() {
        return Err("usage: vein dev [OPTIONS] -- <COMMAND> [ARGS...]".to_owned());
    }
    let program = options.command[0].trim();
    if program.is_empty() {
        return Err("child command cannot be empty".to_owned());
    }

    let discovered_db = discover_database_url(&options.start_dir, options.database_url.as_deref());
    let upstream_pg = discovered_db.as_ref().map(|d| d.raw_url.clone());

    let (owned_daemon, _temp_ws, ports, token) =
        boot_daemon_for_dev(&options, upstream_pg.clone()).await?;

    let rewritten_db = match upstream_pg.as_deref() {
        Some(raw) => Some(match rewrite_postgres_url_to_proxy(raw, ports.pg) {
            Ok(url) => url,
            Err(err) => {
                shutdown_if_owned(owned_daemon).await;
                return Err(err);
            }
        }),
        None => None,
    };

    let ui_url = format!("http://127.0.0.1:{}/?token={token}", ports.ui);
    let http_proxy_url = format!("http://127.0.0.1:{}", ports.http);
    let banner = format_startup_banner(
        &ui_url,
        ports.http,
        ports.pg,
        upstream_pg.as_deref(),
        options.target_http.as_deref(),
    );
    eprintln!("{banner}");

    if !options.no_open {
        eprintln!("  UI URL exported as VEIN_UI_URL={ui_url}");
    }

    let rewritten_mysql = ports.mysql.and_then(|mysql_port| {
        std::env::var("MYSQL_URL")
            .ok()
            .and_then(|raw| rewrite_mysql_url_to_proxy(&raw, mysql_port))
    });

    let rewritten_redis = ports.redis.and_then(|redis_port| {
        std::env::var("REDIS_URL")
            .ok()
            .and_then(|raw| rewrite_redis_url_to_proxy(&raw, redis_port))
    });

    let mut child = match spawn_child_process(
        &options.command,
        &options.start_dir,
        ChildProxyEnv {
            db_url: rewritten_db.as_deref(),
            mysql_url: rewritten_mysql.as_deref(),
            redis_url: rewritten_redis.as_deref(),
            ui_url: &ui_url,
            http_proxy_url: &http_proxy_url,
            pg_port: ports.pg,
            mysql_port: ports.mysql,
            redis_port: ports.redis,
        },
    ) {
        Ok(c) => c,
        Err(err) => {
            shutdown_if_owned(owned_daemon).await;
            return Err(err);
        }
    };

    let exit_code = tokio::select! {
        status_res = child.wait() => {
            match status_res {
                Ok(status) => status_to_exit_code(status.code()),
                Err(err) => {
                    shutdown_if_owned(owned_daemon).await;
                    return Err(format!("failed waiting for `{program}`: {err}"));
                }
            }
        }
        _ = tokio::signal::ctrl_c() => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            ExitCode::from(130)
        }
    };

    shutdown_if_owned(owned_daemon).await;
    Ok(exit_code)
}

async fn boot_daemon_for_dev(
    options: &DevOptions,
    upstream_pg: Option<String>,
) -> Result<
    (
        Option<RunningDaemon>,
        Option<TempDir>,
        crate::daemon::DaemonPorts,
        String,
    ),
    String,
> {
    let outcome = start_daemon_with_overrides(
        DaemonOptions {
            start_dir: options.start_dir.clone(),
            global_vein_dir: options.global_vein_dir.clone(),
            home_dir_override: options.home_dir_override.clone(),
            http_port: options.http_port,
            pg_port: options.pg_port,
            ui_port: options.ui_port,
            insecure_upstream: options.insecure_upstream,
        },
        options.target_http.clone(),
        upstream_pg.clone(),
    )
    .await
    .map_err(|e| format!("failed to start Vein proxies: {e}"))?;

    match outcome {
        StartOutcome::Started {
            daemon,
            stale_notice,
        } => {
            if let Some(notice) = stale_notice {
                eprintln!("{notice}");
            }
            let ports = daemon.info.ports;
            let token = daemon.info.token.clone();
            Ok((Some(*daemon), None, ports, token))
        }
        StartOutcome::AlreadyRunning(existing) => {
            let needs_override = upstream_pg.is_some()
                || options.target_http.is_some()
                || options.http_port.is_some()
                || options.pg_port.is_some()
                || options.ui_port.is_some();
            if !needs_override {
                return Ok((None, None, existing.ports, existing.token));
            }

            let temp_dir = tempfile::Builder::new()
                .prefix("vein-dev-")
                .tempdir()
                .map_err(|e| format!("failed to create isolated dev workspace: {e}"))?;
            let iso_outcome = start_daemon_with_overrides(
                DaemonOptions {
                    start_dir: temp_dir.path().to_path_buf(),
                    global_vein_dir: options.global_vein_dir.clone(),
                    home_dir_override: options.home_dir_override.clone(),
                    http_port: Some(options.http_port.unwrap_or(0)),
                    pg_port: Some(options.pg_port.unwrap_or(0)),
                    ui_port: Some(options.ui_port.unwrap_or(0)),
                    insecure_upstream: options.insecure_upstream,
                },
                options.target_http.clone(),
                upstream_pg,
            )
            .await
            .map_err(|e| format!("failed to start isolated Vein proxies: {e}"))?;

            match iso_outcome {
                StartOutcome::Started { daemon, .. } => {
                    let ports = daemon.info.ports;
                    let token = daemon.info.token.clone();
                    Ok((Some(*daemon), Some(temp_dir), ports, token))
                }
                StartOutcome::AlreadyRunning(info) => {
                    Ok((None, Some(temp_dir), info.ports, info.token))
                }
            }
        }
    }
}

async fn shutdown_if_owned(daemon: Option<RunningDaemon>) {
    if let Some(d) = daemon {
        d.shutdown().await;
    }
}

struct ChildProxyEnv<'a> {
    db_url: Option<&'a str>,
    mysql_url: Option<&'a str>,
    redis_url: Option<&'a str>,
    ui_url: &'a str,
    http_proxy_url: &'a str,
    pg_port: u16,
    mysql_port: Option<u16>,
    redis_port: Option<u16>,
}

fn spawn_child_process(
    command: &[String],
    cwd: &Path,
    proxy_env: ChildProxyEnv<'_>,
) -> Result<tokio::process::Child, String> {
    let program = &command[0];
    let args = &command[1..];

    let apply_env = |cmd: &mut Command| {
        cmd.current_dir(cwd)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .env("VEIN_UI_URL", proxy_env.ui_url)
            .env("VEIN_HTTP_PROXY_URL", proxy_env.http_proxy_url)
            .env("VEIN_PG_PROXY_PORT", proxy_env.pg_port.to_string());
        if let Some(db_url) = proxy_env.db_url {
            cmd.env("DATABASE_URL", db_url);
        }
        if let Some(mp) = proxy_env.mysql_port {
            cmd.env("VEIN_MYSQL_PROXY_PORT", mp.to_string());
        }
        if let Some(m_url) = proxy_env.mysql_url {
            cmd.env("MYSQL_URL", m_url);
        }
        if let Some(rp) = proxy_env.redis_port {
            cmd.env("VEIN_REDIS_PROXY_PORT", rp.to_string());
        }
        if let Some(r_url) = proxy_env.redis_url {
            cmd.env("REDIS_URL", r_url);
        }
    };

    let mut primary = Command::new(program);
    primary.args(args);
    apply_env(&mut primary);

    match primary.spawn() {
        Ok(child) => Ok(child),
        Err(err)
            if cfg!(target_os = "windows")
                && err.kind() == std::io::ErrorKind::NotFound
                && should_try_windows_cmd_shim(program) =>
        {
            let mut cmd_shim = Command::new("cmd");
            cmd_shim.arg("/C").arg(program).args(args);
            apply_env(&mut cmd_shim);
            cmd_shim
                .spawn()
                .map_err(|shim_err| format!("failed to spawn `{program}`: {shim_err}"))
        }
        Err(err) => Err(format!("failed to spawn `{program}`: {err}")),
    }
}

fn should_try_windows_cmd_shim(program: &str) -> bool {
    let lower = program.to_ascii_lowercase();
    !lower.ends_with(".exe")
        && matches!(
            lower.as_str(),
            "npm" | "npx" | "pnpm" | "yarn" | "bun" | "corepack"
        )
}

fn status_to_exit_code(code: Option<i32>) -> ExitCode {
    match code {
        Some(c) => {
            let clamped = u8::try_from(c.rem_euclid(256)).unwrap_or(1);
            ExitCode::from(clamped)
        }
        None => ExitCode::from(1),
    }
}
