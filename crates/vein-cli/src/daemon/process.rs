//! PID liveness checks, `daemon.json` persistence, and OS termination signals.

use super::{DaemonError, DaemonInfo};
use crate::workspace::{Workspace, atomic_write, default_global_vein_dir};
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

pub(super) enum StartupPrep {
    AlreadyRunning(DaemonInfo),
    Ready {
        workspace: Box<Workspace>,
        stale_notice: Option<String>,
        global_dir: PathBuf,
    },
}

pub(super) enum StopPrep {
    NotRunning,
    RemovedStale(u32),
    Running {
        info: DaemonInfo,
        daemon_json_path: PathBuf,
    },
}

/// Reads and parses `.vein/daemon.json`.
pub fn read_daemon_json(path: &Path) -> Result<DaemonInfo, DaemonError> {
    let raw = fs::read_to_string(path).map_err(|source| DaemonError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_str(&raw)?)
}

/// Checks whether a process with `pid` is currently alive on the host OS.
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let mut sys = System::new();
    let target = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys.process(target).is_some()
}

pub(super) fn prepare_startup_sync(
    start_dir: &Path,
    home_dir_override: Option<&Path>,
    global_vein_dir: Option<PathBuf>,
) -> Result<StartupPrep, DaemonError> {
    let workspace = match home_dir_override {
        Some(home) => Workspace::discover_or_init_with_home(start_dir, Some(home))?,
        None => Workspace::discover_or_init(start_dir)?,
    };

    let daemon_json_path = workspace.daemon_json_path();
    let mut stale_notice = None;

    if daemon_json_path.is_file() {
        match read_daemon_json(&daemon_json_path) {
            Ok(existing) => {
                if is_pid_alive(existing.pid) {
                    return Ok(StartupPrep::AlreadyRunning(existing));
                }
                stale_notice = Some(format!(
                    "Notice: replacing stale daemon.json (pid {} is no longer running)",
                    existing.pid
                ));
                let _ = fs::remove_file(&daemon_json_path);
            }
            Err(_) => {
                stale_notice =
                    Some("Notice: replacing unreadable daemon.json from previous run".to_owned());
                let _ = fs::remove_file(&daemon_json_path);
            }
        }
    }

    let global_dir = match global_vein_dir {
        Some(dir) => dir,
        None => default_global_vein_dir()?,
    };

    Ok(StartupPrep::Ready {
        workspace: Box::new(workspace),
        stale_notice,
        global_dir,
    })
}

pub(super) fn inspect_stop_sync(start_dir: &Path) -> Result<StopPrep, DaemonError> {
    let Some(vein_dir) = Workspace::find_existing(start_dir) else {
        return Ok(StopPrep::NotRunning);
    };
    let daemon_json_path = vein_dir.join("daemon.json");
    if !daemon_json_path.is_file() {
        return Ok(StopPrep::NotRunning);
    }

    let info = read_daemon_json(&daemon_json_path)?;
    if !is_pid_alive(info.pid) {
        let _ = fs::remove_file(&daemon_json_path);
        return Ok(StopPrep::RemovedStale(info.pid));
    }

    Ok(StopPrep::Running {
        info,
        daemon_json_path,
    })
}

pub(super) fn write_daemon_json(path: &Path, info: &DaemonInfo) -> Result<(), DaemonError> {
    let bytes = serde_json::to_vec_pretty(info)?;
    atomic_write(path, &bytes).map_err(|source| DaemonError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }

    Ok(())
}

pub(super) async fn remove_daemon_json_if_owned(path: &Path, expected_pid: u32) {
    if let Ok(raw) = tokio::fs::read_to_string(path).await
        && let Ok(existing) = serde_json::from_str::<DaemonInfo>(&raw)
        && existing.pid == expected_pid
    {
        let _ = tokio::fs::remove_file(path).await;
    }
}

pub(super) async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
