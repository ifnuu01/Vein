//! Workspace discovery, `.vein/` initialization, and `vein.yml` loading.

use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;
use vein_core::config::{ConfigError, VeinConfig};

/// Errors produced while discovering or initializing a `.vein/` workspace.
#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error("cannot access workspace path `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to load `{path}`: {source}")]
    Config {
        path: PathBuf,
        #[source]
        source: ConfigError,
    },
    #[error("cannot determine current working directory: {0}")]
    CurrentDir(#[source] std::io::Error),
}

/// Discovered and initialized Vein workspace.
#[derive(Debug, Clone)]
pub struct Workspace {
    pub root_dir: PathBuf,
    pub vein_dir: PathBuf,
    pub id: String,
    pub config: VeinConfig,
    pub config_path: Option<PathBuf>,
}

impl Workspace {
    /// Discovers or initializes the `.vein/` workspace starting from `start_dir`,
    /// using the user's home directory as fallback outside a git repository.
    pub fn discover_or_init(start_dir: &Path) -> Result<Self, WorkspaceError> {
        let home = dirs::home_dir();
        Self::discover_or_init_with_home(start_dir, home.as_deref())
    }

    /// Discovers or initializes `.vein/` with an explicit optional `home_dir` fallback.
    ///
    /// Discovery order:
    /// 1. Walk up from `start_dir` for an existing `.vein/` directory.
    /// 2. Walk up from `start_dir` for `.git` (file or directory) and create `<git_root>/.vein/`.
    /// 3. Outside a git repository: create `<start_dir>/.vein/`, falling back to `<home_dir>/.vein/`
    ///    if `<start_dir>` cannot be written.
    pub fn discover_or_init_with_home(
        start_dir: &Path,
        home_dir: Option<&Path>,
    ) -> Result<Self, WorkspaceError> {
        // 1. Existing `.vein/` in `start_dir` or any ancestor (skipping global `~/.vein`).
        if let Some(existing_vein) = find_ancestor_workspace_vein(start_dir, home_dir) {
            let root = existing_vein
                .parent()
                .map_or_else(|| start_dir.to_path_buf(), Path::to_path_buf);
            return init_workspace_at(&root, &existing_vein);
        }

        // 2. Git root (`.git` can be a directory or a worktree pointer file).
        if let Some(git_entry) = find_ancestor_entry(start_dir, ".git", false) {
            let root = git_entry
                .parent()
                .map_or_else(|| start_dir.to_path_buf(), Path::to_path_buf);
            let vein_dir = root.join(".vein");
            return init_workspace_at(&root, &vein_dir);
        }

        // 3. Outside a repo: try CWD first, falling back to `~/.vein/` if unwritable.
        let cwd_vein = start_dir.join(".vein");
        match init_workspace_at(start_dir, &cwd_vein) {
            Ok(ws) => Ok(ws),
            Err(primary_err) => {
                if let Some(home) = home_dir {
                    let home_vein = home.join(".vein");
                    init_workspace_at(home, &home_vein).map_err(|_| primary_err)
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    /// Finds an existing `.vein/` directory without creating one on disk.
    #[must_use]
    pub fn find_existing(start_dir: &Path) -> Option<PathBuf> {
        if let Some(vein_dir) = find_ancestor_workspace_vein(start_dir, None) {
            return Some(vein_dir);
        }
        if find_ancestor_entry(start_dir, ".git", false).is_none()
            && let Some(home) = dirs::home_dir()
        {
            let home_vein = home.join(".vein");
            if home_vein.join("daemon.json").is_file() {
                return Some(home_vein);
            }
        }
        None
    }

    /// Loads `vein.yml` / `vein.yaml` from a workspace root if present.
    pub fn load_config(root_dir: &Path) -> Result<(VeinConfig, Option<PathBuf>), WorkspaceError> {
        for filename in ["vein.yml", "vein.yaml"] {
            let candidate = root_dir.join(filename);
            if candidate.is_file() {
                let raw = fs::read_to_string(&candidate).map_err(|source| WorkspaceError::Io {
                    path: candidate.clone(),
                    source,
                })?;
                let cfg =
                    VeinConfig::from_yaml_str(&raw).map_err(|source| WorkspaceError::Config {
                        path: candidate.clone(),
                        source,
                    })?;
                return Ok((cfg, Some(candidate)));
            }
        }
        Ok((VeinConfig::default(), None))
    }

    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.vein_dir.join("vein.db")
    }

    #[must_use]
    pub fn daemon_json_path(&self) -> PathBuf {
        self.vein_dir.join("daemon.json")
    }

    #[must_use]
    pub fn id_path(&self) -> PathBuf {
        self.vein_dir.join("id")
    }
}

/// Returns the global `~/.vein` directory path used for the shared local CA.
pub fn default_global_vein_dir() -> Result<PathBuf, WorkspaceError> {
    let home = dirs::home_dir().ok_or_else(|| WorkspaceError::Io {
        path: PathBuf::from("~"),
        source: std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "could not determine home directory",
        ),
    })?;
    Ok(home.join(".vein"))
}

fn is_global_home_dir(dir: &Path, explicit_home: Option<&Path>) -> bool {
    explicit_home == Some(dir) || dirs::home_dir().as_deref() == Some(dir)
}

fn find_ancestor_workspace_vein(start_dir: &Path, explicit_home: Option<&Path>) -> Option<PathBuf> {
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        // `~/.vein` also stores the shared global CA; never let it hijack nested workspaces.
        if dir == start_dir || !is_global_home_dir(dir, explicit_home) {
            let candidate = dir.join(".vein");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
        current = dir.parent();
    }
    None
}

fn find_ancestor_entry(start_dir: &Path, name: &str, must_be_dir: bool) -> Option<PathBuf> {
    let mut current = Some(start_dir);
    while let Some(dir) = current {
        let candidate = dir.join(name);
        let exists = if must_be_dir {
            candidate.is_dir()
        } else {
            candidate.exists()
        };
        if exists {
            return Some(candidate);
        }
        current = dir.parent();
    }
    None
}

fn init_workspace_at(root_dir: &Path, vein_dir: &Path) -> Result<Workspace, WorkspaceError> {
    fs::create_dir_all(vein_dir).map_err(|source| WorkspaceError::Io {
        path: vein_dir.to_path_buf(),
        source,
    })?;

    // Write `.vein/.gitignore` containing `*`; never touch the user's own `.gitignore`.
    let gitignore_path = vein_dir.join(".gitignore");
    if !gitignore_path.exists() {
        atomic_write(&gitignore_path, b"*\n").map_err(|source| WorkspaceError::Io {
            path: gitignore_path.clone(),
            source,
        })?;
    }

    // Read or create a stable random workspace ID in `.vein/id`.
    let id_path = vein_dir.join("id");
    let id = if id_path.is_file() {
        let existing = fs::read_to_string(&id_path).map_err(|source| WorkspaceError::Io {
            path: id_path.clone(),
            source,
        })?;
        let trimmed = existing.trim();
        if trimmed.is_empty() {
            let generated = random_hex(8);
            atomic_write(&id_path, format!("{generated}\n").as_bytes()).map_err(|source| {
                WorkspaceError::Io {
                    path: id_path.clone(),
                    source,
                }
            })?;
            generated
        } else {
            trimmed.to_owned()
        }
    } else {
        let generated = random_hex(8);
        atomic_write(&id_path, format!("{generated}\n").as_bytes()).map_err(|source| {
            WorkspaceError::Io {
                path: id_path.clone(),
                source,
            }
        })?;
        generated
    };

    let (config, config_path) = Workspace::load_config(root_dir)?;

    Ok(Workspace {
        root_dir: root_dir.to_path_buf(),
        vein_dir: vein_dir.to_path_buf(),
        id,
        config,
        config_path,
    })
}

/// Generates `byte_len` cryptographically secure random bytes encoded as lowercase hex.
#[must_use]
pub(crate) fn random_hex(byte_len: usize) -> String {
    let mut buf = vec![0_u8; byte_len];
    rand::rng().fill_bytes(&mut buf);
    let mut out = String::with_capacity(byte_len * 2);
    for byte in buf {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Atomically writes `bytes` to `path` via a sibling temporary file + rename.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", random_hex(6)));
    fs::write(&tmp_path, bytes)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        // On Windows, `rename` fails if the destination already exists on some FS configs;
        // remove existing destination and retry once, cleaning up the temp file on failure.
        if path.exists() {
            let _ = fs::remove_file(path);
            if fs::rename(&tmp_path, path).is_ok() {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn discovers_git_root_from_nested_directory_and_never_touches_user_gitignore() {
        let root = tempdir().unwrap();
        fs::create_dir(root.path().join(".git")).unwrap();
        let user_gitignore = root.path().join(".gitignore");
        fs::write(&user_gitignore, "node_modules/\n").unwrap();

        let nested = root.path().join("apps").join("web").join("src");
        fs::create_dir_all(&nested).unwrap();

        let ws = Workspace::discover_or_init_with_home(&nested, None).unwrap();
        assert_eq!(ws.vein_dir, root.path().join(".vein"));
        assert_eq!(
            fs::read_to_string(ws.vein_dir.join(".gitignore")).unwrap(),
            "*\n"
        );
        assert_eq!(
            fs::read_to_string(&user_gitignore).unwrap(),
            "node_modules/\n"
        );
        assert_eq!(ws.id.len(), 16);

        // Second discovery from another nested dir reuses the exact same workspace ID.
        let nested2 = root.path().join("packages").join("api");
        fs::create_dir_all(&nested2).unwrap();
        let ws2 = Workspace::discover_or_init_with_home(&nested2, None).unwrap();
        assert_eq!(ws2.id, ws.id);
        assert_eq!(ws2.vein_dir, ws.vein_dir);
    }

    #[test]
    fn discovers_git_worktree_pointer_file() {
        let root = tempdir().unwrap();
        fs::write(
            root.path().join(".git"),
            "gitdir: /some/parent/.git/worktrees/wt1\n",
        )
        .unwrap();
        let nested = root.path().join("src");
        fs::create_dir_all(&nested).unwrap();

        let ws = Workspace::discover_or_init_with_home(&nested, None).unwrap();
        assert_eq!(ws.vein_dir, root.path().join(".vein"));
    }

    #[test]
    fn creates_vein_dir_in_cwd_outside_git_repo() {
        let dir = tempdir().unwrap();
        let ws = Workspace::discover_or_init_with_home(dir.path(), None).unwrap();
        assert_eq!(ws.vein_dir, dir.path().join(".vein"));
        assert!(ws.vein_dir.join(".gitignore").is_file());
        assert!(ws.vein_dir.join("id").is_file());
    }

    #[test]
    fn reports_path_and_reason_when_vein_path_is_unwritable() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        // Blocking `.vein` with a regular file forces an OS error when creating `.vein/` as a directory.
        let blocker = dir.path().join(".vein");
        fs::write(&blocker, "not a directory").unwrap();

        let err = Workspace::discover_or_init_with_home(dir.path(), None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(".vein"),
            "error should include the failing `.vein` path: {msg}"
        );
    }

    #[test]
    fn falls_back_to_home_vein_dir_outside_repo_when_cwd_vein_cannot_be_created() {
        let dir = tempdir().unwrap();
        let home = tempdir().unwrap();
        // Block `<cwd>/.vein` with a file outside any git repo.
        fs::write(dir.path().join(".vein"), "blocked").unwrap();

        let ws = Workspace::discover_or_init_with_home(dir.path(), Some(home.path())).unwrap();
        assert_eq!(ws.vein_dir, home.path().join(".vein"));
        assert!(ws.vein_dir.join(".gitignore").is_file());
    }

    #[test]
    fn ignores_home_global_vein_dir_when_discovering_nested_git_repo_or_cwd() {
        let home = tempdir().unwrap();
        fs::create_dir_all(home.path().join(".vein")).unwrap();
        fs::write(home.path().join(".vein").join("ca.pem"), "dummy-ca").unwrap();

        let repo = home.path().join("projects").join("demo");
        let nested = repo.join("src");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&nested).unwrap();

        let repo_ws = Workspace::discover_or_init_with_home(&nested, Some(home.path())).unwrap();
        assert_eq!(repo_ws.vein_dir, repo.join(".vein"));

        let standalone = home.path().join("scratch").join("api");
        fs::create_dir_all(&standalone).unwrap();
        let standalone_ws =
            Workspace::discover_or_init_with_home(&standalone, Some(home.path())).unwrap();
        assert_eq!(standalone_ws.vein_dir, standalone.join(".vein"));
    }
}
