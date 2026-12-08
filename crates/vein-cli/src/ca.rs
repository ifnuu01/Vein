//! Local self-signed Certificate Authority (`~/.vein/ca.pem` + `ca.key`).
//!
//! Generated once per user machine using `rcgen` with owner-only private key
//! permissions (`0600` on Unix, owner-only ACL on Windows). Never installed
//! into any OS trust store.

use crate::workspace::atomic_write;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Errors produced when generating or securing the local CA files.
#[derive(Debug, Error)]
pub enum CaError {
    #[error("failed to access CA path `{path}`: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to generate local CA certificate: {0}")]
    CertGen(#[from] rcgen::Error),
    #[error("failed to restrict permissions on `{path}`: {reason}")]
    Permissions { path: PathBuf, reason: String },
}

/// Paths and PEM certificate material for the local Vein CA.
#[derive(Debug, Clone)]
pub struct CaMaterial {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub cert_pem: String,
}

/// Ensures `ca.pem` and `ca.key` exist inside `global_vein_dir`, generating them once
/// if missing. Never modifies any OS trust store.
pub fn ensure_global_ca(global_vein_dir: &Path) -> Result<CaMaterial, CaError> {
    fs::create_dir_all(global_vein_dir).map_err(|source| CaError::Io {
        path: global_vein_dir.to_path_buf(),
        source,
    })?;

    let cert_path = global_vein_dir.join("ca.pem");
    let key_path = global_vein_dir.join("ca.key");

    if cert_path.is_file() && key_path.is_file() {
        let cert_pem = fs::read_to_string(&cert_path).map_err(|source| CaError::Io {
            path: cert_path.clone(),
            source,
        })?;
        return Ok(CaMaterial {
            cert_path,
            key_path,
            cert_pem,
        });
    }

    let mut params = CertificateParams::new(Vec::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params
        .distinguished_name
        .push(DnType::CommonName, "Vein Local Development CA");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();

    write_owner_only_key(&key_path, key_pem.as_bytes())?;
    atomic_write(&cert_path, cert_pem.as_bytes()).map_err(|source| CaError::Io {
        path: cert_path.clone(),
        source,
    })?;

    Ok(CaMaterial {
        cert_path,
        key_path,
        cert_pem,
    })
}

#[cfg(unix)]
fn write_owner_only_key(path: &Path, bytes: &[u8]) -> Result<(), CaError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| CaError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(bytes).map_err(|source| CaError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| CaError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(windows)]
fn write_owner_only_key(path: &Path, bytes: &[u8]) -> Result<(), CaError> {
    use std::process::Command;

    atomic_write(path, bytes).map_err(|source| CaError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    // Resolve the current user's SID via `whoami /user /fo csv /nh` (no shell).
    let whoami = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|source| CaError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !whoami.status.success() {
        return Err(CaError::Permissions {
            path: path.to_path_buf(),
            reason: format!("whoami exited with status {}", whoami.status),
        });
    }

    let stdout = String::from_utf8_lossy(&whoami.stdout);
    let sid = parse_whoami_sid(&stdout).ok_or_else(|| CaError::Permissions {
        path: path.to_path_buf(),
        reason: "could not parse user SID from whoami output".to_owned(),
    })?;

    let grant_arg = format!("*{sid}:(R,W)");
    let icacls = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant_arg])
        .output()
        .map_err(|source| CaError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !icacls.status.success() {
        let stderr = String::from_utf8_lossy(&icacls.stderr);
        return Err(CaError::Permissions {
            path: path.to_path_buf(),
            reason: format!("icacls failed: {}", stderr.trim()),
        });
    }

    Ok(())
}

#[cfg(windows)]
fn parse_whoami_sid(csv_line: &str) -> Option<String> {
    let trimmed = csv_line.trim();
    let (_, second) = trimmed.rsplit_once(',')?;
    let sid = second.trim().trim_matches('"');
    if sid.starts_with("S-1-") {
        Some(sid.to_owned())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn generates_ca_once_and_reuses_on_subsequent_calls() {
        let dir = tempdir().unwrap();
        let first = ensure_global_ca(dir.path()).unwrap();
        assert!(first.cert_path.is_file());
        assert!(first.key_path.is_file());
        assert!(first.cert_pem.contains("BEGIN CERTIFICATE"));

        let key_first = fs::read_to_string(&first.key_path).unwrap();
        assert!(key_first.contains("BEGIN PRIVATE KEY"));

        let second = ensure_global_ca(dir.path()).unwrap();
        assert_eq!(second.cert_pem, first.cert_pem);
        assert_eq!(fs::read_to_string(&second.key_path).unwrap(), key_first);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&first.key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
