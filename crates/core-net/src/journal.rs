use crate::{DnsBackup, Route};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Identifies a process across daemon restarts. The start time guards against
/// the pid having been reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRef {
    pub pid: u32,
    pub started: u64,
}

/// Changes that are, or may be, in effect.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entries {
    pub engine: Option<ProcessRef>,
    /// An interface that outlives our processes and must be deleted.
    pub interface: Option<String>,
    /// Routes that keep the VPN server reachable outside the tunnel.
    pub pins: Vec<Route>,
    pub tunnel: Vec<Route>,
    pub dns: Option<DnsBackup>,
    /// The packet filter is, or may be, installed.
    pub firewall: bool,
}

impl Entries {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

pub struct Journal {
    path: PathBuf,
    pub entries: Entries,
}

impl Journal {
    pub fn load(path: PathBuf) -> Result<Self> {
        let entries = match fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).with_context(|| format!("corrupt journal {}", path.display()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Entries::default(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        Ok(Self { path, entries })
    }

    /// Make the current entries durable. Must return before the change they
    /// describe is made.
    pub fn save(&self) -> Result<()> {
        write_atomic(&self.path, &serde_json::to_vec_pretty(&self.entries)?, 0o600)
            .with_context(|| format!("cannot write {}", self.path.display()))
    }
}

/// Replace a file so that a crash leaves either the old or the new content.
pub fn write_atomic(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // Process ids alone are not unique: containers may share this directory.
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let tmp = dir.join(format!(".{name}.{}-{nanos:x}.tmp", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    let result = (|| {
        let mut file = options.open(&tmp)?;
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?; // ignore umask
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    #[cfg(not(unix))]
    let _ = mode;
    result
}
