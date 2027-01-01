use crate::{DnsBackup, IpNet, Route};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Identifies a process across daemon restarts. The start time guards against
/// the pid having been reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRef {
    pub pid: u32,
    pub started: u64,
}

/// The format of the journal that this version writes. Raise it with every
/// change to what is stored, and add a fixture of the old one to `testdata`.
/// Version 0 is the journal from before it had a version.
pub const FORMAT: u32 = 3;

/// The user's wish that traffic stays off the normal network, kept so that it
/// outlasts this process, a restart of the service and a reboot. With it go the
/// things needed to hold traffic again that cannot be read from the system then.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Protection {
    /// The identifier of the profile, to connect again.
    pub profile: String,
    /// Whether the local network stays reachable.
    pub local: bool,
    /// What is refused, for when no refusing route is listed, as during a timed
    /// pause. Empty: everything.
    pub refused: Vec<IpNet>,
    /// The name servers and search domains from before the VPN, to look up the
    /// server's name with.
    pub resolvers: Vec<IpAddr>,
    pub search: Vec<String>,
    /// The addresses that VPN servers with a name were last connected at.
    pub addresses: Vec<(String, Vec<IpAddr>)>,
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
    /// Traffic is to stay protected. Only Disconnect, Pause and recovery that
    /// the user asks for take this away.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protect: Option<Protection>,
    /// An earlier journal could not be used, so there may be more than what is
    /// listed here: everything that is marked as ours has to go.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sweep: bool,
}

impl Entries {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Serialize)]
struct OnDisk<'a> {
    version: u32,
    #[serde(flatten)]
    entries: &'a Entries,
}

/// The journal is written twice, so that a damaged file does not take the only
/// record of the original DNS settings with it.
pub struct Journal {
    path: PathBuf,
    pub entries: Entries,
    /// Why the file could not be used as it was.
    pub problem: Option<String>,
}

/// `path` with `suffix` added to its name.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn parse(bytes: &[u8]) -> Result<Entries, &'static str> {
    const DAMAGED: &str = "is damaged";
    let value: Value = serde_json::from_slice(bytes).map_err(|_| DAMAGED)?;
    // An array would do for serde, but is nothing that was ever written.
    if !value.is_object() {
        return Err(DAMAGED);
    }
    match value.get("version").map_or(Some(0), Value::as_u64) {
        Some(version) if version <= u64::from(FORMAT) => serde_json::from_value(value).map_err(|_| DAMAGED),
        Some(_) => Err("was written by a newer version of VPN Suite"),
        None => Err(DAMAGED),
    }
}

/// Take from `bytes` each field that can still be understood, over what is there.
fn salvage(into: &mut Entries, bytes: &[u8]) {
    let Ok(Value::Object(found)) = serde_json::from_slice(bytes) else { return };
    let Ok(Value::Object(mut kept)) = serde_json::to_value(&*into) else { return };
    for (key, value) in found {
        let mut trial = kept.clone();
        trial.insert(key, value);
        if let Ok(entries) = serde_json::from_value(Value::Object(trial.clone())) {
            (*into, kept) = (entries, trial);
        }
    }
}

impl Journal {
    /// Never fails: recovery has to work whatever the file holds. What could
    /// not be used is told by [`Self::problem`], and [`Entries::sweep`] is set.
    pub fn load(path: PathBuf) -> Self {
        let backup = fs::read(beside(&path, ".bak")).ok();
        // Only a copy that says there was nothing to undo makes a missing file harmless.
        let lost = backup.as_deref().is_some_and(|b| !parse(b).is_ok_and(|entries| entries.is_empty()));
        let (why, content) = match fs::read(&path) {
            Ok(bytes) => match parse(&bytes) {
                Ok(entries) => return Self { path, entries, problem: None },
                Err(why) => (why.to_owned(), Some(bytes)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Nothing of ours removes it: with changes on record, it is lost.
                if !lost {
                    return Self { path, entries: Entries::default(), problem: None };
                }
                ("is missing".to_owned(), None)
            }
            Err(e) => (format!("cannot be read ({e})"), None),
        };
        let mut entries = Entries::default();
        for bytes in [backup.as_deref(), content.as_deref()].into_iter().flatten() {
            salvage(&mut entries, bytes);
        }
        entries.sweep = true;
        // Kept for whoever wants to know what happened.
        if let Some(content) = content {
            let _ = write_atomic(&beside(&path, ".damaged"), &content, 0o600);
        }
        let problem = Some(format!("the journal {} {why}", path.display()));
        Self { path, entries, problem }
    }

    /// Make the current entries durable. Must return before the change they
    /// describe is made.
    pub fn save(&self) -> Result<()> {
        let content = serde_json::to_vec_pretty(&OnDisk { version: FORMAT, entries: &self.entries })?;
        write_atomic(&self.path, &content, 0o600).with_context(|| format!("cannot write {}", self.path.display()))?;
        // Without the copy, nothing is lost yet. One that is out of date could
        // bring back settings of long ago: better none.
        let backup = beside(&self.path, ".bak");
        if write_atomic(&backup, &content, 0o600).is_err() {
            let _ = fs::remove_file(backup);
        }
        Ok(())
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

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
