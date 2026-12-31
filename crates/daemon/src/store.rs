//! Imported profiles on disk, one JSON file each, readable by root only.

use anyhow::{Context, Result, bail};
use ovpn_core_net::write_atomic;
use ovpn_protocol::ProfileInfo;
use ovpn_protocol::profile::Profile;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const MAX_PROFILES: usize = 500;

#[derive(Serialize, Deserialize)]
struct Stored {
    name: String,
    config: String,
}

pub struct Store {
    dir: PathBuf,
}

fn info(id: &str, name: &str, profile: &Profile) -> ProfileInfo {
    let remote = &profile.remotes()[0]; // `Profile::parse` guarantees one
    ProfileInfo {
        id: id.to_owned(),
        name: name.to_owned(),
        server: format!("{}:{}", remote.host, remote.port),
        // "tcp-client", "udp4" and so on are details the user did not choose.
        transport: if remote.proto.starts_with("tcp") { "TCP" } else { "UDP" }.into(),
        needs_credentials: profile.needs_credentials(),
        needs_key_passphrase: profile.needs_key_passphrase(),
    }
}

impl Store {
    pub fn open(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        Ok(Self { dir })
    }

    /// Ids come from clients: only accept the form [`Self::import`] creates.
    fn path(&self, id: &str) -> Result<PathBuf> {
        if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("no such profile");
        }
        Ok(self.dir.join(format!("{id}.json")))
    }

    pub fn load(&self, id: &str) -> Result<(ProfileInfo, Profile)> {
        let bytes = std::fs::read(self.path(id)?).context("no such profile")?;
        let stored: Stored = serde_json::from_slice(&bytes)?;
        let (profile, _) = Profile::parse(&stored.config)?;
        Ok((info(id, &stored.name, &profile), profile))
    }

    /// Profiles sorted by name. Unreadable files are skipped.
    pub fn list(&self) -> Vec<ProfileInfo> {
        let files = std::fs::read_dir(&self.dir).into_iter().flatten().flatten();
        let ids = files.filter_map(|f| f.path().file_stem()?.to_str().map(str::to_owned));
        let mut all: Vec<_> = ids.filter_map(|id| Some(self.load(&id).ok()?.0)).collect();
        all.sort_by(|a, b| (a.name.to_lowercase(), &a.id).cmp(&(b.name.to_lowercase(), &b.id)));
        all
    }

    pub fn import(&self, name: &str, config: &str) -> Result<(ProfileInfo, Vec<String>)> {
        let name: String = name.chars().filter(|c| !c.is_control()).take(100).collect();
        let name = name.trim();
        if name.is_empty() {
            bail!("the profile needs a name");
        }
        let (profile, warnings) = Profile::parse(config)?;
        let existing = self.list();
        if existing.iter().any(|p| p.name == name) {
            bail!("a profile named \"{name}\" already exists");
        }
        if existing.len() >= MAX_PROFILES {
            bail!("too many profiles");
        }
        let id = random_id()?;
        let stored = Stored { name: name.to_owned(), config: profile.render() };
        write_atomic(&self.path(&id)?, &serde_json::to_vec(&stored)?, 0o600)?;
        Ok((info(&id, name, &profile), warnings))
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        std::fs::remove_file(self.path(id)?).context("no such profile")
    }
}

/// `RandomState` is seeded by the operating system. Ids only need to be unique.
fn random_id() -> Result<String> {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::hash::RandomState::new().build_hasher();
    hasher.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos());
    Ok(format!("{:016x}", hasher.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_list_remove() {
        let dir = std::env::temp_dir().join(format!("ovpn-store-{}", std::process::id()));
        let store = Store::open(dir.clone()).unwrap();
        let (b, warnings) = store.import("b\n", "client\nremote h 443 tcp-client\nup /x\nauth-user-pass\n").unwrap();
        store.import("A", "client\nremote h\n").unwrap();
        assert_eq!(warnings, ["ignored: up"]);
        assert_eq!((b.name.as_str(), b.server.as_str(), b.transport.as_str()), ("b", "h:443", "TCP"));
        assert!(b.needs_credentials);
        assert_eq!(store.list().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["A", "b"]);
        assert!(store.import("A", "client\nremote h\n").is_err());
        for bad in ["../../etc/passwd", "", "0123456789abcdef", "0123456789abcde/"] {
            assert!(store.load(bad).is_err() && store.remove(bad).is_err(), "{bad}");
        }
        store.remove(&b.id).unwrap();
        assert_eq!(store.list().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
