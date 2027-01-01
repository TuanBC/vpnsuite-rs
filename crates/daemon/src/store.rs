//! Imported profiles on disk, one JSON file each, readable by root only.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use vpnsuite_backend_wireguard::Config as WireGuardConfig;
use vpnsuite_core_net::write_atomic;
use vpnsuite_protocol::profile::{MAX_PROFILE_BYTES, Profile as OpenVpnProfile};
use vpnsuite_protocol::{Challenge, ProfileInfo, ProfileKind, ProfileOptions, SignInTo, printable};

const MAX_PROFILES: usize = 200;

#[derive(Serialize, Deserialize)]
struct Stored {
    name: String,
    config: String,
    #[serde(default, skip_serializing_if = "ProfileOptions::is_default")]
    options: ProfileOptions,
}

pub enum Profile {
    OpenVpn(OpenVpnProfile),
    WireGuard(WireGuardConfig),
}

impl Profile {
    /// Parse and sanitize. The second value lists what was left out.
    fn parse(text: &str) -> Result<(Self, Vec<String>)> {
        Ok(match ProfileKind::detect(text) {
            ProfileKind::OpenVpn => {
                let (profile, warnings) = OpenVpnProfile::parse(text)?;
                (Self::OpenVpn(profile), warnings)
            }
            ProfileKind::WireGuard if text.len() > MAX_PROFILE_BYTES => bail!("the profile is too large"),
            ProfileKind::WireGuard => {
                let (config, warnings) = WireGuardConfig::parse(text).map_err(anyhow::Error::msg)?;
                (Self::WireGuard(config), warnings)
            }
        })
    }

    fn render(&self) -> String {
        match self {
            Self::OpenVpn(p) => p.render(),
            Self::WireGuard(c) => c.render(),
        }
    }
}

pub struct Store {
    dir: PathBuf,
    /// Read once: clients ask for the list often, and parsing takes time.
    known: Vec<ProfileInfo>,
}

fn info(id: &str, name: &str, profile: &Profile) -> ProfileInfo {
    let (id, name) = (id.to_owned(), name.to_owned());
    match profile {
        Profile::OpenVpn(profile) => {
            let remote = &profile.remotes()[0]; // parsing guarantees one
            ProfileInfo {
                id,
                name,
                kind: ProfileKind::OpenVpn,
                server: format!("{}:{}", remote.host, remote.port),
                // "tcp-client", "udp4" and so on are details the user did not choose.
                transport: if remote.proto.starts_with("tcp") { "TCP" } else { "UDP" }.into(),
                needs_credentials: profile.needs_credentials(),
                needs_key_passphrase: profile.needs_key_passphrase(),
                weaknesses: profile.weaknesses(),
                public_key: None,
                sign_in_proxy: sign_in_proxy(profile),
                sign_in_to: Some(sign_in_to(profile).into()),
                options: ProfileOptions::default(),
                static_challenge: profile
                    .static_challenge()
                    .filter(|_| profile.needs_credentials())
                    .map(|c| Challenge { text: printable(&c.text), echo: c.echo }),
            }
        }
        Profile::WireGuard(config) => ProfileInfo {
            id,
            name,
            kind: ProfileKind::WireGuard,
            server: config.first_endpoint().map(ToString::to_string).unwrap_or_default(),
            transport: "UDP".into(),
            needs_credentials: false,
            needs_key_passphrase: false,
            weaknesses: Vec::new(),
            static_challenge: None,
            public_key: Some(config.public_key().into()),
            sign_in_proxy: None,
            sign_in_to: None,
            options: ProfileOptions::default(),
        },
    }
}

impl Store {
    pub fn open(dir: PathBuf) -> Result<Self> {
        crate::platform::make_private(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let mut store = Self { dir, known: Vec::new() };
        let files = std::fs::read_dir(&store.dir)?.flatten();
        let ids: Vec<String> = files.filter_map(|f| f.path().file_stem()?.to_str().map(str::to_owned)).collect();
        for id in ids {
            match store.load(&id) {
                Ok((info, _)) => store.known.push(info),
                Err(e) => eprintln!("skipping profile {id}: {e:#}"),
            }
        }
        store.sort();
        Ok(store)
    }

    fn sort(&mut self) {
        self.known.sort_by(|a, b| (a.name.to_lowercase(), &a.id).cmp(&(b.name.to_lowercase(), &b.id)));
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
        let mut info = info(id, &stored.name, &profile);
        info.options = stored.options;
        info.sign_in_proxy = with_options(&profile, &info.options);
        Ok((info, profile))
    }

    /// Store the user's settings for a profile, if they suit it. It is for the
    /// caller to apply them.
    pub fn set_options(&mut self, id: &str, options: ProfileOptions) -> Result<()> {
        options.check().map_err(anyhow::Error::msg)?;
        let bytes = std::fs::read(self.path(id)?).context("no such profile")?;
        let mut stored: Stored = serde_json::from_slice(&bytes)?;
        suits(Profile::parse(&stored.config)?.0, &options)?;
        stored.options = options.clone();
        write_atomic(&self.path(id)?, &serde_json::to_vec(&stored)?, 0o600)?;
        let (now, _) = self.load(id)?;
        if let Some(info) = self.known.iter_mut().find(|p| p.id == id) {
            *info = now;
        }
        Ok(())
    }

    /// Profiles sorted by name.
    pub fn list(&self) -> Vec<ProfileInfo> {
        self.known.clone()
    }

    pub fn info(&self, id: &str) -> Option<&ProfileInfo> {
        self.known.iter().find(|p| p.id == id)
    }

    pub fn import(&mut self, name: &str, config: &str) -> Result<(ProfileInfo, Vec<String>)> {
        let name = clean_name(name)?;
        let name = name.as_str();
        let (profile, warnings) = Profile::parse(config)?;
        if self.known.iter().any(|p| p.name == name) {
            bail!("a profile named \"{name}\" already exists");
        }
        if self.known.len() >= MAX_PROFILES {
            bail!("too many profiles");
        }
        let id = random_id()?;
        let stored = Stored { name: name.to_owned(), config: profile.render(), options: ProfileOptions::default() };
        write_atomic(&self.path(&id)?, &serde_json::to_vec(&stored)?, 0o600)?;
        let info = info(&id, name, &profile);
        self.known.push(info.clone());
        self.sort();
        let warnings = warnings.iter().map(|w| printable(w)).collect();
        Ok((info, warnings))
    }

    /// Put another configuration in a profile's place: the id, the name and the
    /// settings stay. The settings have to suit the new one.
    pub fn replace(&mut self, id: &str, config: &str) -> Result<(ProfileInfo, Vec<String>)> {
        let path = self.path(id)?;
        let bytes = std::fs::read(&path).context("no such profile")?;
        let mut stored: Stored = serde_json::from_slice(&bytes)?;
        let (profile, warnings) = Profile::parse(config)?;
        stored.config = profile.render();
        suits(profile, &stored.options).context("the profile's settings do not fit the new file; remove them first")?;
        write_atomic(&path, &serde_json::to_vec(&stored)?, 0o600)?;
        let (info, _) = self.load(id)?;
        if let Some(known) = self.known.iter_mut().find(|p| p.id == id) {
            known.clone_from(&info);
        }
        let warnings = warnings.iter().map(|w| printable(w)).collect();
        Ok((info, warnings))
    }

    /// Change the name, and nothing else.
    pub fn rename(&mut self, id: &str, name: &str) -> Result<()> {
        let name = clean_name(name)?;
        if self.known.iter().any(|p| p.name == name && p.id != id) {
            bail!("a profile named \"{name}\" already exists");
        }
        let path = self.path(id)?;
        let bytes = std::fs::read(&path).context("no such profile")?;
        let mut stored: Stored = serde_json::from_slice(&bytes)?;
        stored.name = name.clone();
        write_atomic(&path, &serde_json::to_vec(&stored)?, 0o600)?;
        if let Some(info) = self.known.iter_mut().find(|p| p.id == id) {
            info.name = name;
        }
        self.sort();
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<()> {
        std::fs::remove_file(self.path(id)?).context("no such profile")?;
        self.known.retain(|p| p.id != id);
        Ok(())
    }
}

fn sign_in_to(profile: &OpenVpnProfile) -> SignInTo {
    /// More than anybody reads; the fingerprint covers all of them.
    const SHOWN: usize = 20;
    let (servers, text) = profile.sign_in_destination();
    let mut shown: Vec<String> = servers.iter().take(SHOWN).map(|s| printable(s)).collect();
    if servers.len() > SHOWN {
        shown.push(format!("and {} more", servers.len() - SHOWN));
    }
    let fingerprint = Sha256::digest(text).iter().map(|b| format!("{b:02x}")).collect();
    SignInTo { servers: shown.join(", "), fingerprint }
}

fn sign_in_proxy(profile: &OpenVpnProfile) -> Option<Box<str>> {
    let (host, port) = profile.proxy().filter(|_| profile.proxy_needs_sign_in())?;
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    Some(format!("{host}:{port}").into())
}

/// The same with the user's settings, which may name another proxy.
fn with_options(profile: &Profile, options: &ProfileOptions) -> Option<Box<str>> {
    let Profile::OpenVpn(profile) = profile else { return None };
    let mut profile = profile.clone();
    // Settings that no longer fit are reported when connecting.
    let _ = profile.apply(options);
    sign_in_proxy(&profile)
}

/// Whether the settings can be applied to the profile.
fn suits(profile: Profile, options: &ProfileOptions) -> Result<()> {
    match profile {
        Profile::OpenVpn(mut profile) => profile.apply(options)?,
        Profile::WireGuard(_) if options.needs_openvpn() => {
            bail!("a WireGuard profile has no protocol, server choice, TLS or proxy to set")
        }
        Profile::WireGuard(_) => {}
    }
    Ok(())
}

/// The name as it is stored and shown.
fn clean_name(name: &str) -> Result<String> {
    let name: String = printable(name).chars().take(100).collect();
    let name = name.trim();
    if name.is_empty() {
        bail!("the profile needs a name");
    }
    Ok(name.to_owned())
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
    fn a_replaced_profile_keeps_its_id_name_and_settings() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path().join("profiles")).unwrap();
        let old = "client\ndev tun\nproto tcp\nremote old.example.com 443\nauth-user-pass\n<ca>\n\
                   -----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n";
        let (first, _) = store.import("work", old).unwrap();
        let options = ProfileOptions { mtu: Some(1400), tls13: true, ..Default::default() };
        store.set_options(&first.id, options.clone()).unwrap();

        let new = old.replace("old.example.com", "new.example.com");
        let (replaced, _) = store.replace(&first.id, &new).unwrap();
        assert_eq!((replaced.id.as_str(), replaced.name.as_str()), (first.id.as_str(), "work"));
        assert_eq!((replaced.server.as_str(), &replaced.options), ("new.example.com:443", &options));
        assert_eq!(store.list(), std::slice::from_ref(&replaced));
        assert_eq!(Store::open(dir.path().join("profiles")).unwrap().list(), [replaced]);

        // A file that is no profile, or that the settings do not fit, changes nothing.
        assert!(store.replace(&first.id, "nonsense").is_err());
        // Keys of all ones and all twos: 32 bytes each.
        let (one, two) = (format!("{}E=", "AQEB".repeat(10) + "AQ"), format!("{}I=", "AgIC".repeat(10) + "Ag"));
        let wireguard = &format!(
            "[Interface]\nPrivateKey = {one}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {two}\n\
             AllowedIPs = 10.0.0.0/24\nEndpoint = vpn.example.com:51820\n"
        );
        assert!(store.replace(&first.id, wireguard).is_err(), "TLS 1.3 means nothing there");
        assert_eq!(store.load(&first.id).unwrap().0.server, "new.example.com:443");
        store.set_options(&first.id, ProfileOptions::default()).unwrap();
        let (now, _) = store.replace(&first.id, wireguard).unwrap();
        let expected = WireGuardConfig::parse(wireguard).unwrap().0.public_key();
        assert_eq!(now.public_key.as_deref(), Some(expected.as_str()));
        assert!(store.replace("0123456789abcdef", new.as_str()).is_err());
    }

    #[test]
    fn says_which_proxy_needs_a_sign_in() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path().join("profiles")).unwrap();
        let (info, _) = store.import("work", "client\ndev tun\nproto tcp\nremote a.example 443\n").unwrap();
        let mut asks = |options: ProfileOptions| {
            store.set_options(&info.id, options).unwrap();
            store.info(&info.id).unwrap().sign_in_proxy.clone()
        };
        let proxy = Some("proxy.example:3128".to_owned());
        assert_eq!(asks(ProfileOptions { proxy: proxy.clone(), ..Default::default() }), None);
        let options = ProfileOptions { proxy, proxy_sign_in: true, ..Default::default() };
        assert_eq!(asks(options).as_deref(), Some("proxy.example:3128"));
    }

    #[test]
    fn settings_are_kept_with_the_profile() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path().join("profiles")).unwrap();
        let (p, _) = store.import("a", "client\nremote h\n").unwrap();
        let options = ProfileOptions { mtu: Some(1400), tls13: true, ..Default::default() };
        store.set_options(&p.id, options.clone()).unwrap();
        store.rename(&p.id, "b").unwrap();
        assert_eq!(store.load(&p.id).unwrap().0.options, options);
        assert_eq!(Store::open(dir.path().join("profiles")).unwrap().list()[0].options, options);
        let unsuited = ProfileOptions { proxy: Some("p:1".into()), ..Default::default() };
        assert!(store.set_options(&p.id, unsuited.clone()).is_err(), "a UDP profile cannot use a proxy");
        let key = "C".repeat(42) + "A=";
        let wg = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = h:1\n"
        );
        let (w, _) = store.import("w", &wg).unwrap();
        assert!(store.set_options(&w.id, options).is_err());
        assert!(store.set_options(&w.id, ProfileOptions { mtu: Some(1400), ..Default::default() }).is_ok());
        assert!(store.set_options("0123456789abcdef", ProfileOptions::default()).is_err());
    }

    #[test]
    fn import_list_remove() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path().join("profiles")).unwrap();
        let (b, warnings) = store.import("b\n", "client\nremote h 443 tcp-client\nup /x\nauth-user-pass\n").unwrap();
        store.import("A", "client\nremote h\n").unwrap();
        assert_eq!(warnings, ["ignored: up"]);
        assert_eq!((b.name.as_str(), b.server.as_str(), b.transport.as_str()), ("b", "h:443", "TCP"));
        assert!(b.needs_credentials);
        assert!(b.weaknesses[0].contains("server"), "{:?}", b.weaknesses);
        assert_eq!(b.static_challenge, None);
        let code = "client\nremote h\nauth-user-pass\nstatic-challenge \"Code\u{202e}?\" 1\n";
        let (c, _) = store.import("c", code).unwrap();
        assert_eq!(c.static_challenge, Some(Challenge { text: "Code?".into(), echo: true }));
        // Without a username and password it is never used.
        let (d, _) = store.import("d", "client\nremote h\nstatic-challenge Code 1\n").unwrap();
        assert_eq!(d.static_challenge, None);
        store.remove(&c.id).unwrap();
        store.remove(&d.id).unwrap();
        assert_eq!(store.list().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["A", "b"]);
        assert!(store.import("A", "client\nremote h\n").is_err());
        for bad in ["../../etc/passwd", "", "0123456789abcdef", "0123456789abcde/"] {
            assert!(store.load(bad).is_err() && store.remove(bad).is_err(), "{bad}");
        }
        let a = store.list()[0].id.clone();
        assert!(store.rename(&a, "b").is_err(), "taken");
        assert!(store.rename(&a, " \u{200b}").is_err(), "empty");
        assert!(store.rename("0123456789abcdef", "x").is_err());
        store.rename(&a, "A").unwrap(); // its own name
        store.rename(&a, " zed\u{202e} ").unwrap();
        assert_eq!(store.list().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["b", "zed"]);
        assert_eq!(store.load(&a).unwrap().0.name, "zed");
        store.remove(&b.id).unwrap();
        assert_eq!(store.list().len(), 1);
        assert_eq!(Store::open(dir.path().join("profiles")).unwrap().list(), store.list());
    }
}
