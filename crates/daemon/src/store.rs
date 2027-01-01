//! Imported profiles on disk, one JSON file each, readable by root only.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use vpnsuite_backend_wireguard::Config as WireGuardConfig;
use vpnsuite_core_net::write_atomic;
use vpnsuite_protocol::profile::{MAX_PROFILE_BYTES, Profile as OpenVpnProfile};
use vpnsuite_protocol::{Challenge, ProfileInfo, ProfileKind, ProfileOptions, Security, SignInTo, printable};

const MAX_PROFILES: usize = 200;

/// The format of the files that this version writes. Raise it with every change
/// to what is stored, new settings included: an older version must not use a
/// profile while ignoring a part of it. Add a fixture of the old format to
/// `testdata`. Version 0 is the format from before it had a version.
const FORMAT: u32 = 2;
const NEWER: &str = "made by a newer version of VPN Suite; update the program";
const DAMAGED: &str = "the file is damaged";

#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    version: u32,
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
                unreadable: None,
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
            unreadable: None,
            options: ProfileOptions::default(),
        },
    }
}

impl Store {
    pub fn open(dir: PathBuf) -> Result<Self> {
        crate::platform::make_private(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let mut store = Self { dir, known: Vec::new() };
        for file in std::fs::read_dir(&store.dir)?.flatten() {
            let path = file.path();
            let id = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
            // Anything else is not a profile, such as what a crash left behind.
            if store.path(id).is_ok_and(|profile| profile == path) {
                let info = match store.load(id) {
                    Ok((info, _)) => info,
                    Err(e) => {
                        eprintln!("cannot use profile {id}: {e:#}");
                        store.unreadable(id, &format!("{e:#}"))
                    }
                };
                store.known.push(info);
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

    /// The file of a profile, if this version understands it.
    fn read(&self, id: &str) -> Result<Stored> {
        let bytes = std::fs::read(self.path(id)?).context("no such profile")?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).ok().context(DAMAGED)?;
        let version = value.get("version").map_or(Some(0), serde_json::Value::as_u64).context(DAMAGED)?;
        if version > u64::from(FORMAT) {
            bail!(NEWER);
        }
        // The parser's words could quote what is in the file.
        serde_json::from_value(value).ok().context(DAMAGED)
    }

    /// Write a profile in the format of this version.
    fn write(&self, id: &str, mut stored: Stored) -> Result<()> {
        stored.version = FORMAT;
        write_atomic(&self.path(id)?, &serde_json::to_vec(&stored)?, 0o600)?;
        Ok(())
    }

    /// What is listed for a profile that cannot be used.
    fn unreadable(&self, id: &str, why: &str) -> ProfileInfo {
        let bytes = self.path(id).ok().and_then(|path| std::fs::read(path).ok()).unwrap_or_default();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        let name = value["name"].as_str().and_then(|name| clean_name(name).ok());
        ProfileInfo {
            id: id.to_owned(),
            name: name.unwrap_or_else(|| format!("Unreadable profile {id}")),
            kind: ProfileKind::default(),
            server: String::new(),
            transport: String::new(),
            needs_credentials: false,
            needs_key_passphrase: false,
            static_challenge: None,
            weaknesses: Vec::new(),
            options: ProfileOptions::default(),
            public_key: None,
            sign_in_proxy: None,
            sign_in_to: None,
            unreadable: Some(printable(why).into()),
        }
    }

    pub fn load(&self, id: &str) -> Result<(ProfileInfo, Profile)> {
        let stored = self.read(id)?;
        let (profile, _) = Profile::parse(&stored.config).context("its configuration cannot be used")?;
        let mut info = info(id, &stored.name, &profile);
        info.options = stored.options;
        if let Some(used) = with_options(&profile, &info.options) {
            info.sign_in_proxy = sign_in_proxy(&used);
            info.weaknesses = used.weaknesses();
        }
        Ok((info, profile))
    }

    /// Store the user's settings for a profile, if they suit it. It is for the
    /// caller to apply them.
    pub fn set_options(&mut self, id: &str, options: ProfileOptions) -> Result<()> {
        options.check().map_err(anyhow::Error::msg)?;
        let mut stored = self.read(id)?;
        suits(Profile::parse(&stored.config)?.0, &options)?;
        stored.options = options.clone();
        self.write(id, stored)?;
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
        let (config, options) = (profile.render(), ProfileOptions::default());
        let warnings = said(&warnings, &profile, options.security);
        self.write(&id, Stored { version: FORMAT, name: name.to_owned(), config, options })?;
        let info = info(&id, name, &profile);
        self.known.push(info.clone());
        self.sort();
        Ok((info, warnings))
    }

    /// Put another configuration in a profile's place: the id, the name and the
    /// settings stay. The settings have to suit the new one.
    pub fn replace(&mut self, id: &str, config: &str) -> Result<(ProfileInfo, Vec<String>)> {
        let mut stored = self.read(id)?;
        let (profile, warnings) = Profile::parse(config)?;
        stored.config = profile.render();
        let warnings = said(&warnings, &profile, stored.options.security);
        suits(profile, &stored.options).context("the profile's settings do not fit the new file; remove them first")?;
        self.write(id, stored)?;
        let (info, _) = self.load(id)?;
        if let Some(known) = self.known.iter_mut().find(|p| p.id == id) {
            known.clone_from(&info);
        }
        Ok((info, warnings))
    }

    /// Change the name, and nothing else.
    pub fn rename(&mut self, id: &str, name: &str) -> Result<()> {
        let name = clean_name(name)?;
        if self.known.iter().any(|p| p.name == name && p.id != id) {
            bail!("a profile named \"{name}\" already exists");
        }
        let mut stored = self.read(id)?;
        stored.name = name.clone();
        self.write(id, stored)?;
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

/// An OpenVPN profile with the user's settings, which may name another proxy or
/// ask for more protection.
fn with_options(profile: &Profile, options: &ProfileOptions) -> Option<OpenVpnProfile> {
    let Profile::OpenVpn(profile) = profile else { return None };
    let mut profile = profile.clone();
    // Settings that no longer fit are reported when connecting.
    let _ = profile.apply(options);
    Some(profile)
}

/// What to say about a profile that is about to be saved with this setting.
fn said(warnings: &[String], profile: &Profile, security: Security) -> Vec<String> {
    let refused = match profile {
        Profile::OpenVpn(openvpn) => openvpn.check_security(security).err(),
        Profile::WireGuard(_) => None,
    };
    warnings.iter().map(|w| printable(w)).chain(refused.map(|e| e.0)).collect()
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

    /// What versions before this one wrote.
    const FORMAT_0: &str = include_str!("../testdata/format-0/profile.json");
    const FORMAT_1: &str = include_str!("../testdata/format-1/profile.json");
    const FORMAT_2: &str = include_str!("../testdata/format-2/profile.json");
    const ID: &str = "0123456789abcdef";

    /// The directory is made by the store itself: on Windows it refuses one that
    /// an ordinary user created.
    fn store_with(files: &[(&str, &str)]) -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let profiles = dir.path().join("profiles");
        Store::open(profiles.clone()).unwrap();
        for (id, content) in files {
            std::fs::write(profiles.join(format!("{id}.json")), content).unwrap();
        }
        let store = Store::open(profiles).unwrap();
        (dir, store)
    }

    #[test]
    fn stored_profiles_of_every_format_are_read_and_upgraded() {
        for (format, text) in [FORMAT_0, FORMAT_1, FORMAT_2].into_iter().enumerate() {
            let (dir, mut store) = store_with(&[(ID, text)]);
            let (info, _) = store.load(ID).unwrap();
            assert_eq!((info.name.as_str(), info.server.as_str()), ("work", "vpn.example.com:443"), "{format}");
            assert_eq!((info.options.mtu, info.options.tls13, info.unreadable), (Some(1400), true, None));
            store.rename(ID, "home").unwrap();
            let written = std::fs::read_to_string(dir.path().join("profiles").join(format!("{ID}.json"))).unwrap();
            let written: serde_json::Value = serde_json::from_str(&written).unwrap();
            let before: serde_json::Value = serde_json::from_str(text).unwrap();
            assert_eq!((&written["version"], &written["name"]), (&FORMAT.into(), &"home".into()));
            assert_eq!((&written["config"], &written["options"]), (&before["config"], &before["options"]));
        }
    }

    #[test]
    fn a_profile_can_still_be_read_after_a_downgrade() {
        /// As before the files had a version.
        #[derive(Deserialize)]
        struct Before {
            name: String,
            config: String,
            #[serde(default)]
            options: ProfileOptions,
        }
        let (dir, mut store) = store_with(&[]);
        let (p, _) = store.import("a", "client\nremote h\n").unwrap();
        let written = std::fs::read(dir.path().join("profiles").join(format!("{}.json", p.id))).unwrap();
        let before: Before = serde_json::from_slice(&written).unwrap();
        assert_eq!((before.name.as_str(), before.options), ("a", ProfileOptions::default()));
        assert!(OpenVpnProfile::parse(&before.config).is_ok());
    }

    #[test]
    fn what_cannot_be_read_is_listed_and_left_alone() {
        let newer = FORMAT_2.replace(r#""version":2"#, r#""version":3,"new":true"#);
        assert_ne!(newer, FORMAT_2);
        let unparsable = r#"{"version":1,"name":"broken","config":"nonsense"}"#;
        let files = [
            ("1111111111111111", newer.as_str()),
            ("2222222222222222", "{\"name\":\"half"),
            ("3333333333333333", unparsable),
        ];
        let (dir, mut store) = store_with(&files);
        let on_disk =
            |id: &str| std::fs::read_to_string(dir.path().join("profiles").join(format!("{id}.json"))).unwrap();
        let list = store.list();
        let seen: Vec<(&str, &str)> =
            list.iter().map(|p| (p.name.as_str(), p.unreadable.as_deref().unwrap())).collect();
        assert_eq!(seen[0].0, "broken");
        assert!(seen[0].1.starts_with("its configuration cannot be used"), "{seen:?}");
        assert_eq!(seen[1], ("Unreadable profile 2222222222222222", DAMAGED));
        assert_eq!(seen[2], ("work", NEWER));
        for (id, content) in &files[..2] {
            assert!(store.load(id).is_err());
            assert!(store.rename(id, "x").is_err() && store.set_options(id, ProfileOptions::default()).is_err());
            assert!(store.replace(id, "client\nremote h\n").is_err());
            assert_eq!(&on_disk(id), content, "{id}");
        }
        assert!(store.import("work", "client\nremote h\n").is_err(), "the name is taken");
        // A new file repairs a configuration that is no longer accepted.
        store.replace("3333333333333333", "client\nremote h\n").unwrap();
        assert_eq!(store.info("3333333333333333").unwrap().unreadable, None);
        // Only the user removes a profile.
        for (id, _) in files {
            store.remove(id).unwrap();
        }
        assert!(store.list().is_empty());
    }

    #[test]
    fn other_files_are_not_profiles() {
        let (_dir, store) = store_with(&[("notes", "{}"), ("0123456789abcde", "{}")]);
        assert!(store.list().is_empty());
    }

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
