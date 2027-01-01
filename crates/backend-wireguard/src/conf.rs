//! WireGuard `.conf` files.
//!
//! Like OpenVPN profiles they are hostile input: `wg-quick` runs `PostUp` and
//! friends as root. This parser knows a fixed set of settings, never runs
//! anything, and stores only what it understood.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ipnet::IpNet;
use std::collections::BTreeSet;
use std::fmt::{self, Write};
use std::net::IpAddr;
use vpnsuite_core_net::{DnsConfig, TunnelConfig};
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAX_PEERS: usize = 64;
const MAX_ALLOWED_IPS: usize = 1000;
/// What `wg-quick` uses on an ordinary network: 1500 less WireGuard's overhead.
const DEFAULT_MTU: u32 = 1420;

/// Accepted and dropped with a warning. The first four are shell commands.
const IGNORED: &[&str] = &["preup", "postup", "predown", "postdown", "saveconfig", "table", "fwmark"];

/// A secret key. Wiped on drop and never printed.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(pub(crate) [u8; 32]);

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<secret>")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub public_key: [u8; 32],
    pub preshared_key: Option<SecretKey>,
    pub endpoint: Option<Endpoint>,
    pub allowed_ips: Vec<IpNet>,
    pub keepalive: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub private_key: SecretKey,
    pub addresses: Vec<IpNet>,
    pub dns: Vec<IpAddr>,
    pub search: Vec<String>,
    pub mtu: Option<u32>,
    pub listen_port: Option<u16>,
    pub peers: Vec<Peer>,
}

type Result<T> = std::result::Result<T, String>;

/// Error texts name the setting, never its value: it could be a key.
fn key(name: &str, value: &str) -> Result<[u8; 32]> {
    let invalid = || format!("{name} is not a WireGuard key");
    let mut bytes = BASE64.decode(value).map_err(|_| invalid())?;
    let key = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| invalid());
    bytes.zeroize();
    key.and_then(|k| if k == [0; 32] { Err(invalid()) } else { Ok(k) })
}

fn network(name: &str, value: &str) -> Result<IpNet> {
    let parsed = value.parse::<IpNet>().ok().or_else(|| value.parse::<IpAddr>().ok().map(IpNet::from));
    parsed.ok_or_else(|| format!("{name}: \"{value}\" is not an address"))
}

fn is_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

fn endpoint(value: &str) -> Result<Endpoint> {
    let invalid = || format!("Endpoint: \"{value}\" is not host:port");
    let (host, port) = value.rsplit_once(':').ok_or_else(invalid)?;
    let port = port.parse().ok().filter(|p| *p != 0).ok_or_else(invalid)?;
    let host = match host.strip_prefix('[') {
        Some(v6) => {
            let v6 = v6.strip_suffix(']').ok_or_else(invalid)?;
            v6.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?.to_string()
        }
        None if is_host_name(host) => host.to_owned(),
        None => return Err(invalid()),
    };
    Ok(Endpoint { host, port })
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|v| !v.is_empty())
}

#[derive(Default)]
struct Interface {
    private_key: Option<SecretKey>,
    addresses: Vec<IpNet>,
    dns: Vec<IpAddr>,
    search: Vec<String>,
    mtu: Option<u32>,
    listen_port: Option<u16>,
}

#[derive(Default)]
struct PartialPeer {
    public_key: Option<[u8; 32]>,
    preshared_key: Option<SecretKey>,
    endpoint: Option<Endpoint>,
    allowed_ips: Vec<IpNet>,
    keepalive: Option<u16>,
}

enum Section {
    None,
    Interface,
    Peer,
}

impl Config {
    /// The second value lists settings that were left out.
    pub fn parse(text: &str) -> Result<(Self, Vec<String>)> {
        let mut interface = Interface::default();
        let mut peers: Vec<PartialPeer> = Vec::new();
        let mut dropped = BTreeSet::new();
        let mut section = Section::None;

        for (index, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let at = |e: String| format!("line {}: {e}", index + 1);
            if line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = match name.trim().to_ascii_lowercase().as_str() {
                    "interface" => Section::Interface,
                    "peer" if peers.len() == MAX_PEERS => return Err("too many peers".into()),
                    "peer" => {
                        peers.push(PartialPeer::default());
                        Section::Peer
                    }
                    _ => return Err(at("unknown section".into())),
                };
                continue;
            }
            let (name, value) = line.split_once('=').ok_or_else(|| at("expected \"Name = Value\"".into()))?;
            let (name, value) = (name.trim(), value.trim());
            let lower = name.to_ascii_lowercase();
            if IGNORED.contains(&lower.as_str()) {
                dropped.insert(format!("ignored: {name}"));
                continue;
            }
            match (&section, peers.last_mut()) {
                (Section::Interface, _) => interface.set(&lower, value).map_err(at)?,
                (Section::Peer, Some(peer)) => peer.set(&lower, value).map_err(at)?,
                _ => return Err(at("setting outside of a section".into())),
            }
        }

        if interface.addresses.is_empty() {
            return Err("[Interface] has no Address".into());
        }
        let peers = peers.into_iter().map(PartialPeer::finish).collect::<Result<Vec<_>>>()?;
        if !peers.iter().any(|p| p.endpoint.is_some()) {
            return Err("no [Peer] has an Endpoint to connect to".into());
        }
        if peers.iter().map(|p| p.public_key).collect::<BTreeSet<_>>().len() != peers.len() {
            return Err("two peers have the same PublicKey".into());
        }
        if peers.iter().map(|p| p.allowed_ips.len()).sum::<usize>() > MAX_ALLOWED_IPS {
            return Err("too many AllowedIPs".into());
        }
        let config = Self {
            private_key: interface.private_key.ok_or("[Interface] has no PrivateKey")?,
            addresses: interface.addresses,
            dns: interface.dns,
            search: interface.search,
            mtu: interface.mtu,
            listen_port: interface.listen_port,
            peers,
        };
        Ok((config, dropped.into_iter().collect()))
    }

    /// The public key that belongs to the private one: what the server's owner
    /// needs to let this computer in.
    pub fn public_key(&self) -> String {
        BASE64.encode(x25519_dalek::x25519(self.private_key.0, x25519_dalek::X25519_BASEPOINT_BYTES))
    }

    /// The configuration as text, private key included. For storage only.
    pub fn render(&self) -> String {
        fn join<T: ToString>(items: &[T]) -> String {
            items.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        }
        // The only place that writes keys out: the text goes to a file that only root can read.
        // nosemgrep: secrets-are-not-printed
        let mut out = format!("[Interface]\nPrivateKey = {}\n", BASE64.encode(self.private_key.0));
        let _ = writeln!(out, "Address = {}", join(&self.addresses));
        let dns: Vec<String> = self.dns.iter().map(ToString::to_string).chain(self.search.iter().cloned()).collect();
        if !dns.is_empty() {
            let _ = writeln!(out, "DNS = {}", dns.join(", "));
        }
        if let Some(mtu) = self.mtu {
            let _ = writeln!(out, "MTU = {mtu}");
        }
        if let Some(port) = self.listen_port {
            let _ = writeln!(out, "ListenPort = {port}");
        }
        for peer in &self.peers {
            let _ = writeln!(out, "\n[Peer]\nPublicKey = {}", BASE64.encode(peer.public_key));
            if let Some(key) = &peer.preshared_key {
                // nosemgrep: secrets-are-not-printed
                let _ = writeln!(out, "PresharedKey = {}", BASE64.encode(key.0));
            }
            if !peer.allowed_ips.is_empty() {
                let _ = writeln!(out, "AllowedIPs = {}", join(&peer.allowed_ips));
            }
            if let Some(endpoint) = &peer.endpoint {
                let _ = writeln!(out, "Endpoint = {endpoint}");
            }
            if let Some(secs) = peer.keepalive {
                let _ = writeln!(out, "PersistentKeepalive = {secs}");
            }
        }
        out
    }

    /// The server shown to the user.
    pub fn first_endpoint(&self) -> Option<&Endpoint> {
        self.peers.iter().find_map(|p| p.endpoint.as_ref())
    }

    /// What the system must change. `AllowedIPs` doubles as the route list.
    pub fn tunnel(&self, dev: &str) -> TunnelConfig {
        let mut routes: Vec<IpNet> = self.peers.iter().flat_map(|p| &p.allowed_ips).map(IpNet::trunc).collect();
        routes.sort();
        routes.dedup();
        // Some files spell "everything" as two halves. It must still count as a
        // full tunnel, or IPv6 would be left open.
        let mut take_default = |v6: bool| {
            let halves = if v6 { ["::/1", "8000::/1"] } else { ["0.0.0.0/1", "128.0.0.0/1"] };
            let halves = halves.map(|n| n.parse::<IpNet>().expect("constant"));
            let is_default = |r: &IpNet| r.prefix_len() == 0 && r.addr().is_ipv6() == v6;
            let full = routes.iter().any(is_default) || halves.iter().all(|h| routes.contains(h));
            if full {
                routes.retain(|r| !is_default(r) && !halves.contains(r));
            }
            full
        };
        let (full_ipv4, full_ipv6) = (take_default(false), take_default(true));
        TunnelConfig {
            dev: dev.to_owned(),
            addresses: self.addresses.clone(),
            gateways: vec![],
            mtu: Some(self.mtu.unwrap_or(DEFAULT_MTU)),
            routes,
            excluded: vec![],
            full_ipv4,
            full_ipv6,
            dns: DnsConfig { servers: self.dns.clone(), search: self.search.clone(), split_domains: vec![] },
        }
    }
}

impl Interface {
    fn set(&mut self, name: &str, value: &str) -> Result<()> {
        match name {
            "privatekey" => self.private_key = Some(SecretKey(key("PrivateKey", value)?)),
            "address" => {
                for address in list(value) {
                    self.addresses.push(network("Address", address)?);
                }
            }
            "dns" => {
                for entry in list(value) {
                    match entry.parse() {
                        Ok(ip) => self.dns.push(ip),
                        Err(_) if is_host_name(entry) => self.search.push(entry.to_owned()),
                        Err(_) => return Err(format!("DNS: \"{entry}\" is neither an address nor a domain")),
                    }
                }
            }
            "mtu" => {
                let mtu = value.parse().ok().filter(|m| (576..=65535).contains(m));
                self.mtu = Some(mtu.ok_or("MTU must be between 576 and 65535")?);
            }
            "listenport" => self.listen_port = Some(value.parse().map_err(|_| "ListenPort is not a port")?),
            _ => return Err(format!("unknown setting \"{name}\" in [Interface]")),
        }
        Ok(())
    }
}

impl PartialPeer {
    fn set(&mut self, name: &str, value: &str) -> Result<()> {
        match name {
            "publickey" => self.public_key = Some(key("PublicKey", value)?),
            "presharedkey" => self.preshared_key = Some(SecretKey(key("PresharedKey", value)?)),
            "endpoint" => self.endpoint = Some(endpoint(value)?),
            "allowedips" => {
                for entry in list(value) {
                    self.allowed_ips.push(network("AllowedIPs", entry)?);
                }
            }
            "persistentkeepalive" => {
                let secs = match value.to_ascii_lowercase().as_str() {
                    "off" => 0,
                    secs => secs.parse().map_err(|_| "PersistentKeepalive must be 0 to 65535 seconds")?,
                };
                self.keepalive = Some(secs).filter(|s| *s != 0); // 0 is "off"
            }
            _ => return Err(format!("unknown setting \"{name}\" in [Peer]")),
        }
        Ok(())
    }

    fn finish(self) -> Result<Peer> {
        Ok(Peer {
            public_key: self.public_key.ok_or("a [Peer] has no PublicKey")?,
            preshared_key: self.preshared_key,
            endpoint: self.endpoint,
            allowed_ips: self.allowed_ips,
            keepalive: self.keepalive,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(byte: u8) -> String {
        BASE64.encode([byte; 32])
    }

    #[test]
    fn the_public_key_belongs_to_the_private_one() {
        // The key pair of Alice in RFC 7748, section 6.1.
        let private = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c,
            0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let public = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf,
            0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let text = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {}\n\
             AllowedIPs = 10.0.0.0/24\nEndpoint = vpn.example.com:51820\n",
            BASE64.encode(private),
            b64(2)
        );
        let (config, _) = Config::parse(&text).unwrap();
        assert_eq!(config.public_key(), BASE64.encode(public));
    }

    fn sample() -> String {
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.8.4.2/24, fd08:4::2/64 # mine\nDNS = 10.8.0.1, corp.example\n\
             MTU = 1380\n\n[Peer]\npublickey={}\nPresharedKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\n\
             Endpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n",
            b64(1),
            b64(2),
            b64(3)
        )
    }

    // Found by fuzzing: "000" was kept as an interval, which was then read as "off".
    #[test]
    fn every_way_to_write_no_keepalive_is_the_same() {
        for off in ["off", "0", "000", "+0"] {
            let (c, _) = Config::parse(&sample().replace("Keepalive = 25", &format!("Keepalive = {off}"))).unwrap();
            assert_eq!(c.peers[0].keepalive, None, "{off}");
            assert_eq!(Config::parse(&c.render()).unwrap().0, c);
        }
    }

    #[test]
    fn parses_and_round_trips() {
        let (c, warnings) = Config::parse(&sample()).unwrap();
        assert!(warnings.is_empty());
        assert_eq!((c.addresses.len(), c.mtu, c.peers[0].keepalive), (2, Some(1380), Some(25)));
        assert_eq!(c.search, ["corp.example"]);
        assert_eq!(Config::parse(&c.render()).unwrap().0, c);
        let t = c.tunnel("wg");
        assert!(t.full_ipv4 && t.full_ipv6 && t.routes.is_empty());
    }

    #[test]
    fn hooks_are_never_kept() {
        let text =
            sample().replace("MTU = 1380", "PostUp = touch /tmp/x\nPreDown=rm -rf /\nTable = off\nSaveConfig=true");
        let (c, warnings) = Config::parse(&text).unwrap();
        assert_eq!(warnings, ["ignored: PostUp", "ignored: PreDown", "ignored: SaveConfig", "ignored: Table"]);
        assert!(!c.render().contains("/tmp/x") && !c.render().contains("rm"));
    }

    #[test]
    fn keys_do_not_show_up_in_debug_output_or_errors() {
        let debug = format!("{:?}", Config::parse(&sample()).unwrap().0);
        assert!(debug.contains("<secret>") && !debug.contains("1, 1, 1") && !debug.contains("3, 3, 3"));
        for name in ["PrivateKey", "PresharedKey"] {
            let secret = format!("{}x", b64(9));
            let good = if name == "PrivateKey" { b64(1) } else { b64(3) };
            let e = Config::parse(&sample().replace(&format!("{name} = {good}"), &format!("{name} = {secret}")))
                .unwrap_err();
            assert!(e.contains(name) && !e.contains(&secret), "{e}");
        }
    }

    #[test]
    fn rejects_what_cannot_work() {
        let without = |s: &str| sample().lines().filter(|l| !l.starts_with(s)).collect::<Vec<_>>().join("\n");
        for (text, want) in [
            (without("PrivateKey"), "PrivateKey"),
            (without("Address"), "Address"),
            (without("publickey"), "PublicKey"),
            (without("Endpoint"), "Endpoint"),
            (sample().replace("51820", "0"), "host:port"),
            (sample().replace("vpn.example.com", "a b"), "host:port"),
            (sample().replace("vpn.example.com", "-oProxy"), "host:port"),
            (sample().replace("0.0.0.0/0", "0.0.0.0/33"), "AllowedIPs"),
            (sample().replace("1380", "5"), "MTU"),
            (sample().replace("corp.example", "x\\ny z"), "DNS"),
            (sample().replace(&b64(1), &b64(0)), "PrivateKey"),
            (sample() + "\n[Other]\n", "section"),
            (sample() + &sample().split_once("[Peer]").map(|(_, p)| format!("[Peer]{p}")).unwrap(), "same PublicKey"),
        ] {
            let e = Config::parse(&text).unwrap_err();
            assert!(e.contains(want), "{e}");
        }
    }

    #[test]
    fn allowed_ips_become_routes() {
        let tunnel = |ips: &str| Config::parse(&sample().replace("0.0.0.0/0, ::/0", ips)).unwrap().0.tunnel("wg");
        let t = tunnel("0.0.0.0/1, 128.0.0.0/1, 10.0.0.5/8");
        assert!(t.full_ipv4 && t.blocks_ipv6());
        assert_eq!(t.routes, ["10.0.0.0/8".parse().unwrap()]);
        let t = tunnel("192.168.0.0/16");
        assert!(!t.full_ipv4 && !t.blocks_ipv6());
    }

    #[test]
    fn ipv6_endpoints() {
        let (c, _) = Config::parse(&sample().replace("vpn.example.com", "[2001:db8::1]")).unwrap();
        assert_eq!(c.first_endpoint().unwrap().to_string(), "[2001:db8::1]:51820");
    }
}
