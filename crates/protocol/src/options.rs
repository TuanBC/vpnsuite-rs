//! What a user sets for one profile, on top of what the profile says.

pub use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// More name servers than a system asks anyway.
pub const MAX_DNS_SERVERS: usize = 4;
/// Networks of one list of [`ProfileOptions`].
pub const MAX_NETWORKS: usize = 64;
/// Below this, IPv6 does not work on the interface; above it, nothing carries it.
pub const MTU_RANGE: std::ops::RangeInclusive<u16> = 1280..=9000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Udp,
    Tcp,
}

/// How much an OpenVPN connection may ask of its protection. There is no level
/// below what a profile asks for itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    /// As the profile says, unless it turns off encryption, message
    /// authentication or the check of certificates' signatures: then no
    /// connection is made.
    #[default]
    Standard,
    /// TLS 1.2 or newer, strong certificates, AEAD data ciphers only, a server
    /// certificate marked for servers, and no password unencrypted to a proxy.
    Strict,
    /// Connect with what the profile asks for, however weak.
    AllowWeak,
}

impl Security {
    fn is_standard(&self) -> bool {
        *self == Self::Standard
    }
}

/// The default is to do what the profile and the server say.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProfileOptions {
    /// Name servers to use instead of the server's, reached through the tunnel.
    pub dns: Vec<IpAddr>,
    /// Of the tunnel interface.
    pub mtu: Option<u16>,
    /// OpenVPN: use this protocol for every server of the profile.
    pub transport: Option<Transport>,
    /// OpenVPN: of the profile's servers, only this one (`host` or `host:port`).
    pub server: Option<String>,
    /// OpenVPN: refuse TLS below 1.3.
    pub tls13: bool,
    /// OpenVPN: offer a sign-in page of the server that is not https.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub http_sign_in: bool,
    /// OpenVPN: see [`Security`].
    #[serde(skip_serializing_if = "Security::is_standard")]
    pub security: Security,
    /// OpenVPN over TCP: go through this HTTP proxy (`host:port`), without
    /// signing in to it.
    pub proxy: Option<String>,
    /// The HTTP proxy asks for a user name and password, though the profile does
    /// not say so. They are given when connecting, not kept here.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub proxy_sign_in: bool,
    /// Do not give up a first connection after a while.
    pub keep_trying: bool,
    /// Refuse the local network while connected. Addresses (DHCP) and IPv6
    /// neighbor discovery keep working. By default it stays reachable.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub block_local_network: bool,
    /// Networks that stay outside the VPN, unprotected, whatever the server
    /// routes. The VPN's own name servers stay inside.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outside_vpn: Vec<IpNet>,
    /// If any: only these networks go through the VPN, with its name servers
    /// and its own subnet. Everything else stays outside, unprotected.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only_inside: Vec<IpNet>,
}

/// A network as `address/length`, or a single address.
pub fn parse_network(text: &str) -> Option<IpNet> {
    let text = text.trim();
    text.parse::<IpNet>().ok().or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from)).map(|net| net.trunc())
}

/// Whether `net` may be listed: an ordinary network, of at least this length.
fn listable(net: &IpNet, shortest_v4: u8, shortest_v6: u8) -> bool {
    let address = net.network();
    let link_local = match address {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    let shortest = if address.is_ipv4() { shortest_v4 } else { shortest_v6 };
    net.prefix_len() >= shortest
        && !(address.is_loopback() || address.is_unspecified() || address.is_multicast() || link_local)
}

/// `host:port`, with an IPv6 address in brackets.
pub fn host_port(text: &str) -> Option<(&str, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    let port = port.parse().ok().filter(|p| *p != 0)?;
    let host = match host.strip_prefix('[') {
        Some(v6) => {
            let v6 = v6.strip_suffix(']')?;
            v6.parse::<std::net::Ipv6Addr>().ok()?;
            v6
        }
        None => {
            let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
            Some(host).filter(|h| h.chars().all(name) && !h.starts_with('-'))?
        }
    };
    (!host.is_empty() && host.len() <= 253).then_some((host, port))
}

impl ProfileOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Whether some setting only means something to OpenVPN.
    pub fn needs_openvpn(&self) -> bool {
        self.transport.is_some()
            || self.server.is_some()
            || self.tls13
            || self.http_sign_in
            || self.security != Security::Standard
            || self.proxy.is_some()
            || self.proxy_sign_in
    }

    /// What is wrong with the values themselves. Whether they suit a profile,
    /// only the profile can tell.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.dns.len() > MAX_DNS_SERVERS {
            return Err("at most four name servers");
        }
        let unusable = |ip: &IpAddr| ip.is_loopback() || ip.is_unspecified() || ip.is_multicast();
        if self.dns.iter().any(unusable) {
            return Err("a name server must be an address that the VPN can reach");
        }
        if self.mtu.is_some_and(|mtu| !MTU_RANGE.contains(&mtu)) {
            return Err("the MTU must be between 1280 and 9000");
        }
        if self
            .server
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > 260 || !s.chars().all(|c| c.is_ascii_graphic()))
        {
            return Err("this is not a server of a profile");
        }
        if self.proxy.as_ref().is_some_and(|p| host_port(p).is_none()) {
            return Err("give the proxy as host:port");
        }
        if !self.outside_vpn.is_empty() && !self.only_inside.is_empty() {
            return Err("list networks either to keep outside the VPN or as the only ones inside it, not both");
        }
        if self.outside_vpn.len() > MAX_NETWORKS || self.only_inside.len() > MAX_NETWORKS {
            return Err("at most 64 networks");
        }
        // Wider ones would leave little or nothing of the VPN.
        if !self.outside_vpn.iter().all(|net| listable(net, 8, 16)) {
            return Err(
                "a network outside the VPN is at least /8 (IPv6: /16), and not loopback, link-local or multicast",
            );
        }
        if !self.only_inside.iter().all(|net| listable(net, 3, 3)) {
            return Err("a network inside the VPN is at least /3, and not loopback, link-local or multicast");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_checked() {
        let bad = |options: ProfileOptions| assert!(options.check().is_err(), "{options:?}");
        bad(ProfileOptions { dns: vec!["127.0.0.1".parse().unwrap()], ..Default::default() });
        bad(ProfileOptions { dns: vec!["10.0.0.1".parse().unwrap(); 5], ..Default::default() });
        bad(ProfileOptions { mtu: Some(100), ..Default::default() });
        for proxy in ["proxy", "proxy:0", "a b:1", "-x:1", "[x]:1", ":1", "h:99999"] {
            bad(ProfileOptions { proxy: Some(proxy.into()), ..Default::default() });
        }
        assert_eq!(host_port("[fd00::1]:3128"), Some(("fd00::1", 3128)));
        assert_eq!(host_port("proxy.example:8080"), Some(("proxy.example", 8080)));
        assert!(ProfileOptions::default().check().is_ok() && ProfileOptions::default().is_default());

        let nets = |list: &[&str]| list.iter().map(|n| parse_network(n).unwrap()).collect::<Vec<_>>();
        let outside = |list: &[&str]| ProfileOptions { outside_vpn: nets(list), ..Default::default() };
        let only = |list: &[&str]| ProfileOptions { only_inside: nets(list), ..Default::default() };
        for net in ["0.0.0.0/0", "10.0.0.0/7", "::/0", "2000::/3", "127.0.0.1", "169.254.1.1", "224.0.0.1", "fe80::1"] {
            bad(outside(&[net]));
        }
        for net in ["0.0.0.0/0", "0.0.0.0/1", "::/0", "::1", "ff02::1"] {
            bad(only(&[net]));
        }
        assert!(outside(&["10.0.0.0/8", "203.0.113.7", "2001:db8::/32"]).check().is_ok());
        assert!(only(&["10.1.2.3/16", "2000::/3"]).check().is_ok());
        bad(ProfileOptions { only_inside: nets(&["10.0.0.0/8"]), ..outside(&["192.168.0.0/16"]) });
        bad(outside(&["10.0.0.1"; 65]));
        assert_eq!(parse_network(" 10.1.2.3/16 ").unwrap().to_string(), "10.1.0.0/16");
        assert_eq!(parse_network("2001:db8::1").unwrap().prefix_len(), 128);
        assert!(parse_network("example.com").is_none() && parse_network("10.0.0.0/33").is_none());
    }
}
