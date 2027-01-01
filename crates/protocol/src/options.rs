//! What a user sets for one profile, on top of what the profile says.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// More name servers than a system asks anyway.
pub const MAX_DNS_SERVERS: usize = 4;
/// Below this, IPv6 does not work on the interface; above it, nothing carries it.
pub const MTU_RANGE: std::ops::RangeInclusive<u16> = 1280..=9000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Udp,
    Tcp,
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
        self.transport.is_some() || self.server.is_some() || self.tls13 || self.proxy.is_some() || self.proxy_sign_in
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
    }
}
