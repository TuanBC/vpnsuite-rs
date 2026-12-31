//! Turns `PUSH_REPLY` messages and the profile's own settings into a
//! [`TunnelConfig`].
//!
//! OpenVPN 2 applies these settings itself and offers no way to hand them over.
//! It runs with its hands tied instead (see `management.rs`), and this module
//! reads what the server sent. All of it is hostile input: anything that cannot
//! be understood is left out with a warning, and what the tunnel cannot work
//! without ends the session.

use crate::valid_domain;
use ipnet::{IpNet, Ipv4Net};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use vpnsuite_core_net::{DnsConfig, TunnelConfig};
use vpnsuite_protocol::profile::{Profile, tokenize};

/// Upper bound on the settings of one reply that matter here. The network
/// manager has a lower limit for routes, and explains it.
const MAX_KEPT: usize = 256 * 1024;
const MAX_ROUTES: usize = 4000;
const MAX_DNS_SERVERS: usize = 8;
const MAX_DOMAINS: usize = 64;

/// Profile directives this module applies. OpenVPN must not see them.
pub const HANDLED: &[&str] = &[
    "block-ipv6",
    "dhcp-option",
    "redirect-gateway",
    "redirect-private",
    "route",
    "route-ipv6",
    "route-metric",
    "route-nopull",
];

/// Pushed options this module applies, or that would change the system. OpenVPN
/// is told to drop everything that starts like this. `route-gateway` is not a
/// route, so the longer names end in a space.
pub const WITHHELD: &[&str] = &[
    "route ",
    "route-ipv6 ",
    "route-metric ",
    "route-delay",
    "redirect-gateway",
    "redirect-private",
    "dhcp-option",
    "dhcp-release",
    "dhcp-renew",
    "dns ",
    "block-ipv6",
    "block-outside-dns",
    "register-dns",
    "ip-win32",
    "setenv",
    "echo",
];

/// Pushed options that this module reads.
const APPLIED: &[&str] = &[
    "ifconfig",
    "ifconfig-ipv6",
    "topology",
    "route-gateway",
    "tun-mtu",
    "route",
    "route-ipv6",
    "redirect-gateway",
    "block-ipv6",
    "dhcp-option",
    "dns",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Accept,
    Ignore,
    Reject,
}

/// Collects the parts of one reply.
pub struct Negotiation {
    dev: String,
    own: Vec<Vec<String>>,
    nopull: bool,
    filters: Vec<(Verdict, String)>,
    pending: Vec<Vec<String>>,
    size: usize,
}

impl Negotiation {
    pub fn new(dev: &str, profile: &Profile) -> Self {
        let filters = profile.directives().filter(|t| t[0] == "pull-filter").filter_map(|t| {
            let verdict = match t.get(1)?.as_str() {
                "accept" => Verdict::Accept,
                "ignore" => Verdict::Ignore,
                "reject" => Verdict::Reject,
                _ => return None, // OpenVPN refuses the profile
            };
            Some((verdict, t.get(2)?.clone()))
        });
        Self {
            dev: dev.to_owned(),
            own: profile.directives().map(<[String]>::to_vec).collect(),
            nopull: profile.has("route-nopull"),
            filters: filters.collect(),
            pending: Vec::new(),
            size: 0,
        }
    }

    /// Forget an unfinished reply, because the connection was lost.
    pub fn reset(&mut self) {
        self.pending.clear();
        self.size = 0;
    }

    /// `options` is everything after `PUSH_REPLY`. Returns the configuration
    /// and warnings, or `None` while more parts are to come.
    pub fn feed(&mut self, options: &str) -> Result<Option<(TunnelConfig, Vec<String>)>, String> {
        let mut more = false;
        for option in options.split(',') {
            let option = option.trim_start();
            let verdict = self.filters.iter().find(|(_, prefix)| option.starts_with(prefix.as_str()));
            match verdict.map_or(Verdict::Accept, |(v, _)| *v) {
                Verdict::Accept => {}
                Verdict::Ignore => continue,
                Verdict::Reject => {
                    return Err("The server sent a setting that this profile rejects (pull-filter)".into());
                }
            }
            let Ok(tokens) = tokenize(option) else { continue }; // OpenVPN skips it, too
            match tokens.first().map(String::as_str) {
                None => {}
                Some("push-continuation") => more = tokens.get(1).is_some_and(|v| v == "2"),
                Some(name) if self.nopull && !allowed_without_pull(name) => {}
                Some(name) if APPLIED.contains(&name) => {
                    self.size += option.len();
                    self.pending.push(tokens);
                }
                Some(_) => {} // OpenVPN's business
            }
        }
        if self.size > MAX_KEPT {
            return Err("The server sent too many settings".into());
        }
        if more {
            return Ok(None);
        }
        let pushed = std::mem::take(&mut self.pending);
        self.size = 0;
        let mut builder = Builder::default();
        for tokens in self.own.iter().chain(&pushed) {
            builder.apply(tokens);
        }
        builder.finish(&self.dev).map(Some)
    }
}

/// `route-nopull`: take addresses, but neither routes nor DNS.
fn allowed_without_pull(name: &str) -> bool {
    !matches!(
        name,
        "route" | "route-ipv6" | "redirect-gateway" | "redirect-private" | "dhcp-option" | "dns" | "block-ipv6"
    )
}

/// Where a route leads.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Tunnel,
    Direct,
}

#[derive(Default)]
struct DnsServer {
    addresses: Vec<IpAddr>,
    domains: Vec<String>,
    unusable: bool,
}

#[derive(Default)]
struct Builder {
    ifconfig: Option<(Ipv4Addr, Ipv4Addr)>,
    ifconfig_ipv6: Option<(IpNet, Option<IpAddr>)>,
    subnet: Option<bool>,
    gateway: Option<IpAddr>,
    mtu: Option<u32>,
    routes: Vec<IpNet>,
    excluded: Vec<IpNet>,
    full_ipv4: bool,
    full_ipv6: bool,
    block_ipv6: bool,
    dhcp_dns: Vec<IpAddr>,
    search: Vec<String>,
    servers: BTreeMap<i32, DnsServer>,
    warnings: Vec<String>,
}

/// An address that can be the target of a route or a name server.
fn usable(ip: IpAddr) -> bool {
    let local = match ip {
        IpAddr::V4(ip) => ip.is_broadcast(),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some(),
    };
    !(local || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast())
}

/// `None` stands for an argument that is missing or `default`.
fn argument(tokens: &[String], index: usize) -> Option<&str> {
    tokens.get(index).map(String::as_str).filter(|v| *v != "default")
}

fn way(gateway: Option<&str>) -> Option<Way> {
    match gateway {
        None | Some("vpn_gateway") => Some(Way::Tunnel),
        Some("net_gateway" | "net_gateway_ipv6") => Some(Way::Direct),
        // The only gateways we can reach by address are behind the tunnel.
        Some(address) => address.parse::<IpAddr>().ok().map(|_| Way::Tunnel),
    }
}

fn parse_route(tokens: &[String]) -> Option<(IpNet, Way)> {
    let address: Ipv4Addr = tokens.get(1)?.parse().ok()?;
    let mask = argument(tokens, 2).map_or(Some(Ipv4Addr::BROADCAST), |m| m.parse().ok())?;
    let net = Ipv4Net::with_netmask(address, mask).ok()?;
    Some((IpNet::V4(net).trunc(), way(argument(tokens, 3))?))
}

fn parse_route_ipv6(tokens: &[String]) -> Option<(IpNet, Way)> {
    let net: IpNet = parse_ipv6_net(tokens.get(1)?)?;
    Some((net.trunc(), way(argument(tokens, 2))?))
}

fn parse_ipv6_net(text: &str) -> Option<IpNet> {
    let (address, prefix) = text.split_once('/').unwrap_or((text, "128"));
    IpNet::new(address.parse::<Ipv6Addr>().ok()?.into(), prefix.parse().ok()?).ok()
}

/// Networks that must stay with the machine itself.
fn is_local(net: &IpNet) -> bool {
    let ip = net.addr();
    net.prefix_len() > 0 && (ip.is_loopback() || ip.is_multicast())
        || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}

impl Builder {
    fn apply(&mut self, tokens: &[String]) {
        let understood = match tokens[0].as_str() {
            "ifconfig" => self.set_ifconfig(tokens),
            "ifconfig-ipv6" => self.set_ifconfig_ipv6(tokens),
            "topology" => {
                self.subnet = Some(tokens.get(1).is_some_and(|t| t == "subnet"));
                Some(())
            }
            // The other forms, "dhcp" and none, only matter for tap.
            "route-gateway" => {
                self.gateway = tokens.get(1).and_then(|g| g.parse().ok()).filter(|g| usable(*g));
                Some(())
            }
            "tun-mtu" => tokens.get(1).and_then(|v| v.parse().ok()).filter(|v| (576..=65535).contains(v)).map(|v| {
                self.mtu = Some(v);
            }),
            "route" => parse_route(tokens).and_then(|r| self.add_route(r)),
            "route-ipv6" => parse_route_ipv6(tokens).and_then(|r| self.add_route(r)),
            "redirect-gateway" => {
                self.full_ipv4 = !tokens.iter().any(|t| t == "!ipv4");
                self.full_ipv6 |= tokens.iter().any(|t| t == "ipv6");
                Some(())
            }
            "block-ipv6" => {
                self.block_ipv6 = true;
                Some(())
            }
            "dhcp-option" => self.set_dhcp_option(tokens),
            "dns" => self.set_dns(tokens),
            _ => Some(()), // OpenVPN's business
        };
        if understood.is_none() {
            // Only the name: arguments are the server's text, and profiles hold secrets.
            self.warnings.push(format!("Ignored an unusable \"{}\" setting", tokens[0]));
        }
    }

    fn set_ifconfig(&mut self, tokens: &[String]) -> Option<()> {
        let local: Ipv4Addr = tokens.get(1)?.parse().ok()?;
        self.ifconfig = Some((local, tokens.get(2)?.parse().ok()?));
        usable(local.into()).then_some(())
    }

    fn set_ifconfig_ipv6(&mut self, tokens: &[String]) -> Option<()> {
        let net = parse_ipv6_net(tokens.get(1)?).filter(|n| usable(n.addr()))?;
        self.ifconfig_ipv6 = Some((net, tokens.get(2).and_then(|g| g.parse().ok())));
        Some(())
    }

    fn add_route(&mut self, (net, way): (IpNet, Way)) -> Option<()> {
        if is_local(&net) || self.routes.len() + self.excluded.len() >= MAX_ROUTES {
            return None;
        }
        match way {
            Way::Tunnel => self.routes.push(net),
            Way::Direct => self.excluded.push(net),
        }
        Some(())
    }

    fn add_domains<'a>(list: &mut Vec<String>, names: impl IntoIterator<Item = &'a String>) -> Option<()> {
        for name in names {
            // A leading dot means the same as none.
            let name = name.trim_start_matches('.');
            if !valid_domain(name) || list.len() >= MAX_DOMAINS {
                return None;
            }
            if !list.iter().any(|n| n == name) {
                list.push(name.to_owned());
            }
        }
        Some(())
    }

    fn set_dhcp_option(&mut self, tokens: &[String]) -> Option<()> {
        match tokens.get(1)?.as_str() {
            "DNS" | "DNS6" => {
                let ip = tokens.get(2)?.parse().ok().filter(|ip| usable(*ip))?;
                self.dhcp_dns.push(ip);
                Some(())
            }
            "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX" => Self::add_domains(&mut self.search, tokens.get(2)),
            _ => Some(()), // WINS and other relics
        }
    }

    fn set_dns(&mut self, tokens: &[String]) -> Option<()> {
        match tokens.get(1)?.as_str() {
            "search-domains" => Self::add_domains(&mut self.search, &tokens[2..]),
            "server" => {
                let priority: i32 = tokens.get(2)?.parse().ok()?;
                if self.servers.len() >= MAX_DNS_SERVERS && !self.servers.contains_key(&priority) {
                    return None;
                }
                let server = self.servers.entry(priority).or_default();
                let arguments = tokens.get(4..)?;
                match tokens.get(3)?.as_str() {
                    "address" => {
                        for text in arguments {
                            let room = server.addresses.len() < MAX_DNS_SERVERS;
                            server.addresses.push(parse_dns_address(text).filter(|_| room)?);
                        }
                    }
                    "resolve-domains" => return Self::add_domains(&mut server.domains, arguments),
                    // Using such a server without its protection would be a downgrade.
                    "transport" if arguments.first().is_some_and(|t| t != "plain") => {
                        server.unusable = true;
                        return None;
                    }
                    "dnssec" if arguments.first().is_some_and(|v| v == "yes") => {
                        server.unusable = true;
                        return None;
                    }
                    _ => {}
                }
                Some(())
            }
            _ => None,
        }
    }

    /// Some servers spell "everything" as two halves. It must still count as a
    /// full tunnel, or IPv6 would be left open.
    fn take_default(&mut self, v6: bool) -> bool {
        let halves = if v6 { ["::/1", "8000::/1"] } else { ["0.0.0.0/1", "128.0.0.0/1"] };
        let halves = halves.map(|n| n.parse::<IpNet>().expect("constant"));
        let is_default = |r: &IpNet| r.prefix_len() == 0 && r.addr().is_ipv6() == v6;
        let full = self.routes.iter().any(is_default) || halves.iter().all(|h| self.routes.contains(h));
        if full {
            self.routes.retain(|r| !is_default(r) && !halves.contains(r));
        }
        full
    }

    fn finish(mut self, dev: &str) -> Result<(TunnelConfig, Vec<String>), String> {
        let mut addresses = Vec::new();
        let mut gateways = Vec::new();
        if let Some((local, second)) = self.ifconfig {
            let bad = || "The server sent an unusable address".to_owned();
            if !usable(local.into()) {
                return Err(bad());
            }
            // Without `topology`, the form of the second value tells.
            let mask = ipnet::ipv4_mask_to_prefix(second).ok().filter(|p| *p > 0);
            if self.subnet.unwrap_or(mask.is_some()) {
                let net = Ipv4Net::new(local, mask.ok_or_else(bad)?).map_err(|_| bad())?;
                addresses.push(IpNet::V4(net));
                gateways.extend(self.gateway.or_else(|| net.hosts().next().map(IpAddr::V4)));
            } else {
                // Point to point: `second` is the other end, usually in the same /30.
                let net = Ipv4Net::new(local, 30).map_err(|_| bad())?;
                if !usable(second.into()) {
                    return Err(bad());
                }
                if net.contains(&second) {
                    addresses.push(IpNet::V4(net));
                } else {
                    addresses.push(IpNet::from(IpAddr::V4(local)));
                    self.routes.push(IpNet::from(IpAddr::V4(second)));
                }
                gateways.push(IpAddr::V4(second));
            }
        }
        if let Some((net, gateway)) = self.ifconfig_ipv6 {
            addresses.push(net);
            gateways.extend(gateway.filter(|g| g.is_ipv6() && usable(*g)));
        }
        if addresses.is_empty() {
            return Err("The server did not assign an address".into());
        }

        self.full_ipv4 |= self.take_default(false);
        self.full_ipv6 |= self.take_default(true);
        // Without an IPv6 address the tunnel cannot carry it: block, do not leak.
        self.full_ipv6 &= self.ifconfig_ipv6.is_some() && !self.block_ipv6;
        if self.block_ipv6 && !self.full_ipv4 {
            self.warnings.push("The server wants IPv6 blocked, which only happens for full tunnels".into());
        }
        self.routes.sort();
        self.routes.dedup();

        let mut dns = DnsConfig { search: self.search, ..DnsConfig::default() };
        let servers: Vec<DnsServer> =
            self.servers.into_values().filter(|s| !s.unusable && !s.addresses.is_empty()).collect();
        for server in servers {
            dns.servers.extend(server.addresses);
            dns.split_domains.extend(server.domains);
        }
        if dns.servers.is_empty() {
            dns.servers = self.dhcp_dns;
        }
        let mut seen = Vec::new();
        dns.servers.retain(|ip| {
            !seen.contains(ip) && seen.len() < MAX_DNS_SERVERS && {
                seen.push(*ip);
                true
            }
        });

        let config = TunnelConfig {
            dev: dev.to_owned(),
            addresses,
            gateways,
            mtu: self.mtu,
            routes: self.routes,
            excluded: self.excluded,
            full_ipv4: self.full_ipv4,
            full_ipv6: self.full_ipv6,
            dns,
        };
        Ok((config, self.warnings))
    }
}

/// `address`, `address:port` or `[address]:port`. The system can only ask port 53.
fn parse_dns_address(text: &str) -> Option<IpAddr> {
    let ip = match text.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => match text.parse::<SocketAddr>() {
            Ok(address) if address.port() == 53 => address.ip(),
            _ => text.strip_prefix('[')?.strip_suffix(']')?.parse().ok()?,
        },
    };
    usable(ip).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn negotiation(profile: &str) -> Negotiation {
        let (profile, _) = Profile::parse(&format!("client\nremote a\n{profile}")).unwrap();
        Negotiation::new("tun", &profile)
    }

    fn tunnel(profile: &str, pushed: &str) -> TunnelConfig {
        negotiation(profile).feed(pushed).unwrap().unwrap().0
    }

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|n| n.parse().unwrap()).collect()
    }

    const SUBNET: &str = ",route-gateway 10.8.0.1,topology subnet,ifconfig 10.8.0.2 255.255.255.0,peer-id 0";

    #[test]
    fn a_typical_full_tunnel() {
        let t = tunnel(
            "",
            ",redirect-gateway def1 bypass-dhcp,dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN corp.example,\
             tun-ipv6,tun-mtu 1400,topology subnet,route-gateway 10.8.0.1,ping 2,ping-restart 8,\
             ifconfig-ipv6 fd08::2/64 fd08::1,ifconfig 10.8.0.2 255.255.255.0,cipher AES-256-GCM",
        );
        assert_eq!(t.addresses, nets(&["10.8.0.2/24", "fd08::2/64"]));
        assert_eq!(t.gateways, ["10.8.0.1".parse::<IpAddr>().unwrap(), "fd08::1".parse().unwrap()]);
        assert!(t.full_ipv4 && !t.full_ipv6 && t.blocks_ipv6());
        assert_eq!(t.mtu, Some(1400));
        assert_eq!(t.dns.servers, ["10.8.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(t.dns.search, ["corp.example"]);
        assert!(t.routes.is_empty());
    }

    #[test]
    fn point_to_point_addresses() {
        let t = tunnel("", ",route 10.8.1.1,topology net30,ifconfig 10.8.1.6 10.8.1.5");
        assert_eq!(t.addresses, nets(&["10.8.1.6/30"]));
        assert_eq!(t.gateways, ["10.8.1.5".parse::<IpAddr>().unwrap()]);
        assert_eq!(t.routes, nets(&["10.8.1.1/32"]));
        // Old servers send no topology at all.
        let t = tunnel("", ",ifconfig 10.8.1.6 10.9.9.9");
        assert_eq!((t.addresses, t.routes), (nets(&["10.8.1.6/32"]), nets(&["10.9.9.9/32"])));
        assert_eq!(tunnel("", ",ifconfig 10.8.1.6 255.255.0.0").addresses, nets(&["10.8.1.6/16"]));
    }

    #[test]
    fn routes_from_server_and_profile() {
        let t = tunnel(
            "route 172.16.0.0 255.240.0.0\nroute 192.0.2.9 255.255.255.255 net_gateway\n",
            &format!(
                "{SUBNET},route 10.1.2.3 255.255.0.0 vpn_gateway 5,route 192.0.2.0 255.255.255.0 net_gateway,\
                 route-ipv6 2001:db8::/32,route-ipv6 fd01::/16 fd08::1 7"
            ),
        );
        assert_eq!(t.routes, nets(&["10.1.0.0/16", "172.16.0.0/12", "2001:db8::/32", "fd01::/16"]));
        assert_eq!(t.excluded, nets(&["192.0.2.9/32", "192.0.2.0/24"]));
        assert!(!t.full_ipv4 && !t.blocks_ipv6());
    }

    #[test]
    fn everything_in_two_halves_is_a_full_tunnel() {
        for all in ["route 0.0.0.0 0.0.0.0", "route 0.0.0.0 128.0.0.0,route 128.0.0.0 128.0.0.0"] {
            let t = tunnel("", &format!("{SUBNET},{all}"));
            assert!(t.full_ipv4 && t.blocks_ipv6() && t.routes.is_empty(), "{all}");
        }
        let six = "ifconfig-ipv6 fd08::2/64 fd08::1";
        assert!(tunnel("", &format!("{SUBNET},{six},redirect-gateway ipv6")).full_ipv6);
        assert!(tunnel("", &format!("{SUBNET},{six},route-ipv6 ::/0")).full_ipv6);
        assert!(!tunnel("", &format!("{SUBNET},{six},redirect-gateway !ipv4 ipv6")).full_ipv4);
        // Without an IPv6 address, or when told to block it, IPv6 must not leak.
        assert!(tunnel("", &format!("{SUBNET},redirect-gateway ipv6")).blocks_ipv6());
        assert!(tunnel("", &format!("{SUBNET},{six},redirect-gateway ipv6,block-ipv6")).blocks_ipv6());
    }

    #[test]
    fn continued_replies_are_joined() {
        let mut n = negotiation("");
        assert!(n.feed(",route 10.1.0.0 255.255.0.0,push-continuation 2").unwrap().is_none());
        let (t, _) = n.feed(&format!("{SUBNET},route 10.2.0.0 255.255.0.0,push-continuation 1")).unwrap().unwrap();
        assert_eq!(t.routes, nets(&["10.1.0.0/16", "10.2.0.0/16"]));
        // The next reply starts afresh, also after a lost connection.
        assert!(n.feed(",route 10.3.0.0 255.255.0.0,push-continuation 2").unwrap().is_none());
        n.reset();
        assert!(n.feed(SUBNET).unwrap().unwrap().0.routes.is_empty());
        let endless = format!(",route 10.1.0.0 255.255.0.0{},push-continuation 2", " ".repeat(1000));
        let harmless = format!(",setenv-safe k {},push-continuation 2", "x".repeat(1000));
        assert!((0..1000).all(|_| n.feed(&harmless).is_ok()));
        assert!((0..1000).any(|_| n.feed(&endless).is_err()));
    }

    #[test]
    fn route_nopull_keeps_only_the_address() {
        let t = tunnel(
            "route-nopull\nroute 10.5.0.0 255.255.0.0\ndhcp-option DNS 10.5.0.1\n",
            &format!(
                "{SUBNET},redirect-gateway def1,route 10.1.0.0 255.255.0.0,dhcp-option DNS 10.8.0.1,dns server 1 address 10.8.0.1"
            ),
        );
        assert_eq!(t.addresses, nets(&["10.8.0.2/24"]));
        assert_eq!(t.routes, nets(&["10.5.0.0/16"]));
        assert_eq!(t.dns.servers, ["10.5.0.1".parse::<IpAddr>().unwrap()]);
        assert!(!t.full_ipv4);
    }

    #[test]
    fn pull_filters_work_like_openvpns() {
        let pushed = format!("{SUBNET},route 10.1.0.0 255.255.0.0, route 10.2.0.0 255.255.0.0,redirect-gateway");
        let t = tunnel("pull-filter accept \"route 10.1\"\npull-filter ignore \"route \"\n", &pushed);
        assert_eq!(t.routes, nets(&["10.1.0.0/16"]));
        assert!(t.full_ipv4 && t.gateways.len() == 1);
        assert!(!tunnel("pull-filter ignore redirect-gateway\n", &pushed).full_ipv4);
        assert!(negotiation("pull-filter reject redirect-gateway\n").feed(&pushed).is_err());
    }

    #[test]
    fn dns_settings_old_and_new() {
        let t = tunnel(
            "",
            &format!(
                "{SUBNET},dhcp-option DNS 10.8.0.9,dns search-domains a.example b.example,\
                 dns server 2 address 10.8.0.2:53,dns server -1 address 10.8.0.1 [fd08::1],\
                 dns server -1 resolve-domains .corp.example,dns server 1 address 10.8.0.7,dns server 1 transport DoT"
            ),
        );
        let want: Vec<IpAddr> = ["10.8.0.1", "fd08::1", "10.8.0.2"].iter().map(|a| a.parse().unwrap()).collect();
        assert_eq!(t.dns.servers, want);
        assert_eq!(t.dns.search, ["a.example", "b.example"]);
        assert_eq!(t.dns.split_domains, ["corp.example"]);
    }

    #[test]
    fn hostile_values_are_left_out() {
        let (t, warnings) = negotiation("")
            .feed(&format!(
                "{SUBNET},route,route x,route 10.1.0.0 255.0.255.0,route 127.0.0.0 255.0.0.0,route 224.0.0.0 240.0.0.0,\
                 route 10.1.0.0 255.255.0.0 $(id),route-ipv6 fe80::/10,route-ipv6 ::1,route-ipv6 fd00::/129,\
                 dhcp-option DNS 127.0.0.1,dhcp-option DNS 0.0.0.0,dhcp-option DNS x,dhcp-option DOMAIN -evil,\
                 dhcp-option DOMAIN \"x\ny\",dns server 1 address 10.8.0.1:5353,dns server x address 10.8.0.1,\
                 dns search-domains $(id),tun-mtu 1,tun-mtu -5,route \"10.0.0.0"
            ))
            .unwrap()
            .unwrap();
        assert!(t.routes.is_empty() && t.excluded.is_empty() && t.mtu.is_none(), "{t:?}");
        assert_eq!(t.dns, DnsConfig::default());
        assert!(warnings.len() >= 15 && warnings.iter().all(|w| !w.contains("id")), "{warnings:?}");
    }

    #[test]
    fn a_tunnel_without_a_usable_address_is_refused() {
        for bad in [
            "",
            ",route 10.0.0.0 255.0.0.0",
            ",ifconfig x y",
            ",ifconfig 10.8.0.2",
            ",topology subnet,ifconfig 10.8.0.2 10.8.0.1",
            ",ifconfig 0.0.0.0 255.255.255.0",
            ",ifconfig 127.0.0.1 255.0.0.0",
            ",topology subnet,ifconfig 10.8.0.2 0.0.0.0",
            ",ifconfig 10.8.0.2 224.0.0.1",
        ] {
            assert!(negotiation("").feed(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_number_of_routes_is_limited() {
        let many: String = (0..5000).map(|i| format!(",route 10.{}.{}.0 255.255.255.0", i / 256, i % 256)).collect();
        assert_eq!(tunnel("", &format!("{SUBNET}{many}")).routes.len(), MAX_ROUTES);
    }
}
