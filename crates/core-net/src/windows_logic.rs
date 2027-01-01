use crate::{DnsConfig, Firewall, KernelRoute};
use anyhow::{Result, bail};
use ipnet::IpNet;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Our routes carry this metric and protocol. Windows has no owner field, and
/// documents `MIB_IPPROTO_NETMGMT` for every route made through the API, so the
/// metric is what tells ours apart. Rollback also requires the destination to be
/// one from the journal. What remains possible: somebody else's route to exactly
/// such a destination with exactly this metric.
pub const METRIC: u32 = 57;
/// For [`crate::Target::Unreachable`]. Together with the metric of the loopback
/// interface (75 unless changed) it is higher than that of a route into the
/// tunnel, whose interface gets [`TUNNEL_METRIC`].
pub const GUARD_METRIC: u32 = 58;
pub const TUNNEL_METRIC: u32 = 1;
pub const PROTOCOL: i32 = 3;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 23;

/// `IF_TYPE_SOFTWARE_LOOPBACK`, which a LUID carries in its top 16 bits.
const LOOPBACK_TYPE: u64 = 24;

/// The tap driver answers neighbor solicitations for this address only.
const TAP_IPV6_HOP: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 8);

pub fn is_loopback(luid: u64) -> bool {
    luid >> 48 == LOOPBACK_TYPE
}

/// The bytes of a `SOCKADDR_INET`. The scope stays zero: routes and addresses
/// name their interface separately.
pub fn encode_address(ip: IpAddr) -> [u8; 28] {
    let mut raw = [0; 28];
    match ip {
        IpAddr::V4(ip) => {
            raw[..2].copy_from_slice(&AF_INET.to_ne_bytes());
            raw[4..8].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            raw[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            raw[8..24].copy_from_slice(&ip.octets());
        }
    }
    raw
}

pub fn decode_address(raw: &[u8; 28]) -> Option<IpAddr> {
    match u16::from_ne_bytes([raw[0], raw[1]]) {
        AF_INET => Some(Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]).into()),
        AF_INET6 => Some(<[u8; 16]>::try_from(&raw[8..24]).ok()?.into()),
        _ => None,
    }
}

pub fn unspecified(ipv6: bool) -> IpAddr {
    if ipv6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }
}

pub fn metric_for(key: &RouteKey) -> u32 {
    if is_loopback(key.luid) { GUARD_METRIC } else { METRIC }
}

/// The table with borrowed routes marked as ours, which is how the rest of the
/// program has to see them.
pub fn with_borrowed(rows: &[Row], borrowed: &[RouteKey]) -> Vec<Row> {
    let own = |key: RouteKey| Row { key, metric: metric_for(&key), protocol: PROTOCOL };
    rows.iter().map(|r| if borrowed.contains(&r.key) { own(r.key) } else { *r }).collect()
}

/// What makes a route unique in Windows: it refuses a second one with the same
/// interface, destination and next hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteKey {
    pub luid: u64,
    pub dest: IpNet,
    pub next_hop: IpAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    pub key: RouteKey,
    /// Without the interface's own metric.
    pub metric: u32,
    pub protocol: i32,
}

impl Row {
    pub fn ours(&self) -> bool {
        self.guard() || self.metric == METRIC && self.protocol == PROTOCOL && !is_loopback(self.key.luid)
    }

    /// One of our routes that refuse traffic.
    pub fn guard(&self) -> bool {
        self.metric == GUARD_METRIC && self.protocol == PROTOCOL && is_loopback(self.key.luid)
    }

    fn is_ipv6(&self) -> bool {
        self.key.dest.addr().is_ipv6()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interface {
    pub luid: u64,
    /// Every adapter appears once per protocol, each with its own metric.
    pub ipv6: bool,
    pub metric: u32,
    pub connected: bool,
}

/// Windows prefers the lowest sum of route and interface metric.
fn total_metric(row: &Row, interfaces: &[Interface]) -> u32 {
    let interface = interfaces.iter().find(|i| i.luid == row.key.luid && i.ipv6 == row.is_ipv6());
    row.metric.saturating_add(interface.map_or(0, |i| i.metric))
}

fn is_usable(row: &Row, interfaces: &[Interface]) -> bool {
    let connected = |i: &Interface| i.luid == row.key.luid && i.ipv6 == row.is_ipv6() && i.connected;
    !is_loopback(row.key.luid) && interfaces.iter().any(connected)
}

/// The table for [`crate::NetManager`]. Routes of others count only while they
/// can carry traffic; Windows also lists those of disconnected adapters.
pub fn kernel_routes(
    rows: &[Row],
    interfaces: &[Interface],
    mut name: impl FnMut(u64) -> Option<String>,
) -> Vec<KernelRoute> {
    rows.iter()
        .filter(|r| r.ours() || is_usable(r, interfaces))
        .filter_map(|r| {
            Some(KernelRoute {
                dest: r.key.dest,
                dev: name(r.key.luid)?,
                gateway: (!r.key.next_hop.is_unspecified()).then_some(r.key.next_hop),
                metric: total_metric(r, interfaces),
                unreachable: r.guard(),
                ours: r.ours(),
            })
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Put {
    pub create: bool,
    /// Somebody else's identical route does the work. It must not be deleted.
    pub borrowed: bool,
    /// Earlier routes of ours to the same destination and of the same kind, to
    /// delete afterwards.
    pub stale: Vec<usize>,
}

/// How to get `want` into the table. Windows cannot hold two routes with one key,
/// so an identical route of somebody else is used as it is, provided it wins.
pub fn plan_put(rows: &[Row], interfaces: &[Interface], want: &RouteKey) -> Result<Put> {
    let same = rows.iter().find(|r| r.key == *want);
    if let Some(foreign) = same.filter(|r| !r.ours()) {
        let mine = total_metric(foreign, interfaces);
        let rival = |r: &&Row| r.key.dest == want.dest && r.key != *want && !r.ours();
        if rows.iter().filter(rival).any(|r| total_metric(r, interfaces) <= mine) {
            bail!("another program's route to {} is in the way", want.dest);
        }
    }
    Ok(Put {
        create: same.is_none(),
        borrowed: same.is_some_and(|r| !r.ours()),
        stale: ours_to(rows, want.dest, is_loopback(want.luid), Some(want)),
    })
}

/// Our routes to `dest`, either those that refuse traffic or those that carry it,
/// except `keep`.
pub fn ours_to(rows: &[Row], dest: IpNet, guard: bool, keep: Option<&RouteKey>) -> Vec<usize> {
    let ours = |r: &Row| r.ours() && r.guard() == guard && r.key.dest == dest && Some(&r.key) != keep;
    rows.iter().enumerate().filter(|(_, r)| ours(r)).map(|(i, _)| i).collect()
}

/// A rule for the Windows Filtering Platform. All conditions must hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Filter {
    pub ipv6: bool,
    pub inbound: bool,
    pub permit: bool,
    /// The matching filter with the highest weight decides.
    pub weight: u64,
    pub conditions: Vec<Condition>,
}

/// `Remote` is the other end's address in both directions. For ICMP, the ports
/// are type and code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Condition {
    Loopback,
    Interface(u64),
    Remote(IpNet),
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    /// The program that speaks to VPN servers, recognised by a fingerprint of
    /// its path.
    Program(u64),
}

/// A fingerprint that stays the same from one run to the next (FNV-1a).
pub fn fingerprint(path: &std::path::Path) -> u64 {
    let step = |hash: u64, byte: &u8| (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
    path.as_os_str().as_encoded_bytes().iter().fold(0xcbf2_9ce4_8422_2325, step)
}

impl Filter {
    /// Stored with the filter, to recognise it later.
    pub fn tag(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("plain data")
    }
}

/// The filters that belong to a routing table.
///
/// Windows chooses among the routes of one adapter if a program has bound itself
/// to that adapter's address, or did so before the tunnel came up. Such traffic
/// passes our routes by. So whatever has a refusing route also gets a filter that
/// blocks it on every adapter, except where our other routes lead: into the
/// tunnel, to the VPN server, and to networks excluded from the tunnel. As with
/// routes, the longest prefix wins, and a route into the tunnel wins over the
/// refusing one behind it.
///
/// Without `firewall`, the filters depend on nothing but the table, so whoever
/// removes the routes removes them too. With it, the way to a VPN server is open
/// only on its ports, and only to the helper program if there is one, and in a
/// full tunnel names are looked up only through the adapter `tunnel`.
pub fn fence(
    rows: &[Row],
    interfaces: &[Interface],
    firewall: Option<&Firewall>,
    tunnel: Option<u64>,
    this_program: u64,
) -> Vec<Filter> {
    let mut filters = Vec::new();
    let mut add = |ipv6, directions: &[bool], permit, weight, conditions: &[Condition]| {
        let filter =
            |inbound: &bool| Filter { ipv6, inbound: *inbound, permit, weight, conditions: conditions.to_vec() };
        filters.extend(directions.iter().map(filter));
    };
    for ipv6 in [false, true] {
        let rows = || rows.iter().filter(|r| r.is_ipv6() == ipv6);
        let local: Vec<IpNet> =
            firewall.iter().flat_map(|f| &f.local).filter(|n| n.addr().is_ipv6() == ipv6).copied().collect();
        if !rows().any(Row::guard) && local.is_empty() {
            continue;
        }
        for (directions, conditions) in essentials(ipv6) {
            add(ipv6, directions, true, ESSENTIAL_WEIGHT, &conditions);
        }
        for row in rows() {
            let RouteKey { luid, dest, .. } = row.key;
            let weight = u64::from(dest.prefix_len()) * 4;
            let only_there = [Condition::Remote(dest), Condition::Interface(luid)];
            let host = dest.prefix_len() == dest.max_prefix_len();
            let servers = firewall.iter().flat_map(|f| &f.servers).filter(|s| host && s.ip == dest.addr());
            if row.guard() {
                add(ipv6, &BOTH, false, weight + 1, &only_there[..1]);
            } else if row.ours() && servers.clone().next().is_some() {
                let program = firewall.and_then(|f| f.helper.program.as_deref());
                for server in servers {
                    let protocol = if server.tcp { TCP } else { UDP };
                    let mut conditions = only_there.to_vec();
                    conditions.extend([Condition::Protocol(protocol), Condition::RemotePort(server.port)]);
                    conditions.extend(program.map(|p| Condition::Program(fingerprint(p))));
                    add(ipv6, &BOTH, true, SERVER_WEIGHT, &conditions);
                }
            } else if row.ours() && !(host && firewall.is_some_and(|f| f.lookups.contains(&dest.addr()))) {
                add(ipv6, &BOTH, true, weight + 2, &only_there);
            } else if is_local_network(row)
                && is_usable(row, interfaces)
                && !local.iter().any(|net| net.contains(&dest))
            {
                add(ipv6, &BOTH, true, weight, &only_there);
            }
        }
        // The local network, where the user wants it refused: on every adapter
        // but the tunnel's.
        for &net in &local {
            let weight = u64::from(net.prefix_len()) * 4;
            add(ipv6, &BOTH, false, weight + 1, &[Condition::Remote(net)]);
            if let Some(luid) = tunnel {
                add(ipv6, &BOTH, true, weight + 2, &[Condition::Remote(net), Condition::Interface(luid)]);
            }
        }
    }
    // This program's own questions for a server's address.
    for &server in firewall.iter().flat_map(|f| &f.lookups) {
        let conditions = [Condition::Remote(server.into()), Condition::Protocol(UDP), Condition::RemotePort(53)];
        let conditions = [&conditions[..], &[Condition::Program(this_program)]].concat();
        add(server.is_ipv6(), OUT, true, SERVER_WEIGHT, &conditions);
    }
    // Windows asks the name servers of every adapter.
    if firewall.is_some_and(|f| f.block_dns) && rows.iter().any(Row::guard) {
        for ipv6 in [false, true] {
            for (protocol, port) in [(UDP, 53), (TCP, 53), (UDP, 853), (TCP, 853)] {
                let lookup = [Condition::Protocol(protocol), Condition::RemotePort(port)];
                add(ipv6, OUT, false, DNS_WEIGHT, &lookup);
                let through = [Some(Condition::Loopback), tunnel.map(Condition::Interface)];
                for way in through.into_iter().flatten() {
                    add(ipv6, OUT, true, DNS_WEIGHT + 1, &[lookup[0], lookup[1], way]);
                }
            }
        }
    }
    filters
}

const TCP: u8 = 6;
const UDP: u8 = 17;
/// Name lookups are refused whatever a prefix would allow.
const DNS_WEIGHT: u64 = 997;
/// A VPN server may listen on a name server's port.
const SERVER_WEIGHT: u64 = 999;
const BOTH: [bool; 2] = [false, true];
const OUT: &[bool] = &[false];
const IN: &[bool] = &[true];
/// Above every weight that comes from a prefix length.
const ESSENTIAL_WEIGHT: u64 = 1000;

/// Directly connected networks stay usable, as on Linux, for printers and the
/// like. Only private and link-local ones: otherwise a hostile Wi-Fi could call
/// public addresses local and have traffic for them sent in the open.
fn is_local_network(row: &Row) -> bool {
    const PRIVATE: [&str; 6] =
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"];
    let dest = row.key.dest;
    // Host routes are the adapter's own addresses.
    row.key.next_hop.is_unspecified()
        && dest.prefix_len() < dest.max_prefix_len()
        && PRIVATE.iter().any(|p| p.parse::<IpNet>().expect("constant").contains(&dest))
}

/// Traffic without which the computer loses its network altogether: loopback, DHCP
/// and IPv6 neighbor discovery. It stays on the local link. The same choice as in
/// WireGuard for Windows.
fn essentials(ipv6: bool) -> Vec<(&'static [bool], Vec<Condition>)> {
    use Condition::*;
    const ICMPV6: u8 = 58;
    let net = |s: &str| Remote(s.parse().expect("constant"));
    let mut all: Vec<(&[bool], Vec<Condition>)> = vec![(&BOTH, vec![Loopback])];
    if !ipv6 {
        let dhcp = [Protocol(UDP), LocalPort(68), RemotePort(67)];
        all.push((OUT, [&dhcp[..], &[net("255.255.255.255/32")]].concat()));
        all.push((IN, dhcp.to_vec()));
        return all;
    }
    let link_local = net("fe80::/10");
    let dhcp = [Protocol(UDP), LocalPort(546), RemotePort(547)];
    all.push((OUT, [&dhcp[..], &[net("ff02::1:2/128")]].concat()));
    all.push((IN, [&dhcp[..], &[link_local]].concat()));
    let icmp = |kind| vec![Protocol(ICMPV6), LocalPort(kind), RemotePort(0)];
    all.push((OUT, [icmp(133), vec![net("ff02::2/128")]].concat())); // router solicitation
    all.push((IN, [icmp(134), vec![link_local]].concat())); // router advertisement
    all.push((&BOTH, icmp(135))); // neighbor solicitation
    all.push((&BOTH, icmp(136))); // neighbor advertisement
    all.push((IN, [icmp(137), vec![link_local]].concat())); // redirect
    all
}

/// What [`crate::Backend::configure_interface`] learned about the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    pub dev: String,
    /// tap-windows6 emulates Ethernet, so packets need a neighbor to go to.
    /// Wintun, WireGuardNT and ovpn-dco carry bare IP packets and need none.
    pub ethernet: bool,
    pub subnets: Vec<IpNet>,
}

/// The next hop for a route into the tunnel.
pub fn tunnel_hop(tunnel: &Tunnel, dest: IpNet, gateway: Option<IpAddr>) -> Result<IpAddr> {
    let ipv6 = dest.addr().is_ipv6();
    if !tunnel.ethernet {
        return Ok(unspecified(ipv6));
    }
    if ipv6 {
        return Ok(TAP_IPV6_HOP.into());
    }
    // The driver answers ARP for addresses in the tunnel's own subnet.
    if tunnel.subnets.iter().any(|s| s.contains(&dest)) {
        return Ok(unspecified(false));
    }
    match gateway {
        Some(gateway) => Ok(gateway),
        None => bail!("the server sent no gateway, which the TAP adapter needs to reach {dest}"),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct AddressPlan {
    /// Same address with another prefix; Windows allows an address only once.
    pub replace: Vec<IpNet>,
    pub create: Vec<IpNet>,
    pub stale: Vec<IpNet>,
}

/// Addresses get host prefixes. Windows adds a route for a longer subnet by
/// itself, which would stay in place during a pause and carry the wrong metric.
pub fn plan_addresses(current: &[IpNet], config: &[IpNet], ipv6: bool) -> AddressPlan {
    let usable = config.iter().filter(|a| ipv6 || a.addr().is_ipv4());
    let wanted: Vec<IpNet> = usable.map(|a| IpNet::from(a.addr())).collect();
    let link_local = |a: &IpNet| matches!(a.addr(), IpAddr::V6(ip) if ip.is_unicast_link_local());
    let (replace, stale) = current
        .iter()
        .filter(|a| !link_local(a) && !wanted.contains(a))
        .partition(|a| wanted.iter().any(|w| w.addr() == a.addr()));
    AddressPlan { replace, create: wanted.into_iter().filter(|a| !current.contains(a)).collect(), stale }
}

/// Below 1280 bytes IPv6 does not work at all, and Windows rejects the value.
pub fn interface_mtu(mtu: u32, ipv6: bool) -> u32 {
    if ipv6 { mtu.max(1280) } else { mtu }
}

/// "Only the Generic DNS server option is specified."
pub const GENERIC_SERVERS: u32 = 8;
/// More names than this in one rule are reported not to work.
const NAMES_PER_RULE: usize = 50;
/// Our rules are this GUID with its last byte counting up.
const RULE_PREFIX: &str = "{6b1f7c52-93de-4c0a-8f64-2d5ac07e91";

/// A rule of the name resolution policy table: queries for `names` go to
/// `servers` and nowhere else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub names: Vec<String>,
    pub servers: String,
}

pub fn is_our_rule(id: &str) -> bool {
    id.get(..RULE_PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(RULE_PREFIX)) && id.len() == 38
}

/// Whether every name goes to the VPN's servers, as opposed to some domains.
pub fn resolves_everything(dns: &DnsConfig, full_tunnel: bool) -> bool {
    full_tunnel || dns.split_domains.is_empty() && dns.search.is_empty()
}

pub fn rules_for(dns: &DnsConfig, full_tunnel: bool) -> Result<Vec<Rule>> {
    let mut names = vec![".".to_owned()];
    if !resolves_everything(dns, full_tunnel) {
        // A leading dot means "this domain and everything below it".
        let domains = dns.split_domains.iter().chain(&dns.search).map(|d| d.trim_matches('.'));
        names = domains.filter(|d| !d.is_empty()).map(|d| format!(".{d}")).collect();
        names.sort();
        names.dedup();
    }
    let rules = names.chunks(NAMES_PER_RULE);
    if rules.len() > 256 {
        bail!("the server sent too many DNS domains ({})", names.len());
    }
    let servers = join(&dns.servers, ";");
    let rule = |(i, names): (usize, &[String])| Rule {
        id: format!("{RULE_PREFIX}{i:02x}}}"),
        names: names.to_vec(),
        servers: servers.clone(),
    };
    Ok(rules.enumerate().map(rule).collect())
}

pub fn join(servers: &[IpAddr], separator: &str) -> String {
    servers.iter().map(ToString::to_string).collect::<Vec<_>>().join(separator)
}

/// Servers of a rule that sends every name somewhere.
pub fn catch_all(names: &[String], options: u32, servers: &str) -> Option<Vec<IpAddr>> {
    let applies = options & GENERIC_SERVERS != 0 && names.iter().any(|n| n == ".");
    applies.then(|| servers.split(';').filter_map(|s| s.trim().parse().ok()).collect())
}

pub fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// `REG_MULTI_SZ`: each string ends with a zero, the list with another.
pub fn encode_multi(strings: &[String]) -> Vec<u16> {
    strings.iter().flat_map(|s| utf16(s)).chain([0]).collect()
}

pub fn decode_multi(data: &[u16]) -> Vec<String> {
    data.split(|c| *c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

pub fn format_guid(data1: u32, data2: u16, data3: u16, d: [u8; 8]) -> String {
    let tail: String = d[2..].iter().map(|b| format!("{b:02x}")).collect();
    format!("{{{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{tail}}}", d[0], d[1])
}

pub fn parse_guid(text: &str) -> Option<u128> {
    let inner = text.strip_prefix('{')?.strip_suffix('}')?;
    let groups: Vec<&str> = inner.split('-').collect();
    let hex = |g: &&str| g.bytes().all(|b| b.is_ascii_hexdigit());
    let valid = groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12]) && groups.iter().all(hex);
    u128::from_str_radix(&groups.concat(), 16).ok().filter(|_| valid)
}

/// Programs this service starts and may have to stop after a crash.
pub fn is_engine(image: &str) -> bool {
    let name = image.rsplit(['\\', '/']).next().unwrap_or_default();
    ["ovpn3-engine.exe", "wg-userspace.exe"].iter().any(|e| name.eq_ignore_ascii_case(e))
}

/// Windows lists these on adapters without IPv6 DNS servers; nobody answers.
pub fn is_placeholder_server(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(ip) if ip.segments()[..4] == [0xfec0, 0, 0, 0xffff])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Helper, Server};

    const ETH: u64 = 6 << 48 | 1 << 24;
    const WLAN: u64 = 71 << 48 | 1 << 24;
    const TUN: u64 = 53 << 48 | 1 << 24;
    const LO: u64 = 24 << 48;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn key(luid: u64, dest: &str, hop: &str) -> RouteKey {
        RouteKey { luid, dest: net(dest), next_hop: ip(hop) }
    }

    fn row(luid: u64, dest: &str, hop: &str, metric: u32) -> Row {
        Row { key: key(luid, dest, hop), metric, protocol: PROTOCOL }
    }

    fn guard(dest: &str) -> Row {
        row(LO, dest, if dest.contains(':') { "::" } else { "0.0.0.0" }, GUARD_METRIC)
    }

    fn interfaces() -> Vec<Interface> {
        let interface = |luid, metric, connected| {
            BOTH.map(|ipv6| Interface { luid, ipv6, metric: if ipv6 { metric + 5 } else { metric }, connected })
        };
        [(ETH, 25, true), (WLAN, 50, false), (TUN, TUNNEL_METRIC, true), (LO, 75, true)]
            .map(|(luid, metric, connected)| interface(luid, metric, connected))
            .concat()
    }

    #[test]
    fn addresses_survive_the_round_trip() {
        for a in ["192.0.2.1", "0.0.0.0", "2001:db8::1", "fe80::8", "::"] {
            assert_eq!(decode_address(&encode_address(ip(a))), Some(ip(a)));
        }
        // sin_addr follows family and port; sin6_addr also follows the flow label.
        assert_eq!(encode_address(ip("192.0.2.1"))[..8], [2, 0, 0, 0, 192, 0, 2, 1]);
        assert_eq!(encode_address(ip("2001:db8::1"))[..12], [23, 0, 0, 0, 0, 0, 0, 0, 0x20, 1, 0xd, 0xb8]);
        assert_eq!(decode_address(&[0; 28]), None);
    }

    #[test]
    fn a_route_is_ours_only_with_metric_and_protocol() {
        assert!(row(ETH, "5.5.5.5/32", "10.0.0.1", 57).ours());
        assert!(!row(ETH, "5.5.5.5/32", "10.0.0.1", 1).ours());
        assert!(!Row { protocol: 2, ..row(ETH, "5.5.5.5/32", "10.0.0.1", 57) }.ours());
        assert!(guard("::/1").ours() && guard("::/1").guard());
        assert!(!row(ETH, "::/1", "::", GUARD_METRIC).ours(), "a guard on a real adapter would carry traffic");
    }

    #[test]
    fn lists_usable_routes_with_the_total_metric() {
        let rows = [
            row(ETH, "0.0.0.0/0", "10.0.0.1", 0),
            row(WLAN, "0.0.0.0/0", "10.1.0.1", 0),
            row(LO, "127.0.0.0/8", "0.0.0.0", 256),
            guard("::/1"),
            row(TUN, "0.0.0.0/1", "0.0.0.0", 57),
        ];
        let name = |luid| (luid != TUN).then(|| format!("if{}", luid >> 48));
        let routes = kernel_routes(&rows, &interfaces(), name);
        assert_eq!(routes.len(), 2, "disconnected, loopback and vanished adapters are left out: {routes:?}");
        assert_eq!((routes[0].metric, routes[0].gateway, routes[0].ours), (25, Some(ip("10.0.0.1")), false));
        assert!(routes[1].ours && routes[1].unreachable && !routes[0].unreachable);
        assert_eq!((routes[1].metric, routes[1].gateway), (80 + 58, None));
    }

    #[test]
    fn a_changed_route_replaces_only_ours() {
        let rows = [
            row(ETH, "5.5.5.5/32", "10.0.0.1", 57),
            row(ETH, "5.5.5.5/32", "10.0.0.9", 5),
            row(ETH, "6.6.6.6/32", "10.0.0.1", 57),
        ];
        let put = |k| plan_put(&rows, &interfaces(), &k).unwrap();
        assert_eq!(put(key(WLAN, "5.5.5.5/32", "10.1.0.1")), Put { create: true, borrowed: false, stale: vec![0] });
        assert_eq!(put(key(ETH, "5.5.5.5/32", "10.0.0.1")), Put { create: false, borrowed: false, stale: vec![] });
        assert_eq!(ours_to(&rows, net("5.5.5.5/32"), false, None), [0]);
        assert!(ours_to(&rows, net("5.5.5.5/32"), true, None).is_empty());
        assert!(ours_to(&rows, net("5.5.5.0/24"), false, None).is_empty());
    }

    #[test]
    fn a_tunnel_route_and_its_guard_stand_side_by_side() {
        let rows = [guard("0.0.0.0/1"), row(TUN, "0.0.0.0/1", "0.0.0.0", METRIC)];
        let total = |r| total_metric(r, &interfaces());
        assert!(total(&rows[0]) > total(&rows[1]), "the guard must lose while the tunnel exists");
        for r in &rows {
            assert_eq!(
                plan_put(&rows, &interfaces(), &r.key).unwrap(),
                Put { create: false, borrowed: false, stale: vec![] }
            );
        }
        assert_eq!(ours_to(&rows, net("0.0.0.0/1"), true, None), [0]);
        assert_eq!(ours_to(&rows, net("0.0.0.0/1"), false, None), [1]);
    }

    /// Whether Windows would let a packet out: the heaviest matching filter wins.
    fn allowed(filters: &[Filter], luid: u64, remote: &str, udp: Option<(u16, u16)>) -> bool {
        let ports = udp.map(|(local, remote)| (17, local, remote));
        verdict(filters, luid, remote, ports, false)
    }

    /// The same for any protocol, and for the helper program or another.
    fn verdict(filters: &[Filter], luid: u64, remote: &str, ports: Option<(u8, u16, u16)>, helper: bool) -> bool {
        let remote = ip(remote);
        let holds = |c: &Condition| match c {
            Condition::Loopback => is_loopback(luid),
            Condition::Interface(i) => *i == luid,
            Condition::Remote(n) => n.contains(&remote),
            Condition::Protocol(p) => ports.is_some_and(|u| u.0 == *p),
            Condition::LocalPort(p) => ports.is_some_and(|u| u.1 == *p),
            Condition::RemotePort(p) => ports.is_some_and(|u| u.2 == *p),
            Condition::Program(_) => helper,
        };
        let matching = filters.iter().filter(|f| f.ipv6 == remote.is_ipv6() && !f.inbound);
        let matching: Vec<_> = matching.filter(|f| f.conditions.iter().all(holds)).collect();
        let heaviest = matching.iter().map(|f| f.weight).max();
        let deciding: Vec<bool> = matching.iter().filter(|f| Some(f.weight) == heaviest).map(|f| f.permit).collect();
        assert!(deciding.windows(2).all(|w| w[0] == w[1]), "undecided for {remote}: {matching:?}");
        deciding.first().copied().unwrap_or(true)
    }

    fn full_tunnel() -> Vec<Row> {
        vec![
            row(ETH, "0.0.0.0/0", "192.168.1.1", 0),
            row(ETH, "192.168.1.0/24", "0.0.0.0", 256),
            row(ETH, "192.168.1.7/32", "0.0.0.0", 256),
            row(ETH, "fe80::/64", "::", 256),
            row(ETH, "2001:db8:1::/64", "::", 256),
            row(ETH, "5.5.5.5/32", "192.168.1.1", METRIC),
            row(ETH, "198.51.100.0/24", "192.168.1.1", METRIC),
            guard("0.0.0.0/1"),
            guard("128.0.0.0/1"),
            guard("::/1"),
            guard("8000::/1"),
            row(TUN, "0.0.0.0/1", "0.0.0.0", METRIC),
            row(TUN, "128.0.0.0/1", "0.0.0.0", METRIC),
        ]
    }

    #[test]
    fn a_full_tunnel_leaves_no_way_around_it() {
        let filters = fence(&full_tunnel(), &interfaces(), None, None, 0);
        let ok = |luid, remote| allowed(&filters, luid, remote, None);
        assert!(ok(TUN, "9.9.9.9") && ok(TUN, "200.1.1.1"));
        assert!(!ok(ETH, "9.9.9.9") && !ok(ETH, "200.1.1.1") && !ok(WLAN, "9.9.9.9"));
        assert!(!ok(ETH, "2606:4700::1111") && !ok(ETH, "2001:db8:1::5"));
        assert!(!ok(TUN, "2606:4700::1111"), "this tunnel carries no IPv6");
        assert!(ok(ETH, "5.5.5.5") && !ok(WLAN, "5.5.5.5"), "the server, on its own adapter only");
        assert!(ok(ETH, "198.51.100.7"), "an excluded network");
        assert!(ok(ETH, "192.168.1.20") && ok(ETH, "fe80::1") && !ok(ETH, "192.168.2.20") && !ok(ETH, "224.0.0.251"));
        assert!(ok(LO, "127.0.0.1") && ok(LO, "::1"));
        // Discovery on the local network, as the documentation says.
        assert!(!ok(ETH, "239.255.255.250") && !ok(ETH, "ff02::fb"));
        assert!(allowed(&filters, ETH, "255.255.255.255", Some((68, 67))));
        assert!(!allowed(&filters, ETH, "255.255.255.255", Some((5000, 67))));
        assert!(filters.iter().any(|f| f.inbound && !f.permit && !f.ipv6));
    }

    #[test]
    fn everything_stays_blocked_without_the_tunnel() {
        let mut rows = full_tunnel();
        rows.retain(|r| r.key.luid != TUN);
        let filters = fence(&rows, &interfaces(), None, None, 0);
        assert!(!allowed(&filters, ETH, "9.9.9.9", None) && !allowed(&filters, TUN, "9.9.9.9", None));
        assert!(allowed(&filters, ETH, "192.168.1.20", None));
        // Pause and Disconnect take the guards away, and with them every filter.
        rows.retain(|r| !r.guard());
        assert!(fence(&rows, &interfaces(), None, None, 0).is_empty());
    }

    fn firewall(block_dns: bool, program: bool) -> Firewall {
        Firewall {
            tunnel: "vpn".into(),
            servers: vec![Server { ip: ip("5.5.5.5"), port: 1194, tcp: false }],
            block_dns,
            helper: Helper { uid: None, program: program.then(|| "engine.exe".into()) },
            ..Firewall::default()
        }
    }

    #[test]
    fn a_blocked_local_network_is_refused_but_for_what_the_link_needs() {
        let mut firewall = firewall(false, false);
        firewall.local =
            ["192.168.1.0/24", "224.0.0.0/4", "255.255.255.255/32", "fe80::/10"].map(|n| n.parse().unwrap()).into();
        let filters = fence(&full_tunnel(), &interfaces(), Some(&firewall), Some(TUN), 0);
        assert!(!allowed(&filters, ETH, "192.168.1.20", None));
        assert!(!allowed(&filters, ETH, "224.0.0.251", Some((5353, 5353))));
        assert!(allowed(&filters, ETH, "255.255.255.255", Some((68, 67))), "DHCP");
        assert!(allowed(&filters, TUN, "192.168.1.20", None), "the tunnel may carry the same addresses");
        assert!(filters.iter().any(|f| f.inbound && !f.permit && f.ipv6), "also from the local network");
        // Neighbor solicitation.
        assert!(verdict(&filters, ETH, "fe80::1", Some((58, 135, 0)), false));
    }

    #[test]
    fn only_the_helper_reaches_the_server_and_only_on_its_port() {
        let firewall = firewall(false, true);
        let filters = fence(&full_tunnel(), &interfaces(), Some(&firewall), Some(TUN), 0);
        let to = |port, helper| verdict(&filters, ETH, "5.5.5.5", Some((17, 50000, port)), helper);
        assert!(to(1194, true));
        assert!(!to(1194, false), "another program");
        assert!(!to(443, true), "another port");
        assert!(!verdict(&filters, ETH, "5.5.5.5", Some((6, 50000, 1194)), true), "another protocol");
        assert!(!verdict(&filters, WLAN, "5.5.5.5", Some((17, 50000, 1194)), true), "another adapter");
        // A driver has no program to name.
        let firewall = self::firewall(false, false);
        let filters = fence(&full_tunnel(), &interfaces(), Some(&firewall), Some(TUN), 0);
        assert!(verdict(&filters, ETH, "5.5.5.5", Some((17, 50000, 1194)), false));
        assert!(!verdict(&filters, ETH, "5.5.5.5", Some((17, 50000, 9)), false));
    }

    #[test]
    fn a_full_tunnel_looks_up_names_only_through_itself() {
        let firewall = firewall(true, false);
        let filters = fence(&full_tunnel(), &interfaces(), Some(&firewall), Some(TUN), 0);
        let lookup =
            |luid, server, protocol, port| verdict(&filters, luid, server, Some((protocol, 50000, port)), false);
        for (protocol, port) in [(17, 53), (6, 53), (6, 853), (17, 853)] {
            assert!(!lookup(ETH, "192.168.1.1", protocol, port), "the router, {protocol} {port}");
            assert!(!lookup(ETH, "fe80::1", protocol, port));
            assert!(!lookup(ETH, "198.51.100.7", protocol, port), "an excluded network");
            assert!(lookup(TUN, "10.8.0.1", protocol, port));
            assert!(lookup(LO, "127.0.0.1", protocol, port));
        }
        assert!(lookup(ETH, "192.168.1.1", 6, 631), "printing still works");
        // Without the tunnel adapter nothing is looked up.
        let held = fence(&full_tunnel(), &interfaces(), Some(&firewall), None, 0);
        assert!(!verdict(&held, TUN, "10.8.0.1", Some((17, 50000, 53)), false));
        assert_ne!(fingerprint("a.exe".as_ref()), fingerprint("b.exe".as_ref()));

        // Except for this program asking for the server's address.
        let mut asking = self::firewall(true, false);
        asking.lookups = vec![ip("192.168.1.1")];
        let held = fence(&full_tunnel(), &interfaces(), Some(&asking), None, 0);
        let ask = |program, port| verdict(&held, ETH, "192.168.1.1", Some((17, 50000, port)), program);
        assert!(ask(true, 53));
        assert!(!ask(false, 53) && !ask(true, 853));
    }

    #[test]
    fn a_split_tunnel_fences_only_its_own_networks() {
        let rows = [
            row(ETH, "0.0.0.0/0", "192.168.1.1", 0),
            row(ETH, "192.168.1.0/24", "0.0.0.0", 256),
            row(ETH, "20.0.0.0/8", "0.0.0.0", 256),
            guard("192.168.1.0/24"),
            row(TUN, "192.168.1.0/24", "0.0.0.0", METRIC),
            guard("20.0.0.0/8"),
            row(TUN, "20.0.0.0/8", "0.0.0.0", METRIC),
        ];
        let filters = fence(&rows, &interfaces(), None, None, 0);
        let ok = |luid, remote| allowed(&filters, luid, remote, None);
        assert!(ok(ETH, "9.9.9.9") && ok(ETH, "2606:4700::1111"));
        assert!(ok(TUN, "192.168.1.20") && !ok(ETH, "192.168.1.20"), "the tunnel wins over an equal local network");
        assert!(!ok(ETH, "20.1.1.1"), "public addresses are never a local network");
        assert_ne!(filters[0].tag(), filters[1].tag());
    }

    #[test]
    fn an_identical_foreign_route_is_used_only_if_it_wins() {
        let want = key(ETH, "5.5.5.5/32", "10.0.0.1");
        let mut rows = vec![row(ETH, "5.5.5.5/32", "10.0.0.1", 1)];
        assert_eq!(
            plan_put(&rows, &interfaces(), &want).unwrap(),
            Put { create: false, borrowed: true, stale: vec![] }
        );
        assert!(with_borrowed(&rows, &[want])[0].ours() && !with_borrowed(&rows, &[])[0].ours());
        rows.push(row(TUN, "5.5.5.5/32", "0.0.0.0", 1));
        assert!(plan_put(&rows, &interfaces(), &want).is_err());
    }

    #[test]
    fn next_hops_depend_on_the_adapter() {
        let mut t = Tunnel { dev: "vpn".into(), ethernet: false, subnets: vec![net("10.8.0.0/24")] };
        let gateway = Some(ip("10.8.0.1"));
        assert_eq!(tunnel_hop(&t, net("0.0.0.0/1"), gateway).unwrap(), ip("0.0.0.0"));
        assert_eq!(tunnel_hop(&t, net("::/1"), None).unwrap(), ip("::"));
        t.ethernet = true;
        assert_eq!(tunnel_hop(&t, net("0.0.0.0/1"), gateway).unwrap(), ip("10.8.0.1"));
        assert_eq!(tunnel_hop(&t, net("10.8.0.0/24"), gateway).unwrap(), ip("0.0.0.0"));
        assert_eq!(tunnel_hop(&t, net("::/1"), Some(ip("fd00::1"))).unwrap(), ip("fe80::8"));
        assert!(tunnel_hop(&t, net("0.0.0.0/1"), None).is_err());
    }

    #[test]
    fn addresses_are_changed_as_little_as_possible() {
        let current = [net("10.8.0.2/24"), net("10.8.0.9/32"), net("fd00::2/128"), net("fe80::1/64")];
        let config = [net("10.8.0.2/24"), net("fd00::2/64"), net("10.9.0.1/24")];
        let plan = plan_addresses(&current, &config, true);
        assert_eq!(plan.replace, [net("10.8.0.2/24")]);
        assert_eq!(plan.create, [net("10.8.0.2/32"), net("10.9.0.1/32")]);
        assert_eq!(plan.stale, [net("10.8.0.9/32")]);
        assert!(plan_addresses(&[], &config, false).create.iter().all(|a| a.addr().is_ipv4()));
        assert_eq!((interface_mtu(1200, false), interface_mtu(1200, true)), (1200, 1280));
    }

    #[test]
    fn a_full_tunnel_takes_every_name() {
        let mut dns = DnsConfig { servers: vec![ip("10.8.0.1"), ip("fd00::1")], ..Default::default() };
        dns.split_domains = vec!["corp.example".into()];
        let rules = rules_for(&dns, true).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!((rules[0].names.as_slice(), &*rules[0].servers), ([".".to_owned()].as_slice(), "10.8.0.1;fd00::1"));
        assert!(parse_guid(&rules[0].id).is_some() && is_our_rule(&rules[0].id.to_uppercase()));
        dns.split_domains.clear();
        assert_eq!(rules_for(&dns, false).unwrap()[0].names, ["."]);
    }

    #[test]
    fn split_domains_are_suffix_rules_of_limited_size() {
        let mut dns = DnsConfig { servers: vec![ip("10.8.0.1")], ..Default::default() };
        dns.split_domains = vec!["corp.example.".into(), ".corp.example".into()];
        dns.search = vec!["lab.example".into()];
        assert_eq!(rules_for(&dns, false).unwrap()[0].names, [".corp.example", ".lab.example"]);
        dns.split_domains = (0..120).map(|i| format!("d{i}.example")).collect();
        let rules = rules_for(&dns, false).unwrap();
        assert_eq!(rules.iter().map(|r| r.names.len()).collect::<Vec<_>>(), [50, 50, 21]);
        assert!(rules.iter().all(|r| is_our_rule(&r.id)) && rules[0].id != rules[1].id);
        dns.split_domains = (0..20_000).map(|i| format!("d{i}.example")).collect();
        assert!(rules_for(&dns, false).is_err());
    }

    #[test]
    fn recognises_rules_of_others() {
        assert!(!is_our_rule("{5abe529b-675b-4486-8459-25a634dacc23}"));
        assert!(!is_our_rule("OpenVPNDNSRouting-1234"));
        let all = [".corp".to_owned(), ".".to_owned()];
        assert_eq!(catch_all(&all, 8, "10.1.1.1; 10.2.2.2").unwrap(), [ip("10.1.1.1"), ip("10.2.2.2")]);
        assert!(catch_all(&all, 2, "").is_none(), "DNSSEC only");
        assert!(catch_all(&all[..1], 8, "10.1.1.1").is_none());
    }

    #[test]
    fn registry_strings_and_guids() {
        let names = vec![".a".to_owned(), ".b".to_owned()];
        let data = encode_multi(&names);
        assert_eq!(data, [46, 97, 0, 46, 98, 0, 0]);
        assert_eq!(decode_multi(&data), names);
        let text = "{6b1f7c52-93de-4c0a-8f64-2d5ac07e9100}";
        assert_eq!(parse_guid(text), Some(0x6b1f7c52_93de_4c0a_8f64_2d5ac07e9100));
        assert_eq!(format_guid(0x6b1f7c52, 0x93de, 0x4c0a, [0x8f, 0x64, 0x2d, 0x5a, 0xc0, 0x7e, 0x91, 0]), text);
        assert!(parse_guid("{6b1f7c52-93de-4c0a-8f64}").is_none() && parse_guid("vpn").is_none());
    }

    #[test]
    fn only_our_programs_are_engines() {
        assert!(is_engine(r"C:\Program Files\VPN Suite\OVPN3-engine.exe"));
        assert!(!is_engine(r"C:\ovpn3-engine.exe\notepad.exe") && !is_engine("ovpn3-engine") && !is_engine(""));
        assert!(is_placeholder_server(ip("fec0:0:0:ffff::1")) && !is_placeholder_server(ip("fd00::1")));
    }
}

#[cfg(test)]
#[path = "windows_logic_properties.rs"]
mod properties;
