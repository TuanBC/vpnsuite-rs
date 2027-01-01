use super::*;
use crate::{DnsBackup, DnsServer, FileState, Neighbors};
use std::sync::{Arc, Mutex};

/// An in-memory system that can fail, or "crash", at the Nth change.
#[derive(Clone, Default, Debug, PartialEq)]
struct World {
    routes: Vec<KernelRoute>,
    dns: Vec<IpAddr>,

    changes_left: Option<usize>,
    interface: Option<String>,
    no_ipv6: bool,
    /// As on Windows: routes into the tunnel name a next hop.
    needs_gateway: bool,
    /// Some interface has IPv6 although the tunnel cannot.
    ipv6_exposed: bool,
    killed: Vec<u32>,
    /// The address that packets to a server leave from, and those that are gone.
    source: Option<IpAddr>,
    gone: Vec<IpAddr>,
    firewall: Option<Firewall>,
    local: Vec<(IpNet, String)>,
    neighbors: Neighbors,
    hosts: Vec<(String, IpAddr)>,
    search: Vec<String>,
    /// The name servers of the network of the moment.
    network: Vec<IpAddr>,
    /// No name server answers.
    unanswered: bool,
    /// Installing and removing the filter fail, as without nftables.
    no_filter: bool,
    /// What name lookups were asked, with the filter of that moment.
    asked: Vec<(String, Vec<IpAddr>, Option<Firewall>)>,
}

#[derive(Clone)]
struct Fake(Arc<Mutex<World>>);

impl Fake {
    fn change(&self, f: impl FnOnce(&mut World)) -> Result<()> {
        let mut w = self.0.lock().unwrap();
        match &mut w.changes_left {
            Some(0) => bail!("injected failure"),
            Some(n) => *n -= 1,
            None => {}
        }
        f(&mut w);
        Ok(())
    }
}

impl Backend for Fake {
    fn routes(&self, ipv6: bool) -> Result<Vec<KernelRoute>> {
        Ok(self.0.lock().unwrap().routes.iter().filter(|r| r.dest.addr().is_ipv6() == ipv6).cloned().collect())
    }
    fn put_routes(&mut self, routes: &[Route]) -> Result<()> {
        for route in routes {
            let (dev, gateway, unreachable) = match &route.target {
                Target::Dev { dev, gateway } => (dev.clone(), *gateway, false),
                Target::Unreachable => ("block".into(), None, true),
            };
            let dest = route.dest;
            self.change(|w| {
                w.routes.retain(|r| !(r.ours && r.dest == dest && r.unreachable == unreachable));
                w.routes.push(KernelRoute { dest, dev, gateway, metric: 57, unreachable, ours: true });
            })?;
        }
        Ok(())
    }
    fn del_routes(&mut self, routes: &[Route]) -> Result<()> {
        for route in routes {
            let unreachable = route.target == Target::Unreachable;
            self.change(|w| {
                w.routes.retain(|r| !(r.ours && r.dest == route.dest && r.unreachable == unreachable));
            })?;
        }
        Ok(())
    }
    fn create_wireguard(&mut self, dev: &str) -> Result<()> {
        self.change(|w| w.interface = Some(dev.to_owned()))
    }
    fn delete_interface(&mut self, _: &str) -> Result<()> {
        self.change(|w| w.interface = None)
    }
    fn configure_interface(&mut self, _: &TunnelConfig) -> Result<()> {
        Ok(())
    }
    fn tunnel_needs_gateway(&self) -> bool {
        self.0.lock().unwrap().needs_gateway
    }
    fn ipv6_available(&self) -> bool {
        !self.0.lock().unwrap().no_ipv6
    }
    fn ipv6_exposed(&self) -> bool {
        self.0.lock().unwrap().ipv6_exposed
    }
    fn dns_backup(&self, _: &str) -> Result<DnsBackup> {
        let content = serde_json::to_string(&self.0.lock().unwrap().dns)?;
        Ok(DnsBackup::ResolvConf { path: "x".into(), original: FileState::Regular { content, mode: 0 } })
    }
    fn dns_apply(&mut self, _: &DnsBackup, dns: &DnsConfig, _: bool) -> Result<()> {
        self.change(|w| w.dns = dns.servers.clone())
    }
    fn dns_intact(&self, _: &DnsBackup) -> bool {
        self.0.lock().unwrap().dns == ["10.8.0.1".parse::<IpAddr>().unwrap()]
    }
    fn dns_revert(&mut self, backup: &DnsBackup) -> Result<()> {
        let DnsBackup::ResolvConf { original: FileState::Regular { content, .. }, .. } = backup else { unreachable!() };
        let servers = serde_json::from_str(content)?;
        self.change(|w| w.dns = servers)
    }
    fn dns_servers(&self) -> Vec<DnsServer> {
        let w = self.0.lock().unwrap();
        w.dns.iter().map(|&address| DnsServer { address, link: None }).collect()
    }
    fn hosts(&self, host: &str) -> Vec<IpAddr> {
        self.0.lock().unwrap().hosts.iter().filter(|(name, _)| name == host).map(|(_, ip)| *ip).collect()
    }
    fn search_domains(&self) -> Vec<String> {
        self.0.lock().unwrap().search.clone()
    }
    fn resolve(&self, host: &str, servers: &[IpAddr]) -> Result<Vec<IpAddr>> {
        let mut w = self.0.lock().unwrap();
        let filter = w.firewall.clone();
        w.asked.push((host.to_owned(), servers.to_vec(), filter));
        if host == "vpn" || w.unanswered {
            bail!("no such name");
        }
        Ok(vec!["198.51.100.9".parse()?])
    }
    fn network_resolvers(&self, tunnel: &str, _: Option<&DnsBackup>) -> Vec<IpAddr> {
        assert_eq!(tunnel, "tun");
        self.0.lock().unwrap().network.clone()
    }
    fn source_address(&self, _: IpAddr) -> Option<IpAddr> {
        self.0.lock().unwrap().source
    }
    fn has_address(&self, address: IpAddr) -> bool {
        !self.0.lock().unwrap().gone.contains(&address)
    }
    fn egress(&self, ip: IpAddr) -> Result<Egress> {
        // As the system chooses: the longest prefix, then the lowest metric.
        let w = self.0.lock().unwrap();
        let routes = w.routes.iter().filter(|r| r.dest.contains(&ip));
        Ok(match routes.max_by_key(|r| (r.dest.prefix_len(), std::cmp::Reverse(r.metric))) {
            Some(route) if !route.unreachable => Egress::Dev(route.dev.clone()),
            _ => Egress::Unreachable,
        })
    }
    fn kill(&mut self, p: &ProcessRef) -> Result<()> {
        self.0.lock().unwrap().killed.push(p.pid);
        Ok(())
    }
    fn local_networks(&self) -> Result<Vec<(IpNet, String)>> {
        Ok(self.0.lock().unwrap().local.clone())
    }
    fn neighbors(&self, tunnel: &str) -> Result<Neighbors> {
        assert_eq!(tunnel, "tun");
        Ok(self.0.lock().unwrap().neighbors.clone())
    }
    fn set_firewall(&mut self, firewall: &Firewall) -> Result<()> {
        if self.0.lock().unwrap().no_filter {
            bail!("no packet filter");
        }
        self.change(|w| w.firewall = Some(firewall.clone()))
    }
    fn firewall_intact(&self) -> bool {
        self.0.lock().unwrap().firewall.is_some()
    }
    fn remove_firewall(&mut self) -> Result<()> {
        if self.0.lock().unwrap().no_filter {
            bail!("no packet filter");
        }
        self.change(|w| w.firewall = None)
    }
    fn keeps_protection(&self) -> bool {
        true
    }
    fn has_firewall(&self) -> bool {
        self.0.lock().unwrap().firewall.is_some()
    }
    fn remove_stale_interface(&mut self, dev: &str) -> Result<()> {
        assert_eq!(dev, "tun");
        self.change(|w| w.interface = None)
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn kernel(dest: &str, dev: &str, gw: &str, metric: u32) -> KernelRoute {
    KernelRoute {
        dest: dest.parse().unwrap(),
        dev: dev.into(),
        gateway: Some(ip(gw)),
        metric,
        unreachable: false,
        ours: false,
    }
}

fn world() -> World {
    World {
        routes: vec![
            kernel("0.0.0.0/0", "eth0", "10.0.0.1", 100),
            kernel("0.0.0.0/0", "wlan0", "10.1.0.1", 600),
            kernel("::/0", "eth0", "fe80::1", 100),
        ],
        dns: vec![ip("10.0.0.1")],
        ..World::default()
    }
}

fn full() -> TunnelConfig {
    TunnelConfig {
        dev: "tun".into(),
        addresses: vec!["10.8.0.2/24".parse().unwrap()],
        full_ipv4: true,
        routes: vec!["172.16.0.0/12".parse().unwrap()],
        excluded: vec!["192.0.2.0/24".parse().unwrap()],
        dns: DnsConfig { servers: vec![ip("10.8.0.1")], ..Default::default() },
        ..Default::default()
    }
}

struct Setup {
    fake: Fake,
    journal: PathBuf,
    _dir: tempfile::TempDir,
}

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("journal.json");
        Self { fake: Fake(Arc::new(Mutex::new(world()))), journal, _dir: dir }
    }
    fn manager(&self) -> NetManager<Fake> {
        NetManager::new(self.fake.clone(), self.journal.clone(), "tun").unwrap()
    }
    fn world(&self) -> World {
        self.fake.0.lock().unwrap().clone()
    }
    fn ours(&self) -> Vec<String> {
        let mut v: Vec<_> =
            self.world().routes.iter().filter(|r| r.ours).map(|r| format!("{} {}", r.dest, r.dev)).collect();
        v.sort();
        v
    }
}

#[test]
fn pause_restores_the_network_but_keeps_the_server_pinned() {
    let s = Setup::new();
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    m.activate(&full()).unwrap();
    assert_eq!(
        s.ours(),
        [
            "0.0.0.0/1 block",
            "0.0.0.0/1 tun",
            "10.8.0.0/24 block",
            "10.8.0.0/24 tun",
            "128.0.0.0/1 block",
            "128.0.0.0/1 tun",
            "172.16.0.0/12 block",
            "172.16.0.0/12 tun",
            "192.0.2.0/24 eth0",
            "5.5.5.5/32 eth0",
            "8000::/1 block",
            "::/1 block"
        ]
    );
    assert_eq!(s.world().dns, [ip("10.8.0.1")]);
    m.deactivate().unwrap();
    assert_eq!(s.ours(), ["5.5.5.5/32 eth0"]);
    assert_eq!(s.world().dns, [ip("10.0.0.1")]);
    m.activate(&full()).unwrap();
    m.teardown().unwrap();
    assert_eq!(s.world(), world());
    assert!(Journal::load(s.journal.clone()).entries.is_empty());
}

/// The heart of crash safety: stop at every possible point and recover.
#[test]
fn a_crash_at_any_point_is_recoverable() {
    let mut crashes = 0;
    for steps in 0..90 {
        let s = Setup::new();
        let mut m = s.manager();
        m.set_engine(Some(ProcessRef { pid: 42, started: 1 })).unwrap();
        s.fake.0.lock().unwrap().changes_left = Some(steps);
        let run = (|| {
            m.protect(ip("5.5.5.5"))?;
            m.create_wireguard()?;
            m.try_activate(&full())?;
            m.deactivate()?;
            m.try_activate(&full())?;
            m.hold()
        })();
        drop(m); // no cleanup: the process is gone
        s.fake.0.lock().unwrap().changes_left = None;
        crashes += usize::from(run.is_err());

        let mut next = s.manager();
        assert!(next.recover().unwrap());
        let mut after = s.world();
        assert_eq!(std::mem::take(&mut after.killed), [42]);
        assert_eq!(after, world(), "crash after {steps} changes");
        assert!(!s.manager().recover().unwrap(), "journal must be empty");
    }
    assert!(crashes > 20, "the failure point must cover the whole sequence");
}

/// Crash safety for any order of operations.
mod properties {
    include!("manager_properties.rs");
}

#[test]
fn a_blocked_local_network_has_no_way_but_its_routers_own_address() {
    let s = Setup::new();
    let lan = KernelRoute { gateway: None, ..kernel("10.0.0.0/24", "eth0", "10.0.0.1", 100) };
    let pods = KernelRoute { gateway: None, ..kernel("10.9.0.0/24", "cni0", "10.0.0.1", 0) };
    {
        let mut w = s.fake.0.lock().unwrap();
        w.routes.extend([lan, pods]);
        w.local = vec![("10.0.0.0/24".parse().unwrap(), "eth0".into())];
        w.neighbors = Neighbors { inside: vec!["cni0".into()], ..Neighbors::default() };
    }
    let mut m = s.manager();
    m.set_local_access(false);
    m.protect(ip("5.5.5.5")).unwrap();
    let mut config = full();
    config.excluded = vec!["10.0.0.128/25".parse().unwrap()];
    m.activate(&config).unwrap();

    let ours = s.ours();
    let refused: Vec<IpNet> = ours.iter().filter_map(|r| r.strip_suffix(" block")?.parse().ok()).collect();
    let covered = |address: &str| refused.iter().any(|n| n.prefix_len() > 24 && n.contains(&ip(address)));
    assert!(covered("10.0.0.5") && covered("10.0.0.200"), "{ours:?}");
    assert!(!covered("10.0.0.1"), "the router is the next hop of the way to the server: {ours:?}");
    assert!(!covered("10.9.0.2"), "containers are not the local network");
    assert!(!ours.iter().any(|r| r == "10.0.0.128/25 eth0"), "an exception does not open it: {ours:?}");
    let filter = s.fake.0.lock().unwrap().firewall.clone().unwrap();
    assert!(filter.local.contains(&"10.0.0.0/24".parse().unwrap()));
    assert!(filter.local.contains(&"224.0.0.0/4".parse().unwrap()));
    assert!(!filter.direct.iter().any(|(net, _)| net.addr() == ip("10.0.0.0")), "{filter:?}");

    // A session that ends leaves it refused.
    m.hold().unwrap();
    assert!(s.ours().iter().any(|r| r.ends_with(" block") && r.starts_with("10.0.0.")));
    assert!(s.fake.0.lock().unwrap().firewall.as_ref().unwrap().local.contains(&"10.0.0.0/24".parse().unwrap()));

    m.teardown().unwrap();
    assert!(s.ours().is_empty() && s.fake.0.lock().unwrap().firewall.is_none());
}

#[test]
fn an_allowed_local_network_yields_the_vpns_name_servers_and_subnet() {
    let s = Setup::new();
    let lan = |net: &str| KernelRoute { gateway: None, ..kernel(net, "eth0", "10.0.0.1", 0) };
    {
        let mut w = s.fake.0.lock().unwrap();
        // The VPN's subnet is on the link too, and another network there
        // holds the second name server, which is also a router.
        w.routes.extend([lan("10.8.0.0/24"), lan("10.0.0.0/24")]);
        w.routes.push(kernel("0.0.0.0/0", "eth0", "10.0.0.1", 100));
    }
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    let mut config = full();
    config.dns.servers = vec![ip("10.8.0.1"), ip("10.0.0.1")];
    m.activate(&config).unwrap();

    let ours = s.ours();
    let has = |route: &str| ours.iter().any(|r| r == route);
    assert!(has("10.8.0.1/32 tun") && has("10.0.0.1/32 tun"), "{ours:?}");
    assert!(has("10.8.0.0/25 tun") && has("10.8.0.128/25 tun"), "{ours:?}");
    assert!(!has("10.0.0.1/32 block"), "a route through that router can still be added: {ours:?}");
    assert!(!ours.iter().any(|r| r.starts_with("10.0.0.") && r != "10.0.0.1/32 tun"), "the rest stays: {ours:?}");
    m.teardown().unwrap();
    assert!(s.ours().is_empty());
}

#[test]
fn a_route_over_the_router_of_an_allowed_local_network_is_not_undone_at_every_look() {
    let s = Setup::new();
    {
        let mut w = s.fake.0.lock().unwrap();
        w.routes.push(KernelRoute { gateway: None, ..kernel("10.0.0.0/24", "eth0", "10.0.0.1", 0) });
        w.routes.push(kernel("0.0.0.0/0", "eth0", "10.0.0.1", 100));
    }
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    let mut config = full();
    // The VPN's side has the same network as the local one.
    config.routes.push("10.0.0.0/24".parse().unwrap());
    m.activate(&config).unwrap();
    // What `open_next_hops` takes away must not be in the plan.
    let wanted = m.plan(&config).unwrap();
    m.open_next_hops().unwrap();
    assert!(!m.plan_changed(&config).unwrap(), "{wanted:?}\n{:?}", s.ours());
}

#[test]
fn a_wider_exception_does_not_open_a_blocked_local_network_in_the_filter() {
    let s = Setup::new();
    let lan = KernelRoute { gateway: None, ..kernel("10.0.0.0/24", "eth0", "10.0.0.1", 100) };
    {
        let mut w = s.fake.0.lock().unwrap();
        w.routes.push(lan);
        w.local = vec![("10.0.0.0/24".parse().unwrap(), "eth0".into())];
    }
    let mut m = s.manager();
    m.set_local_access(false);
    let mut config = full();
    // Both hold addresses that the block is about.
    config.excluded = vec!["10.0.0.0/8".parse().unwrap(), "128.0.0.0/1".parse().unwrap()];
    m.activate(&config).unwrap();

    let filter = s.fake.0.lock().unwrap().firewall.clone().unwrap();
    let open = |address: &str| filter.direct.iter().any(|(net, _)| net.contains(&ip(address)));
    assert!(!open("10.0.0.5") && !open("224.0.0.251") && !open("169.254.1.1"), "{:?}", filter.direct);
    assert!(open("10.0.1.5") && open("10.200.0.1") && open("192.0.2.1"), "{:?}", filter.direct);
}

#[test]
fn local_networks_beyond_those_with_routes_are_refused_too() {
    let s = Setup::new();
    let lan = |i: u32| format!("10.{i}.0.0/24");
    let links = (1..=100).map(|i| KernelRoute { gateway: None, ..kernel(&lan(i), "eth0", "10.0.0.1", 100) });
    s.fake.0.lock().unwrap().routes.extend(links);
    let mut m = s.manager();
    m.set_local_access(false);
    let mut config = full();
    (config.full_ipv4, config.full_ipv6) = (false, false);
    m.activate(&config).unwrap();

    let filter = s.fake.0.lock().unwrap().firewall.clone().unwrap();
    assert!((1..=100).all(|i| filter.local.contains(&lan(i).parse().unwrap())), "{:?}", filter.local);
    // Also when the session ends, and where all traffic has to be refused.
    m.block_all().unwrap();
    let filter = s.fake.0.lock().unwrap().firewall.clone().unwrap();
    assert!(filter.local.contains(&lan(100).parse().unwrap()));
}

#[test]
fn the_vpns_subnet_and_name_servers_stay_in_the_tunnel_where_the_lan_has_their_addresses() {
    let s = Setup::new();
    let link = |dest: &str| KernelRoute { gateway: None, ..kernel(dest, "eth0", "10.0.0.1", 100) };
    let mut by_router = kernel("0.0.0.0/0", "eth0", "192.168.1.1", 100);
    by_router.gateway = Some(ip("192.168.1.1"));
    s.fake.0.lock().unwrap().routes.extend([link("10.8.0.0/24"), link("192.168.1.0/24"), by_router]);
    let mut m = s.manager();
    m.set_local_access(false);
    let mut config = full();
    // Its subnet is 10.8.0.0/24; one name server is another local machine, one the router.
    config.dns.servers = vec![ip("10.8.0.1"), ip("192.168.1.53"), ip("192.168.1.1")];
    m.activate(&config).unwrap();

    let ours = s.ours();
    let routes: Vec<(IpNet, bool)> =
        ours.iter().filter_map(|r| r.split_once(' ')).map(|(net, to)| (net.parse().unwrap(), to == "block")).collect();
    // Where the longest prefix leads, a route into the tunnel before the guard behind it.
    let way = |address: &str| {
        let on = routes.iter().filter(|(net, _)| net.contains(&ip(address)));
        on.max_by_key(|(net, block)| (net.prefix_len(), !block)).map(|(_, block)| *block)
    };
    assert_eq!(way("10.8.0.1"), Some(false), "{ours:?}");
    assert_eq!(way("10.8.0.200"), Some(false), "{ours:?}");
    assert_eq!(way("192.168.1.53"), Some(false), "{ours:?}");
    assert_eq!(way("192.168.1.1"), Some(false), "{ours:?}");
    assert_eq!(way("192.168.1.54"), Some(true), "{ours:?}");
    // A look at the network would take such a guard away, and put it back, each time.
    assert!(!ours.contains(&"192.168.1.1/32 block".to_owned()), "{ours:?}");
    m.check_network().unwrap();
    assert_eq!(s.ours(), ours);
    assert!(!m.plan_changed(&config).unwrap());
}

#[test]
fn a_route_of_the_vpn_to_the_local_addresses_goes_into_the_tunnel() {
    let s = Setup::new();
    let lan = KernelRoute { gateway: None, ..kernel("10.0.0.0/24", "eth0", "10.0.0.1", 100) };
    s.fake.0.lock().unwrap().routes.push(lan);
    let mut m = s.manager();
    m.set_local_access(false);
    let mut config = full();
    config.routes.push("10.0.0.0/24".parse().unwrap());
    m.activate(&config).unwrap();
    assert!(s.ours().contains(&"10.0.0.128/25 tun".to_owned()), "{:?}", s.ours());
}

#[test]
fn a_router_that_moves_is_let_through_again() {
    let s = Setup::new();
    let lan = KernelRoute { gateway: None, ..kernel("10.0.0.0/24", "eth0", "10.0.0.1", 100) };
    s.fake.0.lock().unwrap().routes.push(lan);
    let mut m = s.manager();
    m.set_local_access(false);
    m.protect(ip("5.5.5.5")).unwrap();
    m.activate(&full()).unwrap();
    let mut w = s.fake.0.lock().unwrap();
    w.routes.retain(|r| r.dev != "eth0" || r.gateway.is_none() || r.ours);
    w.routes.push(kernel("0.0.0.0/0", "eth0", "10.0.0.77", 100));
    drop(w);
    let blocked = |s: &Setup, address: &str| {
        let halves = s.ours();
        let mut nets = halves.iter().filter_map(|r| r.strip_suffix(" block")?.parse::<IpNet>().ok());
        nets.any(|n| n.prefix_len() > 24 && n.contains(&ip(address)))
    };
    assert!(blocked(&s, "10.0.0.77"));
    assert_eq!(m.check_network().unwrap(), NetworkChange::Moved);
    assert!(!blocked(&s, "10.0.0.77") && blocked(&s, "10.0.0.1"), "{:?}", s.ours());
}

#[test]
fn parts_around_addresses_cover_everything_else() {
    let net: IpNet = "192.168.1.0/24".parse().unwrap();
    assert_eq!(around(net, &[]), net.subnets(25).unwrap().collect::<Vec<_>>());
    let parts = around(net, &[ip("192.168.1.1")]);
    assert_eq!(parts.len(), 8);
    for host in 0..=255 {
        let address = ip(&format!("192.168.1.{host}"));
        assert_eq!(parts.iter().filter(|p| p.contains(&address)).count(), usize::from(host != 1), "{host}");
    }
}

#[test]
fn failed_activation_rolls_back() {
    let s = Setup::new();
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    // An exclusive failure: the DNS change fails, later deletions work.
    struct FailDns(Fake);
    impl Backend for FailDns {
        fn dns_apply(&mut self, _: &DnsBackup, _: &DnsConfig, _: bool) -> Result<()> {
            bail!("no DNS")
        }
        fn routes(&self, v6: bool) -> Result<Vec<KernelRoute>> {
            self.0.routes(v6)
        }
        fn put_routes(&mut self, r: &[Route]) -> Result<()> {
            self.0.put_routes(r)
        }
        fn del_routes(&mut self, r: &[Route]) -> Result<()> {
            self.0.del_routes(r)
        }
        fn create_wireguard(&mut self, d: &str) -> Result<()> {
            self.0.create_wireguard(d)
        }
        fn delete_interface(&mut self, d: &str) -> Result<()> {
            self.0.delete_interface(d)
        }
        fn configure_interface(&mut self, c: &TunnelConfig) -> Result<()> {
            self.0.configure_interface(c)
        }
        fn ipv6_available(&self) -> bool {
            true
        }
        fn dns_backup(&self, d: &str) -> Result<DnsBackup> {
            self.0.dns_backup(d)
        }
        fn dns_intact(&self, b: &DnsBackup) -> bool {
            self.0.dns_intact(b)
        }
        fn dns_revert(&mut self, b: &DnsBackup) -> Result<()> {
            self.0.dns_revert(b)
        }
        fn dns_servers(&self) -> Vec<DnsServer> {
            vec![]
        }
        fn egress(&self, i: IpAddr) -> Result<Egress> {
            self.0.egress(i)
        }
        fn kill(&mut self, p: &ProcessRef) -> Result<()> {
            self.0.kill(p)
        }
        fn local_networks(&self) -> Result<Vec<(IpNet, String)>> {
            self.0.local_networks()
        }
        fn set_firewall(&mut self, f: &Firewall) -> Result<()> {
            self.0.set_firewall(f)
        }
        fn firewall_intact(&self) -> bool {
            self.0.firewall_intact()
        }
        fn remove_firewall(&mut self) -> Result<()> {
            self.0.remove_firewall()
        }
    }
    drop(m);
    let mut m = NetManager::new(FailDns(s.fake.clone()), s.journal.clone(), "tun").unwrap();
    assert!(m.activate(&full()).is_err());
    assert!(!m.is_active());
    assert_eq!(s.ours(), ["5.5.5.5/32 eth0"]);
}

#[test]
fn traffic_stays_blocked_when_the_tunnel_disappears() {
    let s = Setup::new();
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    m.create_wireguard().unwrap();
    m.activate(&full()).unwrap();
    // The kernel removes the interface's routes on its own.
    s.fake.0.lock().unwrap().routes.retain(|r| r.dev != "tun");
    assert!(s.ours().contains(&"0.0.0.0/1 block".to_owned()));
    m.hold().unwrap();
    assert!(!m.is_active() && m.is_protecting());
    assert_eq!(s.world().interface, None);
    assert!(s.ours().contains(&"128.0.0.0/1 block".to_owned()) && s.ours().contains(&"::/1 block".to_owned()));
    m.teardown().unwrap();
    assert_eq!(s.world(), world());
    assert!(!m.is_protecting());
}

#[test]
fn a_failed_change_of_an_active_tunnel_blocks_instead_of_leaking() {
    let s = Setup::new();
    let mut m = s.manager();
    m.activate(&full()).unwrap();
    let many = (0..2000u32).map(|i| IpNet::from(IpAddr::from([20, (i >> 8) as u8, i as u8, 0])));
    let too_many = TunnelConfig { routes: many.collect(), ..full() };
    assert!(m.activate(&too_many).unwrap_err().to_string().contains("routes"));
    assert!(s.ours().contains(&"0.0.0.0/1 block".to_owned()) && !s.ours().contains(&"0.0.0.0/1 tun".to_owned()));
    assert_eq!(s.world().dns, [ip("10.8.0.1")]);
}

#[test]
fn unused_servers_lose_their_exception() {
    let s = Setup::new();
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    m.protect(ip("6.6.6.6")).unwrap();
    m.keep_protected(&[ip("6.6.6.6")]).unwrap();
    assert_eq!(s.ours(), ["6.6.6.6/32 eth0"]);
}

#[test]
fn switching_networks_moves_the_pin_and_exclusions() {
    let s = Setup::new();
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    m.activate(&full()).unwrap();
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);

    // eth0 goes away together with every route through it.
    s.fake.0.lock().unwrap().routes.retain(|r| r.dev != "eth0");
    assert_eq!(m.check_network().unwrap(), NetworkChange::Moved);
    let ours = s.ours();
    assert!(ours.contains(&"5.5.5.5/32 wlan0".to_owned()) && ours.contains(&"192.0.2.0/24 wlan0".to_owned()));
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);

    // Fully offline: nothing moves and tunnel routes keep holding traffic.
    s.fake.0.lock().unwrap().routes.retain(|r| r.dev != "wlan0");
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
    assert!(s.ours().contains(&"0.0.0.0/1 tun".to_owned()));
}

#[test]
fn a_network_that_returns_looking_the_same_counts_as_moved() {
    let s = Setup::new();
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    m.activate(&full()).unwrap();
    let before = s.world().routes;
    s.fake.0.lock().unwrap().routes.retain(|r| r.dev == "tun");
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
    // As after joining another Wi-Fi network with the same router address.
    s.fake.0.lock().unwrap().routes = before;
    assert_eq!(m.check_network().unwrap(), NetworkChange::Moved);
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
}

#[test]
fn a_new_address_in_place_of_the_old_counts_as_moved() {
    let s = Setup::new();
    let mut m = s.manager();
    s.fake.0.lock().unwrap().source = Some(ip("10.0.0.2"));
    m.protect(ip("5.5.5.5")).unwrap();
    m.activate(&full()).unwrap();
    let set = |address: &str, gone: &[&str]| {
        let mut w = s.fake.0.lock().unwrap();
        w.source = Some(ip(address));
        w.gone = gone.iter().map(|a| ip(a)).collect();
    };
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
    // Replaced before anything else was looked at.
    set("10.0.0.9", &["10.0.0.2"]);
    assert_eq!(m.check_network().unwrap(), NetworkChange::Moved);
    // Preferred from now on, but the old address is still there.
    set("10.0.0.3", &[]);
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
    // It is the one the connection was made from that counts, also when it goes
    // only after another one has been preferred for a while.
    set("10.0.0.4", &["10.0.0.3"]);
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
    set("10.0.0.4", &["10.0.0.3", "10.0.0.9"]);
    assert_eq!(m.check_network().unwrap(), NetworkChange::Moved);
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
    // A new session starts from nothing.
    m.release_previous().unwrap();
    set("10.0.0.5", &["10.0.0.4"]);
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
}

#[test]
fn one_server_out_of_reach_for_a_while_is_no_new_network() {
    let s = Setup::new();
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    m.protect(ip("2001:db8::1")).unwrap();
    m.activate(&full()).unwrap();
    let before = s.world().routes;
    // The network loses IPv6 for a moment; IPv4 stays as it was.
    s.fake.0.lock().unwrap().routes.retain(|r| !(r.dest.addr().is_ipv6() && r.dev == "eth0"));
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
    s.fake.0.lock().unwrap().routes = before;
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
}

#[test]
fn dns_rewritten_by_another_program_becomes_the_new_original() {
    let s = Setup::new();
    let mut m = s.manager();
    m.activate(&full()).unwrap();
    s.fake.0.lock().unwrap().dns = vec![ip("192.168.7.1")];
    m.check_network().unwrap();
    assert_eq!(s.world().dns, [ip("10.8.0.1")]);
    m.teardown().unwrap();
    assert_eq!(s.world().dns, [ip("192.168.7.1")]);
}

#[test]
fn changed_configuration_replaces_stale_routes() {
    let s = Setup::new();
    let mut m = s.manager();
    m.activate(&full()).unwrap();
    let split = TunnelConfig { full_ipv4: false, dns: DnsConfig::default(), excluded: vec![], ..full() };
    m.activate(&split).unwrap();
    assert_eq!(s.ours(), ["10.8.0.0/24 block", "10.8.0.0/24 tun", "172.16.0.0/12 block", "172.16.0.0/12 tun"]);
    assert_eq!(s.world().dns, [ip("10.0.0.1")]);
}

#[test]
fn ipv6_is_tunneled_blocked_or_left_alone() {
    let v6 = |c: &TunnelConfig, no_ipv6| {
        let s = Setup::new();
        s.fake.0.lock().unwrap().no_ipv6 = no_ipv6;
        s.manager().activate(c).unwrap();
        s.ours().into_iter().filter(|r| r.contains("::")).collect::<Vec<_>>()
    };
    assert_eq!(v6(&full(), false), ["8000::/1 block", "::/1 block"]);
    assert_eq!(
        v6(&TunnelConfig { full_ipv6: true, ..full() }, false),
        ["8000::/1 block", "8000::/1 tun", "::/1 block", "::/1 tun"]
    );
    assert!(v6(&TunnelConfig { full_ipv4: false, ..full() }, false).is_empty());
    assert!(v6(&full(), true).is_empty());
}

#[test]
fn ipv6_that_is_only_on_some_interfaces_is_refused() {
    let s = Setup::new();
    {
        let mut w = s.fake.0.lock().unwrap();
        w.no_ipv6 = true;
        w.ipv6_exposed = true;
    }
    let pushed: IpNet = "2001:db8:7::/48".parse().unwrap();
    for config in [full(), TunnelConfig { full_ipv6: true, routes: vec![pushed], ..full() }] {
        let mut m = s.manager();
        m.activate(&config).unwrap();
        let v6: Vec<String> = s.ours().into_iter().filter(|r| r.contains("::")).collect();
        assert!(v6.iter().all(|r| r.ends_with("block")), "{v6:?}");
        assert!(v6.contains(&"::/1 block".into()) && v6.contains(&"8000::/1 block".into()), "{v6:?}");
        assert_eq!(v6.len() - 2, config.routes.iter().filter(|r| r.addr().is_ipv6()).count());
        m.teardown().unwrap();
    }
}

#[test]
fn the_filter_stands_while_traffic_is_protected() {
    let s = Setup::new();
    s.fake.0.lock().unwrap().local = vec![
        ("192.168.1.0/24".parse().unwrap(), "eth0".into()),
        ("198.18.0.0/15".parse().unwrap(), "eth0".into()),
        ("10.8.0.0/24".parse().unwrap(), "tun".into()),
    ];
    s.fake.0.lock().unwrap().neighbors = Neighbors {
        inside: vec!["cni0".into()],
        bridges: vec!["cni0".into(), "br0".into()],
        routed: vec![("100.64.0.9/32".parse().unwrap(), "tailscale0".into())],
    };
    let mut m = s.manager();
    m.set_server_access(Helper { uid: Some(990), program: None }, vec![(1194, false), (443, true)]);
    m.protect(ip("5.5.5.5")).unwrap();
    assert_eq!(s.world().firewall, None, "nothing is protected yet");

    m.activate(&full()).unwrap();
    let filter = s.world().firewall.unwrap();
    let net = |n: &str| n.parse::<IpNet>().unwrap();
    assert!(filter.block_dns && filter.tunnel == "tun" && filter.helper.uid == Some(990));
    for refused in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
        assert!(filter.refused.contains(&net(refused)), "{refused} in {filter:?}");
    }
    // Excluded by the server, and the private network on the link; not the
    // public one, and not the tunnel's own.
    let direct: Vec<String> = filter.direct.iter().map(|(n, d)| format!("{n} {d}")).collect();
    // What another tunnel leads to stays reachable through it.
    assert_eq!(direct, ["100.64.0.9/32 tailscale0", "192.0.2.0/24 eth0", "192.168.1.0/24 eth0"]);
    assert_eq!(filter.inside, ["cni0"]);
    assert_eq!(filter.bridges, ["br0", "cni0"]);
    let server = |port, tcp| Server { ip: ip("5.5.5.5"), port, tcp };
    assert_eq!(filter.servers, [server(443, true), server(1194, false)]);

    // Without the tunnel it stays, and the server's exception goes.
    m.hold().unwrap();
    m.keep_protected(&[]).unwrap();
    let held = s.world().firewall.unwrap();
    assert!(held.servers.is_empty() && held.block_dns);

    // Something else flushes the rules.
    s.fake.0.lock().unwrap().firewall = None;
    m.check_blocked().unwrap();
    assert_eq!(s.world().firewall, Some(held));

    m.teardown().unwrap();
    assert_eq!(s.world(), world_with_local(&s));
    assert!(!m.needs_recovery());
}

#[test]
fn a_name_is_looked_up_past_the_tunnel_at_the_earlier_name_servers() {
    let s = Setup::new();
    let mut m = s.manager();
    m.set_server_access(Helper::default(), vec![(1194, false)]);
    assert!(m.lookup("vpn.example").is_err(), "nothing is known yet");
    m.activate(&full()).unwrap();
    m.hold().unwrap();

    let routes = s.ours();
    assert_eq!(m.lookup("vpn.example").unwrap(), [ip("198.51.100.9")]);
    let (host, servers, filter) = s.world().asked.pop().unwrap();
    // The name server from before the VPN, not the VPN's own.
    assert_eq!((host.as_str(), servers), ("vpn.example", vec![ip("10.0.0.1")]));
    let filter = filter.unwrap();
    assert_eq!(filter.lookups, [ip("10.0.0.1")]);
    assert!(filter.servers.is_empty() && filter.block_dns);
    // And closed again.
    assert_eq!(s.ours(), routes);
    assert!(s.world().firewall.unwrap().lookups.is_empty());

    // A server that is the name server keeps its way.
    m.protect(ip("10.0.0.1")).unwrap();
    m.lookup("vpn.example").unwrap();
    assert!(s.ours().contains(&"10.0.0.1/32 eth0".to_owned()));
    m.teardown().unwrap();
    assert!(s.ours().is_empty());
}

#[test]
fn names_are_looked_up_as_the_system_would_have() {
    let s = Setup::new();
    s.fake.0.lock().unwrap().hosts = vec![("box".into(), ip("192.0.2.77"))];
    s.fake.0.lock().unwrap().search = vec!["lan".into()];
    let mut m = s.manager();
    // From the hosts file, without asking anybody.
    assert_eq!(m.lookup("box").unwrap(), [ip("192.0.2.77")]);
    m.activate(&full()).unwrap();
    m.hold().unwrap();
    assert!(s.world().asked.is_empty());
    // A single word, with the search domain from before the VPN.
    m.lookup("vpn").unwrap();
    // Multicast names are not for name servers.
    assert!(m.lookup("box.local").is_err());
    let asked: Vec<String> = s.world().asked.iter().map(|(name, ..)| name.clone()).collect();
    assert_eq!(asked, ["vpn.lan"]);
}

#[test]
fn after_a_move_the_name_servers_of_the_new_network_are_asked_first() {
    let s = Setup::new();
    let mut m = s.manager();
    m.set_server_access(Helper::default(), vec![(1194, false)]);
    m.activate(&full()).unwrap();
    m.hold().unwrap();
    s.fake.0.lock().unwrap().network = vec![ip("192.168.7.1"), ip("10.0.0.1"), ip("0.0.0.0")];
    m.lookup("vpn.example").unwrap();
    let (_, servers, filter) = s.world().asked.pop().unwrap();
    assert_eq!(servers, [ip("192.168.7.1"), ip("10.0.0.1")]);
    assert_eq!(filter.unwrap().lookups, servers);
    assert!(s.world().firewall.unwrap().lookups.is_empty());
}

#[test]
fn the_addresses_last_connected_at_stand_in_when_nobody_answers() {
    let s = Setup::new();
    let mut m = s.manager();
    m.set_server_access(Helper::default(), vec![(1194, false)]);
    m.protect_for("office").unwrap();
    m.activate(&full()).unwrap();
    m.remember_addresses("VPN.Example.", &[ip("203.0.113.5")]).unwrap();
    m.remember_addresses("192.0.2.1", &[ip("192.0.2.1")]).unwrap();
    m.remember_addresses("other.example", &[]).unwrap();
    m.hold().unwrap();

    assert_eq!(m.lookup("vpn.example").unwrap(), [ip("198.51.100.9")], "an answer counts");
    s.fake.0.lock().unwrap().unanswered = true;
    assert_eq!(m.lookup("vpn.example").unwrap(), [ip("203.0.113.5")]);
    assert!(m.take_notes().iter().any(|n| n.contains("had last time")));
    assert!(m.lookup("other.example").is_err(), "never connected to");

    // Also after a restart of the service.
    drop(m);
    let mut again = s.manager();
    assert!(again.restore_protection().unwrap().1.is_ok());
    assert_eq!(again.lookup("vpn.example").unwrap(), [ip("203.0.113.5")]);
}

fn world_with_local(s: &Setup) -> World {
    World { local: s.world().local, neighbors: s.world().neighbors, ..world() }
}

#[test]
fn without_a_packet_filter_activation_fails_and_leaves_nothing_behind() {
    let s = Setup::new();
    s.fake.0.lock().unwrap().no_filter = true;
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    let error = m.activate(&full()).unwrap_err();
    assert_eq!(format!("{error:#}"), "cannot set up the firewall: no packet filter");
    m.teardown().unwrap();
    assert!(!m.needs_recovery() && s.ours().is_empty());
}

#[test]
fn a_split_tunnel_leaves_names_to_the_system_and_a_pause_lifts_the_filter() {
    let s = Setup::new();
    let mut m = s.manager();
    let split = TunnelConfig { full_ipv4: false, dns: DnsConfig::default(), excluded: vec![], ..full() };
    m.activate(&split).unwrap();
    let filter = s.world().firewall.unwrap();
    assert!(!filter.block_dns);
    assert!(filter.refused.iter().all(|n| n.prefix_len() > 1), "{filter:?}");
    m.deactivate().unwrap();
    assert_eq!(s.world().firewall, None);
}

#[test]
fn public_networks_on_the_link_go_through_a_full_tunnel() {
    let s = Setup::new();
    let link = |dest: &str| KernelRoute {
        dest: dest.parse().unwrap(),
        dev: "eth0".into(),
        gateway: None,
        metric: 100,
        unreachable: false,
        ours: false,
    };
    let public = ["203.0.113.0/24", "2001:db8:5::/64"];
    let local = ["192.168.1.0/24", "169.254.0.0/16", "224.0.0.0/4", "fe80::/64", "fd00:1::/64"];
    s.fake.0.lock().unwrap().routes.extend(public.iter().chain(&local).map(|d| link(d)));
    let mut m = s.manager();
    m.activate(&full()).unwrap();
    let halves = ["203.0.113.0/25 tun", "203.0.113.128/25 tun", "203.0.113.0/25 block", "203.0.113.128/25 block"];
    for half in halves.iter().chain(&["2001:db8:5::/65 block", "2001:db8:5:0:8000::/65 block"]) {
        assert!(s.ours().contains(&(*half).to_owned()), "{half} in {:?}", s.ours());
    }
    let kept = |r: &String| ["192.168.1", "169.254", "224.", "fe80", "fd00"].iter().any(|p| r.starts_with(p));
    assert!(!s.ours().iter().any(kept), "{:?}", s.ours());

    // An interface with another one appears while connected.
    s.fake.0.lock().unwrap().routes.push(link("198.51.100.0/24"));
    m.check_network().unwrap();
    assert!(s.ours().contains(&"198.51.100.0/25 tun".to_owned()));

    m.deactivate().unwrap();
    assert!(s.ours().is_empty(), "{:?}", s.ours());

    // A split tunnel has no say about them.
    let split = TunnelConfig { full_ipv4: false, dns: DnsConfig::default(), ..full() };
    m.activate(&split).unwrap();
    assert!(!s.ours().iter().any(|r| r.starts_with("203.0.113") || r.starts_with("198.51")));
}

#[test]
fn routes_past_the_tunnel_are_noticed() {
    let s = Setup::new();
    let route = |dest: &str, dev: &str, gateway: Option<&str>, metric| KernelRoute {
        dest: dest.parse().unwrap(),
        dev: dev.into(),
        gateway: gateway.map(ip),
        metric,
        unreachable: false,
        ours: false,
    };
    s.fake.0.lock().unwrap().local = vec![("192.168.1.0/24".parse().unwrap(), "eth0".into())];
    s.fake.0.lock().unwrap().routes.extend([
        route("192.168.1.0/24", "eth0", None, 0),
        route("192.168.1.7/32", "eth0", None, 0),
        route("224.0.0.0/4", "eth0", None, 0),
    ]);
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    assert!(m.intrusions().unwrap().is_empty(), "nothing is protected yet");
    m.activate(&full()).unwrap();
    assert_eq!(m.intrusions().unwrap(), [], "an ordinary network");

    s.fake.0.lock().unwrap().routes.extend([
        // As a hostile DHCP server would add them.
        route("8.8.8.0/24", "eth0", Some("10.0.0.1"), 100),
        route("10.20.0.0/16", "eth0", Some("10.0.0.1"), 100),
        route("203.0.113.0/24", "eth0", None, 100),
        route("203.0.113.7/32", "eth0", None, 0),
        // Loses against our equal route, so harmless.
        route("0.0.0.0/1", "eth0", Some("10.0.0.1"), 1000),
    ]);
    m.check_network().unwrap();
    let found: Vec<_> = m.intrusions().unwrap().into_iter().map(|i| (i.net.to_string(), i.claimed)).collect();
    let expect = [("8.8.8.0/24", false), ("10.20.0.0/16", false), ("203.0.113.0/24", true)];
    assert_eq!(found, expect.map(|(n, c)| (n.to_owned(), c)));

    m.deactivate().unwrap();
    assert!(m.intrusions().unwrap().is_empty());
}

#[test]
fn the_number_of_routes_is_bounded_and_checked_before_any_work() {
    let s = Setup::new();
    let mut m = s.manager();
    let many = |n: u32| (0..n).map(|i| IpNet::from(IpAddr::from((0x1400_0000 + i).to_be_bytes()))).collect();
    let started = std::time::Instant::now();
    for too_many in [
        TunnelConfig { routes: many(200_000), ..full() },
        TunnelConfig { excluded: many(200_000), ..full() },
        // Duplicates count as well.
        TunnelConfig { routes: vec!["20.0.0.0/8".parse().unwrap(); MAX_ROUTES + 1], ..full() },
    ] {
        let error = m.activate(&too_many).unwrap_err();
        assert!(format!("{error:#}").contains("at most 1000"), "{error:#}");
        assert!(s.ours().is_empty());
    }
    assert!(started.elapsed().as_secs() < 2, "{:?}", started.elapsed());

    // As many as are allowed apply quickly, also with many excluded ones.
    let started = std::time::Instant::now();
    let large = TunnelConfig { routes: many(500), excluded: many(490), ..full() };
    m.activate(&large).unwrap();
    m.check_network().unwrap();
    assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
    m.teardown().unwrap();
    assert!(s.ours().is_empty());
}

#[test]
fn exceptions_for_servers_are_bounded_and_only_for_hosts() {
    let s = Setup::new();
    let mut m = s.manager();
    for bad in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::", "ff02::1"] {
        assert!(m.protect(ip(bad)).is_err(), "{bad}");
    }
    for i in 0..200 {
        m.protect(IpAddr::from([198, 18, 0, i])).unwrap();
    }
    let pins = s.ours();
    assert_eq!(pins.len(), MAX_PINS);
    assert!(pins.contains(&"198.18.0.199/32 eth0".to_owned()) && !pins.contains(&"198.18.0.0/32 eth0".to_owned()));
    m.teardown().unwrap();
    assert!(s.ours().is_empty());
}

#[test]
fn a_corrupt_journal_is_reported_not_ignored() {
    let s = Setup::new();
    std::fs::write(&s.journal, "{").unwrap();
    let mut m = s.manager();
    assert!(m.take_notes()[0].contains("is damaged"));
    assert!(m.needs_recovery(), "it is not taken for a clean start");
}

#[test]
fn only_addresses_a_server_can_have_are_excepted() {
    let s = Setup::new();
    let mut m = s.manager();
    for local in ["127.0.0.1", "::1"] {
        m.protect(ip(local)).unwrap();
    }
    for bad in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
        let error = m.protect(ip(bad)).unwrap_err().to_string();
        assert!(error.contains("cannot be a VPN server"), "{bad}: {error}");
    }
    assert!(!m.has_pins() && s.ours().is_empty());
    s.fake.0.lock().unwrap().routes.clear();
    assert!(m.protect(ip("5.5.5.5")).unwrap_err().to_string().contains("no network route"));
}

#[test]
fn what_cannot_be_removed_stays_in_the_journal_for_later() {
    let s = Setup::new();
    let mut m = s.manager();
    m.protect(ip("5.5.5.5")).unwrap();
    m.create_wireguard().unwrap();
    s.fake.0.lock().unwrap().changes_left = Some(0);
    assert!(m.keep_protected(&[]).unwrap_err().to_string().contains("injected failure"));
    assert!(m.release_previous().is_err());
    // A later run finds both and removes them.
    let entries = Journal::load(s.journal.clone()).entries;
    assert_eq!((entries.pins.len(), entries.interface.as_deref()), (1, Some("tun")));
    s.fake.0.lock().unwrap().changes_left = None;
    assert!(s.manager().recover().unwrap());
    assert_eq!(s.world(), world());
}

#[test]
fn a_rollback_that_fails_too_is_reported_and_can_be_recovered() {
    let s = Setup::new();
    let mut m = s.manager();
    s.fake.0.lock().unwrap().changes_left = Some(1);
    let error = format!("{:#}", m.activate(&full()).unwrap_err());
    assert!(error.contains("rollback also failed"), "{error}");
    assert!(m.needs_recovery() && !m.is_active());
    let error = format!("{:#}", m.reactivate(&full()).unwrap_err());
    assert!(error.contains("blocking also failed"), "{error}");
    s.fake.0.lock().unwrap().changes_left = None;
    assert!(m.recover().unwrap());
    assert_eq!(s.world(), world());
}

#[test]
fn tunnel_routes_name_the_gateway_of_their_family_where_the_system_needs_one() {
    let s = Setup::new();
    s.fake.0.lock().unwrap().needs_gateway = true;
    let mut m = s.manager();
    let gateways = vec![ip("10.8.0.1"), ip("fd00::1")];
    m.activate(&TunnelConfig { gateways, full_ipv6: true, ..full() }).unwrap();
    let world = s.world();
    let into_tunnel: Vec<_> = world.routes.iter().filter(|r| r.ours && r.dev == "tun").collect();
    assert!(into_tunnel.iter().any(|r| r.dest.addr().is_ipv4()));
    assert!(into_tunnel.iter().any(|r| r.dest.addr().is_ipv6()));
    for route in into_tunnel {
        let wanted = if route.dest.addr().is_ipv4() { "10.8.0.1" } else { "fd00::1" };
        assert_eq!(route.gateway, Some(ip(wanted)), "{}", route.dest);
    }
}

#[test]
fn an_excluded_network_is_astray_only_when_it_does_not_go_outside() {
    let s = Setup::new();
    let mut m = s.manager();
    m.activate(&full()).unwrap();
    assert_eq!(m.excluded_astray().unwrap(), []);
    let excluded: IpNet = "192.0.2.0/24".parse().unwrap();
    s.fake.0.lock().unwrap().routes.retain(|r| r.dest != excluded);
    assert_eq!(m.excluded_astray().unwrap(), [(excluded, "eth0".to_owned(), None)]);

    // The server's own route to a part of it wins there, which is as it should be.
    let mut config = full();
    config.routes.push("192.0.2.0/26".parse().unwrap());
    m.activate(&config).unwrap();
    assert_eq!(m.excluded_astray().unwrap(), []);
}

#[test]
fn a_journal_that_cannot_be_used_still_leaves_nothing_behind() {
    for (copy, left) in [(true, None), (false, None), (true, Some(3)), (false, Some(3))] {
        let s = Setup::new();
        let mut m = s.manager();
        m.protect(ip("5.5.5.5")).unwrap();
        m.create_wireguard().unwrap();
        m.activate(&full()).unwrap();
        drop(m);
        // Somebody else's route, with our number but not made by us.
        s.fake
            .0
            .lock()
            .unwrap()
            .routes
            .push(KernelRoute { ours: false, ..kernel("198.18.0.0/15", "eth0", "10.0.0.1", 57) });
        std::fs::write(&s.journal, "garbage").unwrap();
        let backup = s.journal.with_extension("json.bak");
        if !copy {
            std::fs::write(&backup, "garbage").unwrap();
        }

        let mut next = s.manager();
        assert!(next.take_notes()[0].contains("is damaged"));
        assert!(next.needs_recovery());
        if let Some(steps) = left {
            // Cut short, it is known on the next start that work is left.
            s.fake.0.lock().unwrap().changes_left = Some(steps);
            assert!(next.recover().is_err());
            s.fake.0.lock().unwrap().changes_left = None;
            drop(next);
            next = s.manager();
            assert!(next.needs_recovery(), "{copy}");
        }
        assert!(next.recover().unwrap());
        let now = s.world();
        assert!(s.ours().is_empty() && now.firewall.is_none() && now.interface.is_none(), "{copy} {:?}", s.ours());
        assert!(now.routes.iter().any(|r| r.metric == 57), "not ours to remove");
        // The name servers are only known from the copy.
        let dns = if copy { "10.0.0.1" } else { "10.8.0.1" };
        assert_eq!(now.dns, [ip(dns)], "{copy}");
        assert!(!next.needs_recovery() && !next.recover().unwrap());
        assert!(!s.manager().needs_recovery());
    }
}

#[test]
fn asked_to_recover_it_also_removes_what_is_not_on_record() {
    let s = Setup::new();
    let mut m = s.manager();
    assert!(!m.recover_all().unwrap(), "nothing there");
    m.activate(&full()).unwrap();
    drop(m);
    std::fs::remove_file(&s.journal).unwrap();
    std::fs::remove_file(s.journal.with_extension("json.bak")).unwrap();
    let mut next = s.manager();
    assert!(!next.needs_recovery());
    assert!(next.recover_all().unwrap());
    assert!(s.ours().is_empty() && s.world().firewall.is_none());
}
