use crate::journal::{Journal, ProcessRef};
use crate::path::direct_route;
use crate::{Backend, DnsConfig, Egress, Route, Target, TunnelConfig};
use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use std::net::IpAddr;
use std::path::PathBuf;

/// Outcome of [`NetManager::check_network`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkChange {
    None,
    /// The server is now reached another way; the session should reconnect.
    Moved,
}

/// More than any real network pushes, and few enough to apply quickly.
const MAX_ROUTES: usize = 1000;

pub struct NetManager<B: Backend> {
    backend: B,
    journal: Journal,
    dev: String,
    active: Option<TunnelConfig>,
}

impl<B: Backend> NetManager<B> {
    /// Call [`Self::recover`] before anything else.
    pub fn new(backend: B, journal_path: PathBuf, dev: &str) -> Result<Self> {
        Ok(Self { backend, journal: Journal::load(journal_path)?, dev: dev.to_owned(), active: None })
    }

    /// Undo everything an earlier run left behind. Returns whether there was
    /// anything to undo.
    pub fn recover(&mut self) -> Result<bool> {
        if self.journal.entries.is_empty() {
            return Ok(false);
        }
        if let Some(engine) = self.journal.entries.engine.clone() {
            self.backend.kill(&engine).context("cannot stop the previous VPN process")?;
        }
        self.teardown()?;
        Ok(true)
    }

    /// Make room for a new session while traffic stays held: stop what is left
    /// of the previous one, and close its way to the server. The refusing routes,
    /// the excluded networks and the saved DNS settings stay until the new tunnel
    /// replaces them.
    pub fn release_previous(&mut self) -> Result<()> {
        if let Some(engine) = self.journal.entries.engine.clone() {
            self.backend.kill(&engine).context("cannot stop the previous VPN process")?;
        }
        self.journal.entries.engine = None;
        let mut errors = Vec::new();
        self.remove_interface(&mut errors);
        self.finish(errors)?;
        self.keep_protected(&[])
    }

    pub fn set_engine(&mut self, engine: Option<ProcessRef>) -> Result<()> {
        self.journal.entries.engine = engine;
        self.journal.save()
    }

    /// Whether an earlier rollback left something behind.
    pub fn needs_recovery(&self) -> bool {
        !self.journal.entries.is_empty()
    }

    /// Whether traffic is currently directed into the tunnel.
    pub fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Keep `ip` reachable outside the tunnel. Call before connecting to it.
    pub fn protect(&mut self, ip: IpAddr) -> Result<()> {
        if ip.is_loopback() {
            return Ok(());
        }
        let routes = self.backend.routes(ip.is_ipv6())?;
        let route = direct_route(&routes, &self.dev, ip).ok_or_else(|| anyhow!("no network route to {ip}"))?;
        self.put_pin(route)
    }

    fn put_pin(&mut self, route: Route) -> Result<()> {
        if !self.journal.entries.pins.contains(&route) {
            self.journal.entries.pins.retain(|p| p.dest != route.dest);
            self.journal.entries.pins.push(route.clone());
            self.journal.save()?;
        }
        self.backend.put_routes(&[route])
    }

    /// Forget servers that are not in use any more: their addresses would stay
    /// reachable outside the tunnel.
    pub fn keep_protected(&mut self, servers: &[IpAddr]) -> Result<()> {
        let pins = std::mem::take(&mut self.journal.entries.pins);
        let (keep, drop): (Vec<_>, Vec<_>) = pins.into_iter().partition(|p| servers.contains(&p.dest.addr()));
        self.journal.entries.pins = keep;
        let mut errors = Vec::new();
        let left = self.delete_all(drop, &mut errors);
        self.journal.entries.pins.extend(left);
        self.finish(errors)
    }

    /// Direct traffic into the tunnel. Also used to apply a changed
    /// configuration: new routes go in before stale ones come out, so there is
    /// no moment without protection.
    pub fn activate(&mut self, config: &TunnelConfig) -> Result<()> {
        let protected = self.is_protecting();
        let Err(error) = self.try_activate(config) else { return Ok(()) };
        // Half a tunnel is worse than none. But if traffic was protected before,
        // it must not get out now.
        let undone = if protected { self.hold() } else { self.deactivate() };
        Err(match undone {
            Ok(()) => error,
            Err(e) => error.context(format!("rollback also failed: {e:#}")),
        })
    }

    /// Like [`Self::activate`], for when the user asks to be protected again: if
    /// it does not work, traffic is refused rather than left open.
    pub fn reactivate(&mut self, config: &TunnelConfig) -> Result<()> {
        let Err(error) = self.try_activate(config) else { return Ok(()) };
        Err(match self.block(config) {
            Ok(()) => error,
            Err(e) => error.context(format!("blocking also failed: {e:#}")),
        })
    }

    /// Refuse what `config` sends into the tunnel, although there is no tunnel.
    /// Ends with [`Self::teardown`].
    pub fn block(&mut self, config: &TunnelConfig) -> Result<()> {
        let mut plan = self.plan(config)?;
        // The interface may be gone, so only what does not need it.
        plan.retain(|r| !matches!(&r.target, Target::Dev { dev, .. } if *dev == config.dev));
        let previous = self.journal.entries.tunnel.clone();
        self.journal.entries.tunnel = plan.clone();
        self.journal.entries.tunnel.extend(previous.into_iter().filter(|r| !plan.contains(r)));
        self.journal.save()?;
        self.backend.put_routes(&plan)?;
        self.hold()
    }

    /// Whether traffic is kept off the normal network, by a tunnel or by
    /// [`Self::hold`].
    pub fn is_protecting(&self) -> bool {
        !self.journal.entries.tunnel.is_empty()
    }

    /// The tunnel is gone, but nobody asked for unprotected traffic: refuse
    /// everything that would have used it. Ends with [`Self::teardown`].
    pub fn hold(&mut self) -> Result<()> {
        self.active = None;
        let mut errors = Vec::new();
        let tunnel = std::mem::take(&mut self.journal.entries.tunnel);
        let into_tunnel = |r: &Route| matches!(&r.target, Target::Dev { dev, .. } if *dev == self.dev);
        let (gone, mut keep): (Vec<_>, Vec<_>) = tunnel.into_iter().partition(into_tunnel);
        keep.extend(self.delete_all(gone, &mut errors));
        self.journal.entries.tunnel = keep;
        self.remove_interface(&mut errors);
        self.finish(errors)
    }

    fn remove_interface(&mut self, errors: &mut Vec<anyhow::Error>) {
        if let Some(dev) = self.journal.entries.interface.take()
            && let Err(e) = self.backend.delete_interface(&dev)
        {
            errors.push(e);
            self.journal.entries.interface = Some(dev);
        }
    }

    /// Create the kernel WireGuard interface. It is deleted by [`Self::teardown`].
    pub fn create_wireguard(&mut self) -> Result<()> {
        self.journal.entries.interface = Some(self.dev.clone());
        self.journal.save()?;
        let result = self.backend.create_wireguard(&self.dev);
        if result.is_err() {
            self.journal.entries.interface = None;
            self.journal.save()?;
        }
        result
    }

    /// Set addresses only, leaving traffic alone. For sessions that come up
    /// while paused.
    pub fn configure_interface(&mut self, config: &TunnelConfig) -> Result<()> {
        self.backend.configure_interface(config)
    }

    fn try_activate(&mut self, config: &TunnelConfig) -> Result<()> {
        self.backend.configure_interface(config).context("cannot configure the tunnel interface")?;

        let wanted = self.plan(config)?;
        let previous = self.journal.entries.tunnel.clone();
        let mut both = wanted.clone();
        both.extend(previous.iter().filter(|r| !wanted.contains(r)).cloned());
        self.journal.entries.tunnel = both;
        self.journal.save()?;
        self.backend.put_routes(&wanted)?;
        // Before the stale routes go: should this fail, more stays refused.
        self.apply_dns(&config.dns, config.full_ipv4)?;
        let kind = |r: &Route| (r.dest, r.target == Target::Unreachable);
        let stale: Vec<Route> =
            previous.iter().filter(|old| !wanted.iter().any(|new| kind(new) == kind(old))).cloned().collect();
        self.backend.del_routes(&stale)?;
        self.journal.entries.tunnel = wanted;
        self.journal.save()?;
        self.active = Some(config.clone());
        Ok(())
    }

    fn plan(&self, config: &TunnelConfig) -> Result<Vec<Route>> {
        let into_tunnel = |dest: IpNet| Route {
            dest,
            target: Target::Dev {
                dev: config.dev.clone(),
                gateway: config
                    .gateways
                    .iter()
                    .find(|g| self.backend.tunnel_needs_gateway() && g.is_ipv4() == dest.addr().is_ipv4())
                    .copied(),
            },
        };
        let ipv6 = self.backend.ipv6_available();
        // Two halves beat the existing default route without replacing it.
        let halves = |v6: bool| if v6 { ["::/1", "8000::/1"] } else { ["0.0.0.0/1", "128.0.0.0/1"] };
        let halves = |v6| halves(v6).map(|n| n.parse::<IpNet>().expect("constant"));

        let mut plan: Vec<Route> = Vec::new();
        if config.full_ipv4 {
            plan.extend(halves(false).map(into_tunnel));
        }
        if ipv6 && config.full_ipv6 {
            plan.extend(halves(true).map(into_tunnel));
        } else if ipv6 && config.blocks_ipv6() {
            plan.extend(halves(true).map(|dest| Route { dest, target: Target::Unreachable }));
        }
        // The interface itself only gets host addresses; see the Linux backend.
        let subnets = config.addresses.iter().filter(|a| a.prefix_len() < a.max_prefix_len());
        for dest in subnets.chain(&config.routes).filter(|r| ipv6 || r.addr().is_ipv4()) {
            plan.push(into_tunnel(dest.trunc()));
        }
        for dest in &config.excluded {
            let routes = self.backend.routes(dest.addr().is_ipv6())?;
            if let Some(direct) = direct_route(&routes, &self.dev, dest.network()) {
                plan.push(Route { dest: dest.trunc(), ..direct });
            }
        }
        // Later entries win: exclusions over pushed routes over the halves.
        let mut unique: Vec<Route> = Vec::new();
        for route in plan {
            unique.retain(|r| r.dest != route.dest);
            // A pushed route must never capture the VPN server's own address.
            if !self.journal.entries.pins.iter().any(|p| p.dest == route.dest) {
                unique.push(route);
            }
        }
        if unique.len() > MAX_ROUTES {
            bail!("the server sent {} routes; at most {MAX_ROUTES} are supported", unique.len());
        }
        // Behind every tunnel route stands one that refuses the traffic. If the
        // tunnel disappears for any reason, the system falls back to that one and
        // not to the normal network. They go in first.
        let guarded = |r: &&Route| matches!(&r.target, Target::Dev { dev, .. } if *dev == config.dev);
        let guards = unique.iter().filter(guarded).map(|r| Route { dest: r.dest, target: Target::Unreachable });
        let mut all: Vec<Route> = guards.collect();
        all.extend(unique);
        Ok(all)
    }

    fn apply_dns(&mut self, dns: &DnsConfig, full: bool) -> Result<()> {
        if dns.servers.is_empty() {
            return self.revert_dns();
        }
        let backup = match self.journal.entries.dns.clone() {
            Some(backup) if self.backend.dns_intact(&backup) => backup,
            // First use, or another program rewrote DNS: that is the new original.
            _ => {
                let backup = self.backend.dns_backup(&self.dev)?;
                self.journal.entries.dns = Some(backup.clone());
                self.journal.save()?;
                backup
            }
        };
        self.backend.dns_apply(&backup, dns, full).context("cannot apply DNS settings")
    }

    fn revert_dns(&mut self) -> Result<()> {
        if let Some(backup) = self.journal.entries.dns.clone() {
            self.backend.dns_revert(&backup).context("cannot restore DNS settings")?;
            self.journal.entries.dns = None;
        }
        Ok(())
    }

    /// Send traffic over the normal network again, keeping the session usable.
    pub fn deactivate(&mut self) -> Result<()> {
        self.active = None;
        let mut errors = Vec::new();
        if let Err(e) = self.revert_dns() {
            errors.push(e);
        }
        let tunnel = std::mem::take(&mut self.journal.entries.tunnel);
        self.journal.entries.tunnel = self.delete_all(tunnel, &mut errors);
        self.finish(errors)
    }

    /// Undo everything. Whatever fails stays in the journal for a later retry.
    pub fn teardown(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        if let Err(e) = self.deactivate() {
            errors.push(e);
        }
        self.remove_interface(&mut errors);
        let pins = std::mem::take(&mut self.journal.entries.pins);
        self.journal.entries.pins = self.delete_all(pins, &mut errors);
        self.journal.entries.engine = None;
        self.finish(errors)
    }

    /// Returns the routes that could not be deleted.
    fn delete_all(&mut self, routes: Vec<Route>, errors: &mut Vec<anyhow::Error>) -> Vec<Route> {
        match self.backend.del_routes(&routes) {
            Ok(()) => Vec::new(),
            Err(e) => {
                errors.push(e);
                routes // deleting some of them again does no harm
            }
        }
    }

    fn finish(&mut self, mut errors: Vec<anyhow::Error>) -> Result<()> {
        if let Err(e) = self.journal.save() {
            errors.push(e);
        }
        match errors.as_slice() {
            [] => Ok(()),
            all => bail!(all.iter().map(|e| format!("{e:#}")).collect::<Vec<_>>().join("; ")),
        }
    }

    /// Notice Wi-Fi/LAN switches and repair what the system removed.
    pub fn check_network(&mut self) -> Result<NetworkChange> {
        let mut change = NetworkChange::None;
        for pin in self.journal.entries.pins.clone() {
            let ip = pin.dest.addr();
            let routes = self.backend.routes(ip.is_ipv6())?;
            let Some(now) = direct_route(&routes, &self.dev, ip) else {
                continue; // offline: keep holding traffic until a network returns
            };
            let present = routes.iter().any(|r| r.ours && r.dest == pin.dest);
            if now != pin || !present {
                self.put_pin(now.clone())?;
            }
            if now != pin {
                change = NetworkChange::Moved;
            }
        }
        if let Some(config) = self.active.clone() {
            let dns_lost = self.journal.entries.dns.as_ref().is_some_and(|b| !self.backend.dns_intact(b));
            if change == NetworkChange::Moved || dns_lost || !self.routes_present()? {
                self.try_activate(&config)?;
            }
        }
        Ok(change)
    }

    fn routes_present(&self) -> Result<bool> {
        let mut kernel = self.backend.routes(false)?;
        kernel.extend(self.backend.routes(true)?);
        Ok(self.journal.entries.tunnel.iter().all(|t| {
            kernel.iter().any(|k| k.ours && k.dest == t.dest && k.unreachable == (t.target == Target::Unreachable))
        }))
    }

    /// Every DNS server in use, with where its queries go; `None` for the tunnel.
    pub fn dns_egress(&self) -> Result<Vec<(IpAddr, Option<Egress>)>> {
        let egress = |server: crate::DnsServer| {
            let way = match server.link {
                Some(dev) => (dev != self.dev).then_some(Egress::Dev(dev)),
                None => self.egress(server.address)?,
            };
            Ok((server.address, way))
        };
        self.backend.dns_servers().into_iter().map(egress).collect()
    }

    /// Where traffic to `ip` goes now; `None` for the tunnel itself.
    pub fn egress(&self, ip: IpAddr) -> Result<Option<Egress>> {
        Ok(match self.backend.egress(ip)? {
            Egress::Dev(dev) if dev == self.dev => None,
            other => Some(other),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsBackup, DnsServer, FileState, KernelRoute};
    use std::sync::{Arc, Mutex};

    /// An in-memory system that can fail, or "crash", at the Nth change.
    #[derive(Clone, Default, Debug, PartialEq)]
    struct World {
        routes: Vec<KernelRoute>,
        dns: Vec<IpAddr>,

        changes_left: Option<usize>,
        interface: Option<String>,
        no_ipv6: bool,
        killed: Vec<u32>,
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
        fn ipv6_available(&self) -> bool {
            !self.0.lock().unwrap().no_ipv6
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
            let DnsBackup::ResolvConf { original: FileState::Regular { content, .. }, .. } = backup else {
                unreachable!()
            };
            let servers = serde_json::from_str(content)?;
            self.change(|w| w.dns = servers)
        }
        fn dns_servers(&self) -> Vec<DnsServer> {
            unimplemented!()
        }
        fn egress(&self, _: IpAddr) -> Result<Egress> {
            unimplemented!()
        }
        fn kill(&mut self, p: &ProcessRef) -> Result<()> {
            self.0.lock().unwrap().killed.push(p.pid);
            Ok(())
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
        assert!(Journal::load(s.journal.clone()).unwrap().entries.is_empty());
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
                m.try_activate(&full())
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
    fn a_corrupt_journal_is_reported_not_ignored() {
        let s = Setup::new();
        std::fs::write(&s.journal, "{").unwrap();
        assert!(NetManager::new(s.fake.clone(), s.journal.clone(), "tun").is_err());
    }
}
