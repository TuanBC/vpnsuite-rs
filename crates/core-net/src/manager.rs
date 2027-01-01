use crate::dns::candidates;
use crate::journal::{Journal, ProcessRef};
use crate::path::direct_route;
use crate::{
    Backend, DnsBackup, DnsConfig, Egress, Firewall, Helper, KernelRoute, Route, Server, Target, TunnelConfig, is_local,
};
use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use std::cell::OnceCell;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;

/// Outcome of [`NetManager::check_network`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkChange {
    None,
    /// The server is now reached another way; the session should reconnect.
    Moved,
}

/// A route of someone else that goes past the tunnel into protected space.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Intrusion {
    pub net: IpNet,
    pub dev: String,
    /// A public network that a link claims as its own, rather than a route
    /// through a gateway.
    pub claimed: bool,
}

/// As many as are reported.
const MAX_INTRUSIONS: usize = 16;

/// More than any real network pushes, and few enough to apply quickly.
const MAX_ROUTES: usize = 1000;
/// A tunnel has one address of each family; a WireGuard profile may list a few.
const MAX_ADDRESSES: usize = 64;
/// Name servers, search domains and split domains together.
const MAX_DNS_ENTRIES: usize = 256;
/// Servers that can be excepted from the tunnel at once: more than the peers a
/// profile may name, and few enough that a flood of addresses opens little.
const MAX_PINS: usize = 128;
/// Public networks on the local link that are pulled into a full tunnel.
const MAX_PUBLIC_LINKS: usize = 32;
/// Name servers asked for a VPN server's address.
const MAX_RESOLVERS: usize = 3;
/// Networks on local links that get refusing routes of their own when the user
/// asks for them to be refused. The filter refuses all of them, however many.
const MAX_LOCAL_ROUTED: usize = 32;
/// What belongs to the local link without being one of its networks: link-local
/// addresses, multicast and broadcast.
const LINK: [&str; 5] = ["169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fe80::/10", "ff00::/8"];

/// See [`NetManager::access`].
pub struct Access {
    helper: Helper,
    ports: Vec<(u16, bool)>,
    local: bool,
}

impl Access {
    /// Whether the local network was reachable.
    pub fn allows_local(&self) -> bool {
        self.local
    }
}

pub struct NetManager<B: Backend> {
    backend: B,
    journal: Journal,
    dev: String,
    active: Option<TunnelConfig>,
    helper: Helper,
    /// Ports of the current session's servers, with whether they are TCP.
    ports: Vec<(u16, bool)>,
    /// The filter as last installed by this process.
    installed: Option<Firewall>,
    /// At the last look there was no way to any server.
    offline: bool,
    /// The network moved, and the caller has not been told yet.
    moved: bool,
    /// The name servers in use before the tunnel changed them.
    resolvers: Vec<IpAddr>,
    /// The search domains of that time.
    search: Vec<String>,
    /// Those being asked right now.
    lookups: Vec<IpAddr>,
    /// Those among them that are pinned for the question only: no VPN server.
    asked_only: HashSet<IpNet>,
    /// Whether the local network stays reachable while traffic is protected.
    allow_local: bool,
}

impl<B: Backend> NetManager<B> {
    /// Call [`Self::recover`] before anything else.
    pub fn new(backend: B, journal_path: PathBuf, dev: &str) -> Result<Self> {
        Ok(Self {
            backend,
            journal: Journal::load(journal_path)?,
            dev: dev.to_owned(),
            active: None,
            helper: Helper::default(),
            ports: Vec::new(),
            installed: None,
            resolvers: Vec::new(),
            offline: false,
            moved: false,
            search: Vec::new(),
            lookups: Vec::new(),
            asked_only: HashSet::new(),
            allow_local: true,
        })
    }

    /// Who will speak to the servers, and on which ports (`true` for TCP). Call
    /// for each new session.
    pub fn set_server_access(&mut self, helper: Helper, mut ports: Vec<(u16, bool)>) {
        ports.sort_unstable();
        ports.dedup();
        self.helper = helper;
        self.ports = ports;
    }

    /// Whether the local network stays reachable. Call for each new session; it
    /// applies from the next change to routes or filter.
    pub fn set_local_access(&mut self, allow: bool) {
        self.allow_local = allow;
    }

    /// What was last set with [`Self::set_server_access`] and
    /// [`Self::set_local_access`], to go back to if a new session does not start.
    pub fn access(&self) -> Access {
        Access { helper: self.helper.clone(), ports: self.ports.clone(), local: self.allow_local }
    }

    pub fn restore_access(&mut self, access: Access) {
        (self.helper, self.ports, self.allow_local) = (access.helper, access.ports, access.local);
    }

    /// Whether some server still has its way past the tunnel.
    pub fn has_pins(&self) -> bool {
        !self.journal.entries.pins.is_empty()
    }

    /// The networks on local links to refuse; none if they are allowed.
    fn local_nets(&self) -> Result<Vec<IpNet>> {
        if self.allow_local { Ok(Vec::new()) } else { self.link_nets() }
    }

    /// The networks on local links. Those to containers, virtual machines and
    /// other tunnels are not the local network. Link-local ones are left to the
    /// filter: routes to them would get in the way of neighbor discovery and
    /// DHCPv6.
    fn link_nets(&self) -> Result<Vec<IpNet>> {
        let others = self.backend.neighbors(&self.dev)?;
        let apart = |dev: &str| others.inside.iter().any(|d| d == dev) || others.routed.iter().any(|(_, d)| d == dev);
        let mut nets = Vec::new();
        for v6 in [false, true] {
            nets.extend(
                self.backend
                    .routes(v6)?
                    .into_iter()
                    .filter(|r| !r.ours && !r.unreachable && r.gateway.is_none())
                    .filter(|r| r.dev != self.dev && !apart(&r.dev))
                    .map(|r| r.dest.trunc())
                    .filter(|net| (8..net.max_prefix_len()).contains(&net.prefix_len()))
                    .filter(|net| !net.addr().is_multicast() && !net.addr().is_loopback() && !link_local(net)),
            );
        }
        nets.sort();
        nets.dedup();
        Ok(nets)
    }

    /// Those of `links` where a route that refuses a router is not kept. Where
    /// the local network is allowed, only private ones: public addresses that a
    /// link claims stay refused.
    fn yielding(&self, mut links: Vec<IpNet>) -> Vec<IpNet> {
        if self.allow_local {
            links.retain(is_local);
        }
        links
    }

    /// The routers that other routes go through. They must keep a route that
    /// leads to them, or the system rejects those routes.
    fn next_hops(&self) -> Result<Vec<IpAddr>> {
        let mut hops = Vec::new();
        for v6 in [false, true] {
            hops.extend(self.backend.routes(v6)?.into_iter().filter(|r| !r.ours).filter_map(|r| r.gateway));
        }
        hops.sort();
        hops.dedup();
        Ok(hops)
    }

    /// On another network, a router can be where the old one had an ordinary
    /// neighbor. Refusing routes to it have to go before anything can be routed
    /// through it; the filter refuses the router's own addresses all the same.
    fn open_next_hops(&mut self) -> Result<()> {
        // Also where the local network is allowed: the VPN's name servers and
        // subnet may have routes in it, which a router of another network now
        // needs out of the way.
        let links = self.link_nets();
        // Refusing them needs to know them; allowing them does not.
        let links = if self.allow_local { links.unwrap_or_default() } else { links? };
        let local = self.yielding(links);
        if local.is_empty() {
            return Ok(());
        }
        let hops = self.next_hops()?;
        let in_the_way = |r: &Route| {
            r.target == Target::Unreachable
                && local.iter().any(|net| net.contains(&r.dest))
                && hops.iter().any(|hop| r.dest.contains(hop))
        };
        let (gone, keep): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.journal.entries.tunnel).into_iter().partition(in_the_way);
        self.journal.entries.tunnel = keep;
        if gone.is_empty() {
            return Ok(());
        }
        let mut errors = Vec::new();
        let left = self.delete_all(gone, &mut errors);
        self.journal.entries.tunnel.extend(left);
        self.finish(errors)
    }

    /// What the packet filter should let out now; `None` while nothing is protected.
    fn firewall(&self) -> Result<Option<Firewall>> {
        let tunnel = &self.journal.entries.tunnel;
        let mut refused: Vec<IpNet> =
            tunnel.iter().filter(|r| r.target == Target::Unreachable).map(|r| r.dest).collect();
        if refused.is_empty() {
            return Ok(None);
        }
        let full = halves(false).iter().all(|half| refused.contains(half));
        // IPv6 has no business outside a full tunnel, whether or not the system
        // seemed to have it when the routes were made.
        if full {
            refused.extend(halves(true).into_iter().filter(|half| !tunnel.iter().any(|r| r.dest == *half)));
        }
        // Not knowing them leaves the refusing routes, and the ranges below.
        let local_nets = self.local_nets();
        let known = local_nets.is_ok();
        let mut local_refused = local_nets.unwrap_or_default();
        if !self.allow_local {
            local_refused.extend(LINK.iter().map(|n| n.parse::<IpNet>().expect("constant")));
        }
        let excluded = tunnel.iter().filter_map(|r| match &r.target {
            Target::Dev { dev, .. } if *dev != self.dev => Some((r.dest, dev.clone())),
            _ => None,
        });
        // A blocked local network must not be opened again, neither by a wider
        // exception nor by the addresses on the links. Where it is not known,
        // no exception is safe.
        let excluded = excluded
            .filter(|_| known)
            .flat_map(|(net, dev)| without(net, &local_refused).into_iter().map(move |part| (part, dev.clone())));
        // Not knowing them must not leave the filter out: it only refuses more.
        // With the local network blocked, containers and other tunnels, which
        // are not part of it, have rules of their own.
        let local = if self.allow_local { self.backend.local_networks().unwrap_or_default() } else { Vec::new() };
        let local = local.into_iter().filter(|(net, dev)| *dev != self.dev && is_local(net));
        let mut others = self.backend.neighbors(&self.dev).unwrap_or_default();
        others.inside.sort();
        others.bridges.sort();
        let mut direct: Vec<(IpNet, String)> = excluded.chain(local).chain(others.routed).collect();
        direct.sort();
        direct.dedup();
        let mut servers: Vec<Server> = self
            .journal
            .entries
            .pins
            .iter()
            .filter(|pin| !self.asked_only.contains(&pin.dest))
            .flat_map(|pin| self.ports.iter().map(|&(port, tcp)| Server { ip: pin.dest.addr(), port, tcp }))
            .collect();
        servers.sort();
        servers.dedup();
        let (lookups, helper) = (self.lookups.clone(), self.helper.clone());
        let (tunnel, block_dns, inside, bridges) = (self.dev.clone(), full, others.inside, others.bridges);
        let local = local_refused;
        Ok(Some(Firewall { tunnel, refused, direct, servers, lookups, block_dns, helper, local, inside, bridges }))
    }

    /// Bring the packet filter in line with the routes.
    fn sync_firewall(&mut self) -> Result<()> {
        let Some(wanted) = self.firewall()? else { return self.remove_firewall() };
        if self.installed.as_ref() == Some(&wanted) && self.backend.firewall_intact() {
            return Ok(());
        }
        self.installed = None;
        let before = self.journal.entries.firewall;
        self.journal.entries.firewall = true;
        self.journal.save()?;
        if let Err(e) = self.backend.set_firewall(&wanted) {
            // It is all or nothing: with none before, there is none now, and
            // nothing to remove where removing may not work either.
            self.journal.entries.firewall = before;
            self.journal.save()?;
            return Err(e.context("cannot set up the firewall"));
        }
        self.installed = Some(wanted);
        Ok(())
    }

    fn remove_firewall(&mut self) -> Result<()> {
        self.installed = None;
        if self.journal.entries.firewall {
            self.backend.remove_firewall().context("cannot remove the firewall rules")?;
            self.journal.entries.firewall = false;
            self.journal.save()?;
        }
        Ok(())
    }

    /// Repair what must hold while traffic is refused and there is no tunnel.
    pub fn check_blocked(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        if !self.routes_present().unwrap_or(false) {
            let refusing: Vec<Route> =
                self.journal.entries.tunnel.iter().filter(|r| r.target == Target::Unreachable).cloned().collect();
            errors.extend(self.backend.put_routes(&refusing).err());
        }
        // Also if a route cannot be added: the filter refuses that traffic.
        errors.extend(self.sync_firewall().err());
        report(errors)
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
        // A move that was still due concerned the session that is gone.
        self.moved = false;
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
        if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast()) {
            bail!("{ip} cannot be a VPN server");
        }
        let routes = self.backend.routes(ip.is_ipv6())?;
        let route = direct_route(&routes, &self.dev, ip).ok_or_else(|| anyhow!("no network route to {ip}"))?;
        let pins = &self.journal.entries.pins;
        if pins.len() >= MAX_PINS && !pins.iter().any(|p| p.dest == route.dest) {
            let oldest = self.journal.entries.pins[0].clone();
            self.backend.del_routes(std::slice::from_ref(&oldest))?;
            self.journal.entries.pins.remove(0);
            self.journal.save()?;
        }
        self.open_next_hops()?;
        self.put_pin(route)?;
        self.sync_firewall()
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
        if let Err(e) = self.sync_firewall() {
            errors.push(e);
        }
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
            Ok(None) => error,
            Ok(Some(_)) => error.context("all traffic is refused instead"),
            Err(e) => error.context(format!("blocking also failed: {e:#}")),
        })
    }

    /// Refuse what `config` sends into the tunnel, although there is no tunnel.
    /// Ends with [`Self::teardown`].
    ///
    /// A server chose the configuration, so it may be impossible to apply. Then
    /// all traffic is refused instead, and the reason is returned.
    pub fn block(&mut self, config: &TunnelConfig) -> Result<Option<anyhow::Error>> {
        let added = self.plan(config).and_then(|mut plan| {
            // The interface may be gone, so only what does not need it.
            plan.retain(|r| !matches!(&r.target, Target::Dev { dev, .. } if *dev == config.dev));
            self.add_routes(plan)
        });
        let Err(reason) = added else { return self.hold().map(|()| None) };
        match self.block_all() {
            Ok(()) => Ok(Some(reason)),
            Err(e) => Err(e.context(format!("{reason:#}"))),
        }
    }

    /// Refuse everything that leaves the local network, whatever any server
    /// said. For when what should be refused cannot be told or applied. Ends
    /// with [`Self::teardown`].
    pub fn block_all(&mut self) -> Result<()> {
        let refuse = |dest| Route { dest, target: Target::Unreachable };
        let mut plan = halves(false).map(refuse).to_vec();
        if self.backend.ipv6_available() || self.backend.ipv6_exposed() {
            plan.extend(halves(true).map(refuse));
        }
        let hops = self.next_hops().unwrap_or_default();
        for net in self.local_nets().unwrap_or_default().into_iter().take(MAX_LOCAL_ROUTED) {
            plan.extend(around(net, &hops).into_iter().map(refuse));
        }
        let mut errors: Vec<anyhow::Error> = self.add_routes(plan).err().into_iter().collect();
        errors.extend(self.hold().err());
        report(errors)
    }

    /// Journal and add routes, keeping those that are there already.
    fn add_routes(&mut self, routes: Vec<Route>) -> Result<()> {
        let previous = std::mem::take(&mut self.journal.entries.tunnel);
        let listed: HashSet<&Route> = routes.iter().collect();
        self.journal.entries.tunnel = routes.clone();
        self.journal.entries.tunnel.extend(previous.into_iter().filter(|r| !listed.contains(r)));
        self.journal.save()?;
        self.backend.put_routes(&routes)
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
        if let Err(e) = self.sync_firewall() {
            errors.push(e);
        }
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
        let before = self.journal.entries.interface.replace(self.dev.clone());
        self.journal.save()?;
        let result = self.backend.create_wireguard(&self.dev);
        if result.is_err() {
            // An interface that was recorded already still has to be removed.
            self.journal.entries.interface = before;
            self.journal.save()?;
        }
        result
    }

    /// See [`Backend::captive_portal`].
    pub fn captive_portal(&self) -> bool {
        self.backend.captive_portal()
    }

    /// Whether the name servers of the active tunnel answer for the whole
    /// system, because it cannot send only some names to them.
    pub fn dns_cannot_split(&self) -> bool {
        matches!(self.journal.entries.dns, Some(DnsBackup::ResolvConf { .. }))
    }

    /// Whether `config` may be applied at all: it is for this program's own
    /// interface, and no longer than any real server makes it. Part of it was
    /// chosen by the server and passed on by a helper that may be lying.
    pub fn accept(&self, config: &TunnelConfig) -> Result<()> {
        if config.dev != self.dev {
            bail!("the session names another network interface than {}", self.dev);
        }
        let asked = config.addresses.len() + config.routes.len() + config.excluded.len();
        if asked > MAX_ROUTES {
            bail!("the server sent {asked} routes; at most {MAX_ROUTES} are supported");
        }
        if config.addresses.len() > MAX_ADDRESSES || config.gateways.len() > MAX_ADDRESSES {
            bail!("the server sent more than {MAX_ADDRESSES} addresses");
        }
        let dns = &config.dns;
        if dns.servers.len() + dns.search.len() + dns.split_domains.len() > MAX_DNS_ENTRIES {
            bail!("the server sent more than {MAX_DNS_ENTRIES} name servers and domains");
        }
        Ok(())
    }

    /// Set addresses only, leaving traffic alone. For sessions that come up
    /// while paused.
    pub fn configure_interface(&mut self, config: &TunnelConfig) -> Result<()> {
        self.accept(config)?;
        self.backend.configure_interface(config)
    }

    fn try_activate(&mut self, config: &TunnelConfig) -> Result<()> {
        self.accept(config)?;
        self.backend.configure_interface(config).context("cannot configure the tunnel interface")?;

        let wanted = self.plan(config)?;
        let previous = self.journal.entries.tunnel.clone();
        let mut both = wanted.clone();
        let listed: HashSet<&Route> = wanted.iter().collect();
        both.extend(previous.iter().filter(|r| !listed.contains(r)).cloned());
        self.journal.entries.tunnel = both;
        self.journal.save()?;
        self.backend.put_routes(&wanted)?;
        // While DNS is untouched: these can still be asked when the tunnel is
        // down and the system's own lookups lead into it.
        if self.journal.entries.dns.is_none() {
            let servers = self.backend.dns_servers();
            self.resolvers = servers.into_iter().map(|s| s.address).filter(|ip| !ip.is_unspecified()).collect();
            self.resolvers.truncate(MAX_RESOLVERS);
            self.search = self.backend.search_domains();
        }
        // Before the stale routes go: should this fail, more stays refused.
        self.apply_dns(&config.dns, config.full_ipv4)?;
        let kind = |r: &Route| (r.dest, r.target == Target::Unreachable);
        let kept: HashSet<_> = wanted.iter().map(kind).collect();
        let stale: Vec<Route> = previous.iter().filter(|old| !kept.contains(&kind(old))).cloned().collect();
        self.backend.del_routes(&stale)?;
        self.journal.entries.tunnel = wanted;
        self.journal.save()?;
        self.sync_firewall()?;
        self.active = Some(config.clone());
        Ok(())
    }

    fn plan(&self, config: &TunnelConfig) -> Result<Vec<Route>> {
        // Counted first: a server must not make us do work without bound.
        let asked = config.addresses.len() + config.routes.len() + config.excluded.len();
        if asked > MAX_ROUTES {
            bail!("the server sent {asked} routes; at most {MAX_ROUTES} are supported");
        }
        // Each family's table is read once, and only if needed.
        let tables: [OnceCell<Vec<KernelRoute>>; 2] = Default::default();
        let table = |v6: bool| -> Result<&Vec<KernelRoute>> {
            let cell = &tables[usize::from(v6)];
            Ok(match cell.get() {
                Some(routes) => routes,
                None => {
                    let routes = self.backend.routes(v6)?;
                    cell.get_or_init(|| routes)
                }
            })
        };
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
        // Whether the tunnel can carry IPv6, and whether anything could send it
        // past the tunnel. The second can be true without the first.
        let ipv6 = self.backend.ipv6_available();
        let exposed = ipv6 || self.backend.ipv6_exposed();
        // What a full tunnel does not carry is refused.
        let refuse_v6 = !(ipv6 && config.full_ipv6) && (config.blocks_ipv6() || config.full_ipv6);
        let refuse = |dest| Route { dest, target: Target::Unreachable };
        let mut plan: Vec<Route> = Vec::new();
        // A connected network beats everything less specific, so its refusal
        // comes in parts of it. One that the server routes into the tunnel goes
        // there instead. Later entries win.
        let links = self.link_nets();
        // Refusing them needs to know them; allowing them does not.
        let links = if self.allow_local { links.unwrap_or_default() } else { links? };
        let local = if self.allow_local { &[][..] } else { &links[..] };
        let hops = if links.is_empty() { Vec::new() } else { self.next_hops()? };
        let subnets = config.addresses.iter().filter(|a| a.prefix_len() < a.max_prefix_len());
        // The VPN's name servers where the local network has the same addresses,
        // whether it is allowed or not: a system without a resolver per link
        // would ask the local network for them, which a full tunnel refuses.
        let on_link = |dest: &IpNet| links.iter().any(|net| net.contains(dest));
        let servers = config.dns.servers.iter().map(|&ip| IpNet::from(ip)).filter(on_link);
        // What the VPN's side needs in the tunnel: its routes, its own subnet and those.
        let theirs: Vec<IpNet> = servers
            .clone()
            .chain(subnets.clone().chain(&config.routes).map(IpNet::trunc))
            .filter(|dest| ipv6 || dest.addr().is_ipv4())
            .collect();
        for (i, net) in local.iter().enumerate() {
            if theirs.iter().any(|t| t.contains(net)) {
                plan.extend(around(*net, &hops).into_iter().map(into_tunnel));
            } else if i < MAX_LOCAL_ROUTED {
                // The filter refuses the rest as well.
                let parts = around(*net, &hops).into_iter().flat_map(|part| without(part, &theirs));
                plan.extend(parts.map(refuse));
            }
        }
        // An allowed local network that is the VPN's own subnet as well: the
        // link's route could win over an equal one, so in parts, which also
        // leave the routers alone.
        let mut taken: Vec<IpNet> = servers.clone().filter(|s| ipv6 || s.addr().is_ipv4()).collect();
        plan.extend(taken.iter().copied().map(into_tunnel));
        if self.allow_local {
            let same = subnets.clone().map(IpNet::trunc).filter(|s| links.contains(s));
            for net in same.filter(|s| ipv6 || s.addr().is_ipv4()) {
                let parts = around(net, &hops);
                taken.extend(&parts);
                plan.extend(parts.into_iter().map(into_tunnel));
            }
        }
        if config.full_ipv4 {
            plan.extend(halves(false).map(into_tunnel));
        }
        if ipv6 && config.full_ipv6 {
            plan.extend(halves(true).map(into_tunnel));
        } else if exposed && refuse_v6 {
            plan.extend(halves(true).map(refuse));
        }
        // A network on the local link is more specific than those halves and
        // would be reached directly. Only private ones are local: what else the
        // link claims goes the way of everything else, in halves of its own.
        for v6 in [false, true] {
            let tunneled = if v6 { ipv6 && config.full_ipv6 } else { config.full_ipv4 };
            let refused = v6 && exposed && refuse_v6;
            if !tunneled && !refused {
                continue;
            }
            for net in self.public_links(table(v6)?) {
                for half in net.subnets(net.prefix_len() + 1).into_iter().flatten() {
                    plan.push(match tunneled {
                        true => into_tunnel(half),
                        false => refuse(half),
                    });
                }
            }
        }
        // The interface itself only gets host addresses; see the Linux backend.
        for dest in subnets.chain(&config.routes) {
            if ipv6 || dest.addr().is_ipv4() {
                plan.push(into_tunnel(dest.trunc()));
            } else if exposed {
                plan.push(refuse(dest.trunc()));
            }
        }
        for dest in &config.excluded {
            // The user's refusal of the local network wins over an exception.
            if local.iter().any(|net| net.contains(dest)) || !self.allow_local && link_local(dest) {
                continue;
            }
            if let Some(direct) = direct_route(table(dest.addr().is_ipv6())?, &self.dev, dest.network()) {
                plan.push(Route { dest: dest.trunc(), ..direct });
            }
        }
        // Later entries win: exclusions over pushed routes over the halves. And
        // a pushed route must never capture the VPN server's own address.
        let pins: HashSet<IpNet> = self.journal.entries.pins.iter().map(|p| p.dest).collect();
        let mut seen = HashSet::new();
        let mut unique: Vec<Route> =
            plan.into_iter().rev().filter(|r| !pins.contains(&r.dest) && seen.insert(r.dest)).collect();
        unique.reverse();
        if unique.len() > MAX_ROUTES {
            bail!("the server sent {} routes; at most {MAX_ROUTES} are supported", unique.len());
        }
        // Behind every tunnel route stands one that refuses the traffic. If the
        // tunnel disappears for any reason, the system falls back to that one and
        // not to the normal network. They go in first.
        let guarded = |r: &&Route| matches!(&r.target, Target::Dev { dev, .. } if *dev == config.dev);
        // Except over a router on the local link: `open_next_hops` takes such a
        // route away again at every look. Where that network is refused, the
        // filter refuses the router's addresses all the same.
        let yielding = self.yielding(links.clone());
        let leads_home = |r: &&Route| {
            let yields = yielding.iter().any(|net| net.contains(&r.dest)) || taken.contains(&r.dest);
            !(yields && hops.iter().any(|hop| r.dest.contains(hop)))
        };
        let guards = unique.iter().filter(guarded).filter(leads_home);
        let guards = guards.map(|r| Route { dest: r.dest, target: Target::Unreachable });
        let mut all: Vec<Route> = guards.collect();
        all.extend(unique);
        Ok(all)
    }

    /// Networks on a link, other than the tunnel, that are neither private nor
    /// meant for the link only.
    fn public_links(&self, routes: &[KernelRoute]) -> Vec<IpNet> {
        let mut nets: Vec<IpNet> = routes
            .iter()
            .filter(|r| !r.ours && !r.unreachable && r.gateway.is_none() && r.dev != self.dev)
            .map(|r| r.dest.trunc())
            // Shorter than /8 is a default route by another name.
            .filter(|net| (8..net.max_prefix_len()).contains(&net.prefix_len()))
            .filter(|net| !is_local(net) && !net.addr().is_multicast() && !net.addr().is_loopback())
            .collect();
        nets.sort();
        nets.dedup();
        nets.truncate(MAX_PUBLIC_LINKS);
        nets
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
        if let Err(e) = self.remove_firewall() {
            errors.push(e);
        }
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
        self.offline = false;
        self.moved = false;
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
        report(errors)
    }

    /// Notice Wi-Fi/LAN switches and repair what the system removed.
    ///
    /// A move that is noticed stays due until it has been returned, also if
    /// applying the tunnel again fails now.
    pub fn check_network(&mut self) -> Result<NetworkChange> {
        let (mut pins, mut unreachable) = (0, 0);
        self.open_next_hops()?;
        for pin in self.journal.entries.pins.clone() {
            pins += 1;
            let ip = pin.dest.addr();
            let routes = self.backend.routes(ip.is_ipv6())?;
            let Some(now) = direct_route(&routes, &self.dev, ip) else {
                unreachable += 1;
                continue; // keep holding traffic until a network returns
            };
            let present = routes.iter().any(|r| r.ours && r.dest == pin.dest);
            // Before the journal takes the new route, after which it is not news.
            self.moved |= now != pin;
            if now != pin || !present {
                self.put_pin(now.clone())?;
            }
        }
        // Another network can look just like the one before, with the same
        // interface and gateway. That the server could not be reached in between
        // is then the only sign of it. One server of several out of reach, as an
        // IPv6 address when a network has no IPv6, says nothing of the kind.
        if pins > 0 && unreachable == pins {
            self.offline = true;
        } else if std::mem::take(&mut self.offline) {
            self.moved = true;
        }
        if let Some(config) = self.active.clone() {
            let dns_lost = self.journal.entries.dns.as_ref().is_some_and(|b| !self.backend.dns_intact(b));
            if self.moved || dns_lost || !self.routes_present()? || self.plan_changed(&config)? {
                if let Err(error) = self.try_activate(&config) {
                    // The filter is not to wait for the rest to work again.
                    return Err(match self.sync_firewall() {
                        Ok(()) => error,
                        Err(e) => error.context(format!("{e:#}")),
                    });
                }
            } else {
                self.sync_firewall()?;
            }
        }
        Ok(if std::mem::take(&mut self.moved) { NetworkChange::Moved } else { NetworkChange::None })
    }

    /// Whether the network now calls for other routes, as when an interface with
    /// public addresses appears.
    fn plan_changed(&self, config: &TunnelConfig) -> Result<bool> {
        let now = self.plan(config)?;
        let routed: HashSet<&Route> = self.journal.entries.tunnel.iter().collect();
        Ok(now.len() != routed.len() || now.iter().any(|r| !routed.contains(r)))
    }

    fn routes_present(&self) -> Result<bool> {
        let mut kernel = self.backend.routes(false)?;
        kernel.extend(self.backend.routes(true)?);
        let ours: HashSet<_> = kernel.iter().filter(|k| k.ours).map(|k| (k.dest, k.unreachable)).collect();
        Ok(self.journal.entries.tunnel.iter().all(|t| ours.contains(&(t.dest, t.target == Target::Unreachable))))
    }

    /// Look up a VPN server's name while traffic is protected: in the hosts
    /// file, or past the tunnel at the name servers that were in use before it.
    /// They are open to this question only, and closed again afterwards.
    pub fn lookup(&mut self, host: &str) -> Result<Vec<IpAddr>> {
        let listed = self.backend.hosts(host);
        if !listed.is_empty() {
            return Ok(listed);
        }
        let names = candidates(host, &self.search);
        if names.is_empty() {
            bail!("{host} is not a name that name servers know");
        }
        let resolvers = self.resolvers.clone();
        if resolvers.is_empty() {
            bail!("no name server is known from before the VPN");
        }
        let pinned: HashSet<IpNet> = self.journal.entries.pins.iter().map(|p| p.dest).collect();
        let asked = resolvers.iter().map(|&ip| IpNet::from(ip));
        self.asked_only = asked.filter(|net| !pinned.contains(net)).collect();
        for &server in &resolvers {
            // One that cannot be reached is found out by asking it.
            let _ = self.protect(server);
        }
        self.lookups = resolvers.clone();
        let found = self.sync_firewall().and_then(|()| {
            let mut answer = self.backend.resolve(&names[0], &resolvers);
            for name in &names[1..] {
                answer = answer.or_else(|_| self.backend.resolve(name, &resolvers));
            }
            answer
        });
        self.lookups.clear();
        let pins = self.journal.entries.pins.iter().map(|p| p.dest);
        let servers: Vec<IpAddr> = pins.filter(|net| !self.asked_only.contains(net)).map(|net| net.addr()).collect();
        let closed = self.keep_protected(&servers);
        self.asked_only.clear();
        closed?;
        found
    }

    /// Signs that a network or a program tries to get traffic past the tunnel:
    /// routes that are more specific than ours (as in "TunnelVision"), and
    /// public addresses claimed to be on the local link.
    pub fn intrusions(&self) -> Result<Vec<Intrusion>> {
        let Some(filter) = &self.installed else { return Ok(Vec::new()) };
        let pins = &self.journal.entries.pins;
        let mut found = Vec::new();
        for v6 in [false, true] {
            let routes = self.backend.routes(v6)?;
            let foreign = routes.iter().filter(|r| !r.ours && !r.unreachable && r.dev != self.dev);
            for route in foreign {
                let net = route.dest.trunc();
                let addr = net.addr();
                let protected = filter.refused.iter().any(|n| n.contains(&net) && n.prefix_len() <= net.prefix_len());
                let link_only = addr.is_multicast()
                    || addr.is_loopback()
                    || matches!(addr, IpAddr::V4(v4) if v4.is_broadcast())
                    || route.gateway.is_none() && is_local(&net);
                let expected = filter.direct.iter().any(|(d, _)| d.contains(&net))
                    || is_local(&net) && filter.inside.contains(&route.dev)
                    || pins.iter().any(|p| p.dest == net);
                if !protected || link_only || expected {
                    continue;
                }
                // Addresses of our own in a network that is already reported.
                let host = net.prefix_len() == net.max_prefix_len();
                let in_subnet = |s: &KernelRoute| {
                    s.dev == route.dev && s.gateway.is_none() && s.dest.prefix_len() < s.dest.max_prefix_len()
                };
                if host && route.gateway.is_none() && routes.iter().any(|s| in_subnet(s) && s.dest.contains(&net)) {
                    continue;
                }
                let claimed = route.gateway.is_none() && !host;
                let overruled = routes.iter().any(|o| {
                    o.ours
                        && !o.unreachable
                        && o.dev == self.dev
                        && (o.dest == net && o.metric < route.metric
                            || o.dest.prefix_len() > net.prefix_len() && net.contains(&o.dest))
                });
                // A claimed network is worth knowing about even when it has no effect.
                if claimed || !overruled {
                    found.push(Intrusion { net, dev: route.dev.clone(), claimed });
                }
            }
        }
        found.sort();
        found.dedup();
        found.truncate(MAX_INTRUSIONS);
        Ok(found)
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

/// All errors in one.
fn report(errors: Vec<anyhow::Error>) -> Result<()> {
    match errors.as_slice() {
        [] => Ok(()),
        all => bail!(all.iter().map(|e| format!("{e:#}")).collect::<Vec<_>>().join("; ")),
    }
}

fn link_local(net: &IpNet) -> bool {
    ["169.254.0.0/16", "fe80::/10"].iter().any(|n| n.parse::<IpNet>().expect("constant").contains(net))
}

/// `net` in parts that are all more specific than it, and together cover all of
/// it but the addresses in `keep`.
fn around(net: IpNet, keep: &[IpAddr]) -> Vec<IpNet> {
    let mut parts = Vec::new();
    let mut whole = vec![net];
    while let Some(next) = whole.pop() {
        let Ok(halves) = next.subnets(next.prefix_len() + 1) else { continue };
        for half in halves {
            if !keep.iter().any(|ip| half.contains(ip)) {
                parts.push(half);
            } else if half.prefix_len() < half.max_prefix_len() {
                whole.push(half);
            }
        }
    }
    parts.sort();
    parts
}

/// What is in `net` but in none of the `holes`.
fn without(net: IpNet, holes: &[IpNet]) -> Vec<IpNet> {
    if holes.iter().any(|hole| hole.contains(&net)) {
        return Vec::new();
    }
    if !holes.iter().any(|hole| net.contains(hole)) {
        return vec![net];
    }
    let halves = net.subnets(net.prefix_len() + 1).into_iter().flatten();
    halves.flat_map(|half| without(half, holes)).collect()
}

/// Two halves that together cover everything, and beat a default route.
fn halves(v6: bool) -> [IpNet; 2] {
    let halves = if v6 { ["::/1", "8000::/1"] } else { ["0.0.0.0/1", "128.0.0.0/1"] };
    halves.map(|n| n.parse().expect("constant"))
}

#[cfg(test)]
mod tests {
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
        /// Some interface has IPv6 although the tunnel cannot.
        ipv6_exposed: bool,
        killed: Vec<u32>,
        firewall: Option<Firewall>,
        local: Vec<(IpNet, String)>,
        neighbors: Neighbors,
        hosts: Vec<(String, IpAddr)>,
        search: Vec<String>,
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
            let DnsBackup::ResolvConf { original: FileState::Regular { content, .. }, .. } = backup else {
                unreachable!()
            };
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
            if host == "vpn" {
                bail!("no such name");
            }
            Ok(vec!["198.51.100.9".parse()?])
        }
        fn egress(&self, _: IpAddr) -> Result<Egress> {
            unimplemented!()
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
        let routes: Vec<(IpNet, bool)> = ours
            .iter()
            .filter_map(|r| r.split_once(' '))
            .map(|(net, to)| (net.parse().unwrap(), to == "block"))
            .collect();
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
        assert!(NetManager::new(s.fake.clone(), s.journal.clone(), "tun").is_err());
    }
}
