//! Which routes a tunnel calls for.

use super::*;

impl<B: Backend> NetManager<B> {
    pub(super) fn plan(&self, config: &TunnelConfig) -> Result<Vec<Route>> {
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
            plan.extend(direct_route_to(table(dest.addr().is_ipv6())?, &self.dev, *dest));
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

    /// Whether the network now calls for other routes, as when an interface with
    /// public addresses appears.
    pub(super) fn plan_changed(&self, config: &TunnelConfig) -> Result<bool> {
        let now = self.plan(config)?;
        let routed: HashSet<&Route> = self.journal.entries.tunnel.iter().collect();
        Ok(now.len() != routed.len() || now.iter().any(|r| !routed.contains(r)))
    }

    pub(super) fn routes_present(&self) -> Result<bool> {
        let mut kernel = self.backend.routes(false)?;
        kernel.extend(self.backend.routes(true)?);
        let ours: HashSet<_> = kernel.iter().filter(|k| k.ours).map(|k| (k.dest, k.unreachable)).collect();
        Ok(self.journal.entries.tunnel.iter().all(|t| ours.contains(&(t.dest, t.target == Target::Unreachable))))
    }
}
