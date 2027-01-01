//! The local network: what is on it, and which ways stay open to it.

use super::*;

impl<B: Backend> NetManager<B> {
    /// The networks on local links to refuse; none if they are allowed.
    pub(super) fn local_nets(&self) -> Result<Vec<IpNet>> {
        if self.allow_local { Ok(Vec::new()) } else { self.link_nets() }
    }

    /// The networks on local links. Those to containers, virtual machines and
    /// other tunnels are not the local network. Link-local ones are left to the
    /// filter: routes to them would get in the way of neighbor discovery and
    /// DHCPv6.
    pub(super) fn link_nets(&self) -> Result<Vec<IpNet>> {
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
    pub(super) fn yielding(&self, mut links: Vec<IpNet>) -> Vec<IpNet> {
        if self.allow_local {
            links.retain(is_local);
        }
        links
    }

    /// The routers that other routes go through. They must keep a route that
    /// leads to them, or the system rejects those routes.
    pub(super) fn next_hops(&self) -> Result<Vec<IpAddr>> {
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
    pub(super) fn open_next_hops(&mut self) -> Result<()> {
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

    /// Networks on a link, other than the tunnel, that are neither private nor
    /// meant for the link only.
    pub(super) fn public_links(&self, routes: &[KernelRoute]) -> Vec<IpNet> {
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
}

pub(super) fn link_local(net: &IpNet) -> bool {
    ["169.254.0.0/16", "fe80::/10"].iter().any(|n| n.parse::<IpNet>().expect("constant").contains(net))
}
