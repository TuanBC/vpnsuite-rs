//! The packet filter that goes with the routes.

use super::*;

impl<B: Backend> NetManager<B> {
    /// What the packet filter should let out now; `None` while nothing is protected.
    pub(super) fn firewall(&self) -> Result<Option<Firewall>> {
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
    pub(super) fn sync_firewall(&mut self) -> Result<()> {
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

    pub(super) fn remove_firewall(&mut self) -> Result<()> {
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
}
