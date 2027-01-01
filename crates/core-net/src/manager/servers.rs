//! The ways past the tunnel to VPN servers, and looking up their names.

use super::*;

impl<B: Backend> NetManager<B> {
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
        // What the connection that follows is made from.
        if let Some(source) = self.backend.source_address(ip) {
            self.sources.insert(ip, source);
        }
        self.sync_firewall()
    }

    pub(super) fn put_pin(&mut self, route: Route) -> Result<()> {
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

    /// Remember that `host` was connected to at these addresses, for when its
    /// name cannot be looked up while traffic is protected. Only for a name
    /// that is known to lead there.
    pub fn remember_addresses(&mut self, host: &str, addresses: &[IpAddr]) -> Result<()> {
        if addresses.is_empty() || host.parse::<IpAddr>().is_ok() {
            return Ok(());
        }
        let host = plain(host);
        let mut addresses = addresses.to_vec();
        addresses.truncate(MAX_KNOWN_ADDRESSES);
        let before = self.known.clone();
        self.known.retain(|(name, _)| *name != host);
        self.known.insert(0, (host, addresses));
        self.known.truncate(MAX_KNOWN);
        match &mut self.journal.entries.protect {
            Some(protection) if before != self.known || protection.addresses != self.known => {
                protection.addresses.clone_from(&self.known);
                self.journal.save()
            }
            _ => Ok(()),
        }
    }

    /// Look up a VPN server's name while traffic is protected: in the hosts
    /// file, or past the tunnel at the name servers of the network that the
    /// computer is on now and at those that were in use before the VPN. They
    /// are open to this question only, and closed again afterwards. Where
    /// nobody answers, the addresses last connected at stand in.
    pub fn lookup(&mut self, host: &str) -> Result<Vec<IpAddr>> {
        let listed = self.backend.hosts(host);
        if !listed.is_empty() {
            return Ok(listed);
        }
        let name = plain(host);
        let known = self.known.iter().find(|(n, _)| *n == name).map(|(_, a)| a.clone()).unwrap_or_default();
        match self.ask(host) {
            Ok(found) => Ok(found),
            Err(e) if known.is_empty() => Err(e),
            Err(e) => {
                self.notes.push(format!("{e:#}; using the addresses that {name} had last time"));
                Ok(known)
            }
        }
    }

    fn ask(&mut self, host: &str) -> Result<Vec<IpAddr>> {
        let names = candidates(host, &self.search);
        if names.is_empty() {
            bail!("{host} is not a name that name servers know");
        }
        // Those of the network that the computer is on now come first: after a
        // move, the ones from before the VPN may be out of reach.
        let mut resolvers = self.backend.network_resolvers(&self.dev, self.journal.entries.dns.as_ref());
        resolvers.retain(|ip| !ip.is_unspecified() && !ip.is_multicast());
        resolvers.extend(&self.resolvers);
        let mut seen = HashSet::new();
        resolvers.retain(|ip| seen.insert(*ip));
        resolvers.truncate(MAX_RESOLVERS);
        if resolvers.is_empty() {
            bail!("no name server is known, neither now nor from before the VPN");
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
}

/// A host name as it is remembered by.
fn plain(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}
