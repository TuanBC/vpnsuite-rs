//! Directing traffic into the tunnel, or refusing it.

use super::*;

impl<B: Backend> NetManager<B> {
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
    pub(super) fn add_routes(&mut self, routes: Vec<Route>) -> Result<()> {
        let previous = std::mem::take(&mut self.journal.entries.tunnel);
        let listed: HashSet<&Route> = routes.iter().collect();
        self.journal.entries.tunnel = routes.clone();
        self.journal.entries.tunnel.extend(previous.into_iter().filter(|r| !listed.contains(r)));
        self.note_protection();
        self.journal.save()?;
        self.backend.put_routes(&routes)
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

    pub(super) fn try_activate(&mut self, config: &TunnelConfig) -> Result<()> {
        self.accept(config)?;
        self.backend.configure_interface(config).context("cannot configure the tunnel interface")?;

        let wanted = self.plan(config)?;
        let previous = self.journal.entries.tunnel.clone();
        let mut both = wanted.clone();
        let listed: HashSet<&Route> = wanted.iter().collect();
        both.extend(previous.iter().filter(|r| !listed.contains(r)).cloned());
        self.journal.entries.tunnel = both;
        self.note_protection();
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
        self.note_protection();
        self.journal.save()?;
        self.sync_firewall()?;
        self.active = Some(config.clone());
        Ok(())
    }
}
