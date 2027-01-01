//! Watching the network: moves, repairs and routes past the tunnel.

use super::*;

impl<B: Backend> NetManager<B> {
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
            // A new address on the same interface and gateway, as after a new DHCP
            // lease: a connection made from the old one is dead once that is gone.
            // An address that stays, as an older temporary IPv6 one does, is none.
            // The address the connection was made from stays on record until then,
            // also while another one is preferred.
            if let Some(source) = self.backend.source_address(ip) {
                let used = *self.sources.entry(ip).or_insert(source);
                if used != source && !self.backend.has_address(used) {
                    self.sources.insert(ip, source);
                    self.moved = true;
                }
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
}
