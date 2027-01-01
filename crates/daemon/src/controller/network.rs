//! Following the network, keeping traffic held and checking for leaks.

use super::*;

/// Public resolvers, used only to ask the kernel which way it would route.
pub(super) const PROBE_V4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
pub(super) const PROBE_V6: IpAddr = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

impl<B: Backend> Controller<B> {
    /// Connections rarely outlast sleep, and finding that out takes a while:
    /// contact the server again at once. Routes and the filter stay throughout.
    pub(super) fn woke(&mut self) {
        self.log(Severity::Info, "The computer woke up");
        let now = Instant::now();
        if let Some(retry) = &mut self.retry
            && retry.due.is_some()
        {
            retry.wait = FIRST_RETRY;
            retry.due = Some(now + WAKE_SETTLE);
        }
        if let Some(s) = &mut self.session
            && s.stopping.is_none()
        {
            match (s.connected, &s.pause) {
                // Still signing in: its time to do so starts over.
                (None, _) => s.started = s.started.max(now),
                // A pause never causes a sign-in: that waits for its end.
                (Some(_), Some(_)) => s.stale = true,
                (Some(_), None) => s.backend.reconnect(),
            }
            s.next_network_check = now;
        }
        self.next_tick = now;
        if self.holding() {
            self.check_blocked();
        }
    }

    pub(super) fn note_network_change(&mut self) {
        let soon = Instant::now() + CHANGE_SETTLE;
        self.change_due = Some(self.change_seen.map_or(soon, |seen| soon.max(seen + CHANGE_GAP)));
    }

    /// Look now instead of at the next regular time, which stays as the fallback
    /// for what the system does not tell.
    pub(super) fn follow_network_change(&mut self, now: Instant) {
        self.change_due = None;
        self.change_seen = Some(now);
        // From here on a further change is news again.
        self.change_pending.store(false, Ordering::Relaxed);
        self.log(Severity::Debug, "The system reports a network change");
        match &mut self.session {
            Some(s) => {
                s.next_network_check = now;
                self.check_network(now);
            }
            None if self.blocked.is_some() => self.check_blocked(),
            None => {}
        }
    }

    pub(super) fn check_network(&mut self, now: Instant) {
        if self.session.is_some() && self.holding() {
            self.check_blocked();
        }
        let Some(s) = &mut self.session else { return };
        if s.connected.is_none() || s.stopping.is_some() || s.next_network_check > now {
            return;
        }
        s.next_network_check = now + NETWORK_CHECK_INTERVAL;
        match self.net.check_network() {
            Ok(NetworkChange::None) => {}
            Ok(NetworkChange::Moved) => {
                s.backend.reconnect();
                self.log(Severity::Info, "Network changed, reconnecting");
            }
            Err(e) => self.log(Severity::Warning, &format!("Network check failed: {e:#}")),
        }
        self.check_intrusions();
    }

    /// Say once, in the log and the status, what tries to get past the tunnel.
    pub(super) fn check_intrusions(&mut self) {
        let Ok(found) = self.net.intrusions() else { return };
        let Some(s) = &mut self.session else { return };
        if found == s.intrusions {
            return;
        }
        let new: Vec<String> = found.iter().filter(|i| !s.intrusions.contains(i)).map(intrusion).collect();
        s.details
            .warnings
            .retain(|w| w == NO_NAME_SERVER || w == ALL_LOOKUPS || w == LOCAL_LOOKUPS || w.starts_with(ROUTING));
        s.details.warnings.extend(found.iter().map(intrusion));
        s.intrusions = found;
        for message in new {
            self.log(Severity::Warning, &message);
        }
    }

    /// Whether traffic is meant to be refused right now, with no tunnel to carry it.
    pub(super) fn holding(&self) -> bool {
        self.blocked.is_some()
            || self.session.as_ref().is_some_and(|s| s.held && s.pause.is_none() && !self.net.is_active())
    }

    /// The refusing routes and the filter must outlast whatever else changes
    /// the network settings.
    pub(super) fn check_blocked(&mut self) {
        // With no session, no server needs its way out. One that did not close
        // when the session ended is tried again.
        if self.session.is_none()
            && self.net.has_pins()
            && let Err(e) = self.net.keep_protected(&[])
        {
            self.log(Severity::Error, &format!("Cannot close the server's exception: {e:#}"));
        }
        if let Err(e) = self.net.check_blocked() {
            self.log(Severity::Error, &format!("Cannot keep traffic blocked: {e:#}"));
        }
    }

    pub(super) fn leak_check(&self) -> Result<LeakReport> {
        let convert = |e: Option<vpnsuite_core_net::Egress>| match e {
            None => Egress::Tunnel,
            Some(vpnsuite_core_net::Egress::Dev(dev)) => Egress::Direct(dev),
            Some(vpnsuite_core_net::Egress::Unreachable) => Egress::Unreachable,
        };
        let ipv4 = convert(self.net.egress(PROBE_V4)?);
        let ipv6 = convert(self.net.egress(PROBE_V6)?);
        let servers = self.net.dns_egress()?.into_iter();
        let dns: Vec<_> =
            servers.map(|(server, way)| DnsEgress { server: server.to_string(), egress: convert(way) }).collect();

        let mut problems: Vec<String> = self.net.intrusions()?.iter().map(intrusion).collect();
        let full = self.session.as_ref().and_then(|s| s.tunnel.as_ref()).is_some_and(|t| t.full_ipv4);
        if self.net.is_active() && full {
            if let Egress::Direct(dev) = &ipv4 {
                problems.push(format!("IPv4 traffic leaves through {dev} instead of the tunnel"));
            }
            if let Egress::Direct(dev) = &ipv6 {
                problems.push(format!("IPv6 traffic leaves through {dev} instead of the tunnel"));
            }
            for d in &dns {
                if let Egress::Direct(dev) = &d.egress {
                    let server = &d.server;
                    problems.push(format!(
                        "DNS queries to {server} would leave through {dev} instead of the tunnel; the firewall \
                         refuses them"
                    ));
                }
            }
        } else if self.holding() {
            // A split tunnel leaves the rest alone, unless nothing is held at all,
            // which must be said.
            if let Egress::Direct(dev) = &ipv4
                && (!self.net.is_protecting() || self.net.refuses(PROBE_V4))
            {
                problems.push(format!("traffic should be blocked, but leaves through {dev}"));
            }
            if let Egress::Direct(dev) = &ipv6
                && self.net.refuses(PROBE_V6)
            {
                problems.push(format!("IPv6 traffic should be blocked, but leaves through {dev}"));
            }
        } else if !self.net.is_active() {
            if ipv4 == Egress::Tunnel || ipv6 == Egress::Tunnel {
                problems.push("traffic still enters the tunnel although the VPN is paused or off".into());
            }
            if self.net.needs_recovery() && self.session.is_none() {
                problems.push("some network settings have not been restored yet".into());
            }
        }
        if (self.net.is_active() || self.holding()) && self.net.filter_missing()? {
            problems.push(
                "the packet filter is missing or changed: the local network, where it is blocked, and programs that \
                 choose the network card themselves are not held"
                    .into(),
            );
        }
        if self.net.is_active() {
            for (net, dev, way) in self.net.excluded_astray()? {
                let way = match way {
                    None => "into the tunnel".to_owned(),
                    Some(vpnsuite_core_net::Egress::Dev(other)) => format!("through {}", printable(&other)),
                    Some(vpnsuite_core_net::Egress::Unreachable) => "nowhere".to_owned(),
                };
                let dev = printable(&dev);
                problems.push(format!("{net} is to be reached through {dev} outside the VPN, but goes {way}"));
            }
        }
        Ok(LeakReport { ipv4, ipv6, dns, problems })
    }
}

pub(super) fn intrusion(found: &Intrusion) -> String {
    let Intrusion { net, dev, claimed } = found;
    let dev = printable(dev);
    // Public addresses are what most IPv6 networks use: nothing to suspect there.
    if *claimed && net.addr().is_ipv6() {
        format!(
            "The network on {dev} uses the public IPv6 addresses {net}, as many networks do. Only private addresses \
             count as local, so these are not reached directly while connected"
        )
    } else if *claimed {
        format!("The network on {dev} claims the public addresses {net} as its own; they are not treated as local")
    } else {
        format!("A route to {net} through {dev} goes past the tunnel; the firewall refuses that traffic")
    }
}
