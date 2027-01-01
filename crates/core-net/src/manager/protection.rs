//! Keeping traffic protected across a restart of the service or the computer.

use super::*;
use std::net::IpAddr;

impl<B: Backend> NetManager<B> {
    /// Name the profile that protection is for, from here on.
    pub fn protect_for(&mut self, profile: &str) -> Result<()> {
        profile.clone_into(&mut self.profile);
        match &mut self.journal.entries.protect {
            Some(protection) if protection.profile != profile => {
                profile.clone_into(&mut protection.profile);
                self.journal.save()
            }
            _ => Ok(()),
        }
    }

    /// Record that traffic is to be protected, before it is or while it is not:
    /// as when the tunnel of a timed pause is to be refused if the session ends.
    /// What there is on record already stays.
    pub fn keep_protection(&mut self, config: Option<&TunnelConfig>) -> Result<()> {
        if self.journal.entries.protect.is_some() || !self.backend.keeps_protection() {
            return Ok(());
        }
        // Without a plan, everything is refused.
        let plan = config.and_then(|c| self.plan(c).ok()).unwrap_or_default();
        self.journal.entries.protect = Some(self.protection(&plan));
        self.journal.save()
    }

    fn protection(&self, routes: &[Route]) -> Protection {
        Protection {
            profile: self.profile.clone(),
            local: self.allow_local,
            refused: routes.iter().filter(|r| r.target == Target::Unreachable).map(|r| r.dest).collect(),
            resolvers: self.resolvers.clone(),
            search: self.search.clone(),
            addresses: self.known.clone(),
        }
    }

    /// Bring what is on record in line with the routes. The caller saves the
    /// journal, before it changes anything.
    pub(super) fn note_protection(&mut self) {
        let refuses = self.journal.entries.tunnel.iter().any(|r| r.target == Target::Unreachable);
        if refuses && self.backend.keeps_protection() {
            self.journal.entries.protect = Some(self.protection(&self.journal.entries.tunnel));
        }
    }

    /// At start: hold traffic again if an earlier run, or the computer before it
    /// restarted, left it protected. Returns the identifier of the profile, and
    /// what could not be put back. `None`: there is nothing to hold, and
    /// [`Self::recover`] applies.
    pub fn restore_protection(&mut self) -> Option<(String, Result<()>)> {
        if !self.backend.keeps_protection() {
            return None;
        }
        let protection = match &self.journal.entries.protect {
            Some(protection) => protection.clone(),
            // A journal that was lost says nothing, but refusing routes of ours
            // that are still there do.
            None if self.journal.entries.sweep => {
                let ours = |ipv6| self.backend.routes(ipv6).unwrap_or_default().into_iter();
                let left = ours(false).chain(ours(true)).filter(|r| r.ours && r.unreachable);
                let refused: Vec<IpNet> = left.map(|r| r.dest).collect();
                if refused.is_empty() {
                    return None;
                }
                Protection { refused, ..Default::default() }
            }
            None => return None,
        };
        let profile = protection.profile.clone();
        Some((profile, self.hold_again(protection)))
    }

    fn hold_again(&mut self, protection: Protection) -> Result<()> {
        let mut errors = Vec::new();
        self.journal.entries.protect = Some(protection.clone());
        self.profile = protection.profile;
        self.allow_local = protection.local;
        self.known = protection.addresses;
        self.find_resolvers(protection.resolvers, protection.search);

        // What is left of the session, and its server's way past the tunnel.
        if let Some(engine) = self.journal.entries.engine.clone() {
            match self.backend.kill(&engine) {
                Ok(()) => self.journal.entries.engine = None,
                Err(e) => errors.push(e.context("cannot stop the previous VPN process")),
            }
        }
        self.remove_interface(&mut errors);
        if let Err(e) = self.backend.remove_stale_interface(&self.dev) {
            errors.push(e);
        }
        let pins = std::mem::take(&mut self.journal.entries.pins);
        self.journal.entries.pins = self.delete_all(pins, &mut errors);

        let tunnel = std::mem::take(&mut self.journal.entries.tunnel);
        let into_tunnel = |r: &Route| matches!(&r.target, Target::Dev { dev, .. } if *dev == self.dev);
        let (gone, rest): (Vec<_>, Vec<_>) = tunnel.into_iter().partition(into_tunnel);
        let left = self.delete_all(gone, &mut errors);
        let (mut refusing, excluded): (Vec<_>, Vec<_>) =
            rest.into_iter().partition(|r| r.target == Target::Unreachable);
        if refusing.is_empty() {
            refusing = protection.refused.iter().map(|&dest| Route { dest, target: Target::Unreachable }).collect();
        }
        self.journal.entries.tunnel = refusing.clone();
        self.journal.entries.tunnel.extend(excluded.iter().cloned().chain(left));
        errors.extend(self.journal.save().err());
        if refusing.is_empty() {
            errors.extend(self.block_all().err());
        } else {
            // Refusing routes need no interface, so this works before the
            // network is up.
            errors.extend(self.backend.put_routes(&refusing).err());
        }
        // The ways around the tunnel may lead through a network that is gone.
        // Without one, its traffic is refused like the rest.
        for route in excluded {
            if self.backend.put_routes(std::slice::from_ref(&route)).is_err() {
                self.journal.entries.tunnel.retain(|r| *r != route);
            }
        }
        // The filter of an earlier run is replaced, if it is still there.
        errors.extend(self.sync_firewall().err());
        self.finish(errors)
    }

    /// The name servers to ask for a server's address while traffic is held:
    /// those the system has now, unless they are the VPN's, or those from before.
    fn find_resolvers(&mut self, resolvers: Vec<IpAddr>, search: Vec<String>) {
        let ours =
            self.journal.entries.dns.as_ref().is_some_and(|backup| {
                matches!(backup, DnsBackup::ResolvConf { .. }) && self.backend.dns_intact(backup)
            });
        let now: Vec<IpAddr> = if ours {
            Vec::new()
        } else {
            let servers = self.backend.dns_servers().into_iter().map(|s| s.address);
            servers.filter(|ip| !ip.is_unspecified()).take(MAX_RESOLVERS).collect()
        };
        if now.is_empty() {
            (self.resolvers, self.search) = (resolvers, search);
        } else {
            (self.resolvers, self.search) = (now, self.backend.search_domains());
        }
    }
}
