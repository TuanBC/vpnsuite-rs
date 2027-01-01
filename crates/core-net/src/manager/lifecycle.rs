//! Cleaning up: after a crash, between sessions and at the end.

use super::*;

impl<B: Backend> NetManager<B> {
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

    /// [`Self::recover`], and also remove whatever is marked as ours though the
    /// journal does not list it. For when the user asks for the network back.
    pub fn recover_all(&mut self) -> Result<bool> {
        let listed = !self.journal.entries.is_empty();
        let ours = |ipv6| self.backend.routes(ipv6).is_ok_and(|routes| routes.iter().any(|r| r.ours));
        let found = ours(false) || ours(true) || self.backend.has_firewall();
        self.journal.entries.protect = None;
        self.journal.entries.sweep = true;
        self.recover()?;
        Ok(listed || found)
    }

    /// Remove our packet filter, our routes and an interface of ours, by their
    /// marks and names alone. Only for when no session is left.
    fn sweep(&mut self, errors: &mut Vec<anyhow::Error>) {
        let before = errors.len();
        // Recorded first, so that it is done again if it is cut short. Removing
        // goes on if it cannot be.
        if let Err(e) = self.journal.save() {
            errors.push(e);
        }
        if let Err(e) = self.backend.remove_firewall() {
            errors.push(e);
        }
        for ipv6 in [false, true] {
            match self.backend.routes(ipv6) {
                Ok(routes) => {
                    let ours: Vec<Route> = routes.into_iter().filter(|r| r.ours).map(route_of).collect();
                    self.delete_all(ours, errors);
                }
                Err(e) => errors.push(e.context("cannot read the routes")),
            }
        }
        if let Err(e) = self.backend.remove_stale_interface(&self.dev) {
            errors.push(e);
        }
        if errors.len() == before {
            if self.backend.dns_orphaned() {
                self.notes.push(
                    "the name servers are still the VPN's and the original ones are not known: restart the \
                     network manager, or edit /etc/resolv.conf"
                        .into(),
                );
            }
            self.journal.entries.sweep = false;
            if let Err(e) = self.journal.save() {
                errors.push(e);
            }
        }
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
        self.sources.clear();
        let mut errors = Vec::new();
        self.remove_interface(&mut errors);
        self.finish(errors)?;
        self.keep_protected(&[])
    }

    pub(super) fn remove_interface(&mut self, errors: &mut Vec<anyhow::Error>) {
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

    /// Send traffic over the normal network again, keeping the session usable.
    pub fn deactivate(&mut self) -> Result<()> {
        let mut errors = Vec::new();
        // First of all: a crash from here on must not bring the protection back.
        if self.journal.entries.protect.take().is_some()
            && let Err(e) = self.journal.save()
        {
            errors.push(e);
        }
        self.open(errors)
    }

    /// Like [`Self::deactivate`], but the traffic is to be protected again later,
    /// so after a crash or a restart of the service it is refused.
    pub fn suspend(&mut self) -> Result<()> {
        self.open(Vec::new())
    }

    fn open(&mut self, mut errors: Vec<anyhow::Error>) -> Result<()> {
        self.active = None;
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
        self.sources.clear();
        self.journal.entries.engine = None;
        // After a damaged journal, there may be more than what it listed.
        if self.journal.entries.sweep {
            self.sweep(&mut errors);
        }
        self.finish(errors)
    }

    /// Returns the routes that could not be deleted.
    pub(super) fn delete_all(&mut self, routes: Vec<Route>, errors: &mut Vec<anyhow::Error>) -> Vec<Route> {
        match self.backend.del_routes(&routes) {
            Ok(()) => Vec::new(),
            Err(e) => {
                errors.push(e);
                routes // deleting some of them again does no harm
            }
        }
    }

    pub(super) fn finish(&mut self, mut errors: Vec<anyhow::Error>) -> Result<()> {
        if let Err(e) = self.journal.save() {
            errors.push(e);
        }
        report(errors)
    }
}

/// The route to name in order to delete one that the system reports.
fn route_of(route: KernelRoute) -> Route {
    let target =
        if route.unreachable { Target::Unreachable } else { Target::Dev { dev: route.dev, gateway: route.gateway } };
    Route { dest: route.dest, target }
}
