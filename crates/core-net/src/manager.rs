mod filter;
mod lifecycle;
mod local;
mod monitor;
mod nets;
mod plan;
mod protection;
mod resolver;
mod servers;
mod tunnel;

use crate::dns::candidates;
use crate::journal::{Journal, ProcessRef, Protection};
use crate::path::{direct_route, direct_route_to};
use crate::{
    Backend, DnsBackup, DnsConfig, Egress, Firewall, Helper, KernelRoute, Route, Server, Target, TunnelConfig, is_local,
};
use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use local::link_local;
use nets::*;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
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
/// VPN servers whose addresses are remembered by name, and addresses of each.
const MAX_KNOWN: usize = 8;
const MAX_KNOWN_ADDRESSES: usize = 16;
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
    /// The address each server was last reached from.
    sources: HashMap<IpAddr, IpAddr>,
    /// The network moved, and the caller has not been told yet.
    moved: bool,
    /// The name servers in use before the tunnel changed them.
    resolvers: Vec<IpAddr>,
    /// The search domains of that time.
    search: Vec<String>,
    /// The addresses that VPN servers with a name were last connected at, the
    /// most recent first.
    known: Vec<(String, Vec<IpAddr>)>,
    /// Those being asked right now.
    lookups: Vec<IpAddr>,
    /// Those among them that are pinned for the question only: no VPN server.
    asked_only: HashSet<IpNet>,
    /// Whether the local network stays reachable while traffic is protected.
    allow_local: bool,
    /// What the user should be told about recovery.
    notes: Vec<String>,
    /// The identifier of the profile that protection is for.
    profile: String,
}

impl<B: Backend> NetManager<B> {
    /// Call [`Self::recover`] before anything else.
    pub fn new(backend: B, journal_path: PathBuf, dev: &str) -> Result<Self> {
        let journal = Journal::load(journal_path);
        let notes = journal.problem.iter().map(|p| format!("{p}; using what is left of it")).collect();
        Ok(Self {
            backend,
            journal,
            notes,
            dev: dev.to_owned(),
            active: None,
            helper: Helper::default(),
            ports: Vec::new(),
            installed: None,
            resolvers: Vec::new(),
            offline: false,
            sources: HashMap::new(),
            moved: false,
            search: Vec::new(),
            known: Vec::new(),
            lookups: Vec::new(),
            asked_only: HashSet::new(),
            allow_local: true,
            profile: String::new(),
        })
    }

    /// What there is to tell about recovery since the last call.
    pub fn take_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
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

    /// Whether traffic is kept off the normal network, by a tunnel or by
    /// [`Self::hold`].
    pub fn is_protecting(&self) -> bool {
        !self.journal.entries.tunnel.is_empty()
    }

    /// See [`Backend::keeps_protection`].
    pub fn keeps_protection(&self) -> bool {
        self.backend.keeps_protection()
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
}

/// All errors in one.
fn report(errors: Vec<anyhow::Error>) -> Result<()> {
    match errors.as_slice() {
        [] => Ok(()),
        all => bail!(all.iter().map(|e| format!("{e:#}")).collect::<Vec<_>>().join("; ")),
    }
}

#[cfg(test)]
mod tests;
