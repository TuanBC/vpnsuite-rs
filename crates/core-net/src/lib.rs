//! Route, DNS and IPv6 changes for the VPN daemon, with crash-safe rollback.
//!
//! [`NetManager`] records every change in an on-disk journal *before* making it.
//! After an unclean exit, [`NetManager::recover`] undoes whatever the journal
//! lists. Undoing something that never happened is harmless, so it does not
//! matter where the crash fell.

// A panic here takes down what protects the traffic: errors are returned instead.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::panic, clippy::todo, clippy::dbg_macro))]

mod watch;
pub use watch::watch_network;
mod dns;
mod journal;
mod manager;
mod path;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_filter;
/// Decisions of the Windows backend, free of system calls so that they are
/// tested on every platform.
#[cfg(any(windows, test))]
mod windows_logic;

#[cfg(target_os = "linux")]
pub use linux::LinuxBackend as SystemBackend;
#[cfg(windows)]
pub use windows::WindowsBackend as SystemBackend;

pub use journal::{ProcessRef, write_atomic};
pub use manager::{Access, Intrusion, NetManager, NetworkChange};

use anyhow::Result;
pub use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Everything the tunnel should change while it carries traffic.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TunnelConfig {
    pub dev: String,
    pub addresses: Vec<IpNet>,
    /// Tunnel-side gateways, for systems whose tunnel routes need a next hop.
    pub gateways: Vec<IpAddr>,
    pub mtu: Option<u32>,
    pub routes: Vec<IpNet>,
    /// Networks that stay outside the tunnel.
    pub excluded: Vec<IpNet>,
    pub full_ipv4: bool,
    pub full_ipv6: bool,
    pub dns: DnsConfig,
}

impl TunnelConfig {
    /// A full IPv4 tunnel that cannot carry IPv6 must block it, or it leaks.
    pub fn blocks_ipv6(&self) -> bool {
        self.full_ipv4 && !self.full_ipv6
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DnsConfig {
    pub servers: Vec<IpAddr>,
    pub search: Vec<String>,
    /// Send only these domains to `servers`. Ignored for full tunnels.
    pub split_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Route {
    pub dest: IpNet,
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Dev {
        dev: String,
        gateway: Option<IpAddr>,
    },
    /// Refuse the traffic. Must lose against a `Dev` route to the same place, so
    /// that it only takes effect when the tunnel's route has disappeared.
    Unreachable,
}

/// A route as the operating system reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelRoute {
    pub dest: IpNet,
    pub dev: String,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
    /// Refuses traffic instead of carrying it.
    pub unreachable: bool,
    /// Created by this program.
    pub ours: bool,
}

/// What is needed to put DNS back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsBackup {
    /// Settings attached to the tunnel link in systemd-resolved.
    Resolved {
        dev: String,
    },
    ResolvConf {
        path: std::path::PathBuf,
        original: FileState,
    },
    /// Rules in the Windows name resolution policy table, which are recognised
    /// by their fixed identifiers, and static settings of the tunnel adapter.
    #[cfg(windows)]
    Nrpt {
        dev: String,
        /// The adapter's GUID; its name could belong to a new adapter later.
        adapter: String,
        ipv4: AdapterDns,
        ipv6: AdapterDns,
        /// Whether the registry key for local rules was there before.
        had_table: bool,
    },
}

/// Static DNS settings of a Windows adapter, as stored in the registry.
#[cfg(windows)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDns {
    pub servers: String,
    pub search: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileState {
    Missing,
    Regular { content: String, mode: u32 },
    Symlink { target: std::path::PathBuf },
}

/// Where a packet to some address would go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Egress {
    Dev(String),
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServer {
    pub address: IpAddr,
    /// Set if queries always leave through this interface, whatever the routes say.
    pub link: Option<String>,
}

/// Our packet mark on Linux. Only privileged programs can set one, so a marked
/// packet to a VPN server is the VPN's own.
pub const FWMARK: u32 = 0x5650_4e53;

/// What the system's packet filter lets out while traffic is protected. Routes
/// only steer by destination, which a more specific route, a socket bound to a
/// device, or the exception for the server's own address gets around.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Firewall {
    /// Anything may go into the tunnel.
    pub tunnel: String,
    /// Refused outside it: whatever a refusing route covers, and all of IPv6 in
    /// a full tunnel.
    pub refused: Vec<IpNet>,
    /// Reached directly by design, on the interface named: networks excluded from
    /// the tunnel, and private networks on the local link.
    pub direct: Vec<(IpNet, String)>,
    /// VPN servers, open to the VPN's own programs only.
    pub servers: Vec<Server>,
    /// Name servers that this program is asking for a VPN server's address,
    /// past the tunnel.
    pub lookups: Vec<IpAddr>,
    /// Refuse name lookups that pass the tunnel by.
    pub block_dns: bool,
    pub helper: Helper,
    /// The local network, where the user wants it refused; empty if it stays
    /// reachable. Only DHCP and neighbor discovery still get there.
    pub local: Vec<IpNet>,
    /// Linux: interfaces to containers and virtual machines on this computer.
    /// What goes there to a private address, lookups included, stays inside.
    pub inside: Vec<String>,
    /// Linux: bridges. What one only passes from a port to another is left
    /// alone, although `br_netfilter` shows it to the filter as forwarded.
    pub bridges: Vec<String>,
}

/// What other software on this computer reaches without the tunnel, and did so
/// before it was there.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Neighbors {
    /// See [`Firewall::inside`].
    pub inside: Vec<String>,
    /// See [`Firewall::bridges`].
    pub bridges: Vec<String>,
    /// Private networks that other tunnels lead to, as another VPN's.
    pub routed: Vec<(IpNet, String)>,
}

/// One way to reach a VPN server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Server {
    pub ip: IpAddr,
    pub port: u16,
    pub tcp: bool,
}

/// How the programs that speak to VPN servers are told apart from others.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Helper {
    /// Linux: the account they run as. WireGuard in the kernel has none, and
    /// marks its packets with [`FWMARK`].
    pub uid: Option<u32>,
    /// Windows: the program. A driver has none.
    pub program: Option<std::path::PathBuf>,
}

/// Addresses that belong to the local link or a private network. Others are not
/// local just because a network says so.
pub fn is_local(net: &IpNet) -> bool {
    const LOCAL: [&str; 6] =
        ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"];
    LOCAL.iter().any(|n| n.parse::<IpNet>().expect("constant").contains(net))
}

/// The operating system operations [`NetManager`] is built on.
pub trait Backend: Send {
    fn routes(&self, ipv6: bool) -> Result<Vec<KernelRoute>>;
    /// Add routes in order, each replacing an earlier one of ours to the same
    /// destination and of the same kind (`Dev` or `Unreachable`).
    fn put_routes(&mut self, routes: &[Route]) -> Result<()>;
    /// Delete routes. Those that are already gone do not count as errors.
    fn del_routes(&mut self, routes: &[Route]) -> Result<()>;
    /// Fails if the kernel does not support WireGuard.
    fn create_wireguard(&mut self, dev: &str) -> Result<()>;
    /// Succeeds when the interface is already gone.
    fn delete_interface(&mut self, dev: &str) -> Result<()>;
    fn configure_interface(&mut self, config: &TunnelConfig) -> Result<()>;
    /// Whether routes into the tunnel need a next hop.
    fn tunnel_needs_gateway(&self) -> bool {
        false
    }
    /// Whether the tunnel can carry IPv6.
    fn ipv6_available(&self) -> bool;
    /// Whether anything can send IPv6, even if the tunnel cannot.
    fn ipv6_exposed(&self) -> bool {
        self.ipv6_available()
    }
    fn dns_backup(&self, dev: &str) -> Result<DnsBackup>;
    fn dns_apply(&mut self, backup: &DnsBackup, dns: &DnsConfig, full_tunnel: bool) -> Result<()>;
    /// Whether settings from `dns_apply` are still in effect.
    fn dns_intact(&self, backup: &DnsBackup) -> bool;
    fn dns_revert(&mut self, backup: &DnsBackup) -> Result<()>;
    /// Servers that applications use right now.
    fn dns_servers(&self) -> Vec<DnsServer>;
    /// The name servers of the networks that the computer is on now, not those
    /// of the VPN, as far as the system tells. `backup` is what was saved when
    /// the VPN's were set. Empty: unknown.
    fn network_resolvers(&self, _tunnel: &str, _backup: Option<&DnsBackup>) -> Vec<IpAddr> {
        Vec::new()
    }
    /// The address of this computer that a packet to `ip` leaves from now, where
    /// the system can tell. Nothing is sent to find out.
    fn source_address(&self, _ip: IpAddr) -> Option<IpAddr> {
        None
    }
    /// Whether `address` is still one of this computer's.
    fn has_address(&self, _address: IpAddr) -> bool {
        true
    }
    /// Ask the kernel where it would send a packet.
    fn egress(&self, ip: IpAddr) -> Result<Egress>;
    /// Kill the process if it is still the one recorded.
    fn kill(&mut self, process: &ProcessRef) -> Result<()>;
    /// Whether the system already knows that this network wants a sign-in on a
    /// web page before it lets anything through. It only reads what the system
    /// found out; nothing is contacted for it.
    fn captive_portal(&self) -> bool {
        false
    }
    /// What the computer's own hosts file says about `host`.
    fn hosts(&self, _host: &str) -> Vec<IpAddr> {
        Vec::new()
    }
    /// The domains that single words are completed with now.
    fn search_domains(&self) -> Vec<String> {
        Vec::new()
    }
    /// Ask these name servers for the addresses of `host`. The filter must be
    /// able to tell the question from everybody else's.
    fn resolve(&self, host: &str, servers: &[IpAddr]) -> Result<Vec<IpAddr>> {
        dns::lookup(host, servers, |_| Ok(()))
    }
    /// The networks the computer's interfaces are in, with the interface.
    fn local_networks(&self) -> Result<Vec<(IpNet, String)>>;
    /// Where else private traffic goes on this computer, `tunnel` aside.
    fn neighbors(&self, _tunnel: &str) -> Result<Neighbors> {
        Ok(Neighbors::default())
    }
    /// Install the packet filter, or replace it, in one step. It stays when this
    /// process ends.
    fn set_firewall(&mut self, firewall: &Firewall) -> Result<()>;
    /// Whether the filter from `set_firewall` is still there as it was.
    fn firewall_intact(&self) -> bool;
    /// Succeeds when there is none.
    fn remove_firewall(&mut self) -> Result<()>;
    /// Whether routes and the filter stay when the service ends, and are to be
    /// put back when it starts again. Without this, a stop or a crash restores
    /// the normal network.
    fn keeps_protection(&self) -> bool {
        false
    }
    /// Whether a packet filter of ours is there, whoever installed it.
    fn has_firewall(&self) -> bool {
        false
    }
    /// Delete an interface called `dev` that a dead process of ours may have
    /// left. Only a kind that we create and that outlives us.
    fn remove_stale_interface(&mut self, _dev: &str) -> Result<()> {
        Ok(())
    }
    /// Whether the system's name server settings are still marked as ours.
    fn dns_orphaned(&self) -> bool {
        false
    }
}
