//! Route, DNS and IPv6 changes for the VPN daemon, with crash-safe rollback.
//!
//! [`NetManager`] records every change in an on-disk journal *before* making it.
//! After an unclean exit, [`NetManager::recover`] undoes whatever the journal
//! lists. Undoing something that never happened is harmless, so it does not
//! matter where the crash fell.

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
pub use manager::{NetManager, NetworkChange};

use anyhow::Result;
use ipnet::IpNet;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub dest: IpNet,
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    fn ipv6_available(&self) -> bool;
    fn dns_backup(&self, dev: &str) -> Result<DnsBackup>;
    fn dns_apply(&mut self, backup: &DnsBackup, dns: &DnsConfig, full_tunnel: bool) -> Result<()>;
    /// Whether settings from `dns_apply` are still in effect.
    fn dns_intact(&self, backup: &DnsBackup) -> bool;
    fn dns_revert(&mut self, backup: &DnsBackup) -> Result<()>;
    /// Servers that applications use right now.
    fn dns_servers(&self) -> Vec<DnsServer>;
    /// Ask the kernel where it would send a packet.
    fn egress(&self, ip: IpAddr) -> Result<Egress>;
    /// Kill the process if it is still the one recorded.
    fn kill(&mut self, process: &ProcessRef) -> Result<()>;
}
