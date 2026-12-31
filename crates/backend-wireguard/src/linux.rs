//! WireGuard on Linux: the kernel's, or boringtun in a helper process.

use crate::Reading;
use crate::conf::Config;
use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use socket2::{Domain, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::SystemTime;
use vpnsuite_backend::Account;
use vpnsuite_core_net::FWMARK;
use wireguard_control::{Backend, Device as Info, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    /// The kernel module, or user space if there is none.
    Auto,
    Kernel,
    Userspace,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub driver: Driver,
    /// The `wg-userspace` program.
    pub helper: PathBuf,
    pub dev: String,
    pub account: Account,
}

/// The listen port of the profile, if only root may open it. User space gets it
/// from `wg-userspace` at its start; later it could not.
pub fn privileged_port(config: &Config) -> Option<u16> {
    config.listen_port.filter(|port| (1..1024).contains(port))
}

/// An address inside the tunnel that an empty packet may be sent to.
fn nudge_target(dns: &[IpAddr], allowed: &[IpNet]) -> Option<Ipv4Addr> {
    let v4 = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    };
    let server = dns.iter().find(|ip| allowed.iter().any(|net| net.contains(*ip))).copied();
    server.and_then(v4).or_else(|| {
        allowed.iter().find_map(|net| match net {
            // "Everything": an address reserved for documentation reaches nobody.
            IpNet::V4(net) if net.prefix_len() == 0 => Some(Ipv4Addr::new(192, 0, 2, 1)),
            IpNet::V4(net) => net.hosts().next(),
            IpNet::V6(_) => None,
        })
    })
}

/// An interface that somebody else creates and deletes.
pub struct Device {
    dev: String,
    interface: InterfaceName,
    backend: Backend,
}

impl Device {
    pub fn kernel(dev: &str) -> Result<Self> {
        Self::new(dev, Backend::Kernel)
    }

    pub fn userspace(dev: &str) -> Result<Self> {
        Self::new(dev, Backend::Userspace)
    }

    fn new(dev: &str, backend: Backend) -> Result<Self> {
        let interface = dev.parse().map_err(|_| anyhow!("invalid interface name"))?;
        Ok(Self { dev: dev.to_owned(), interface, backend })
    }

    pub fn configure(&self, config: &Config) -> Result<()> {
        let mut update = DeviceUpdate::new().set_private_key(Key(config.private_key.0));
        // The daemon's firewall lets only the VPN reach the server, and knows it
        // by the kernel's mark, or by the account that owns the helper's socket.
        match self.backend {
            Backend::Kernel => {
                update = update.set_fwmark(FWMARK);
                if let Some(port) = config.listen_port {
                    update = update.set_listen_port(port);
                }
            }
            // The helper made its first socket before it gave up being root; this
            // makes it open another. Zero means any port. A port below 1024 is
            // open already, and marked.
            Backend::Userspace if privileged_port(config).is_none() => {
                update = update.set_listen_port(config.listen_port.unwrap_or(0));
            }
            Backend::Userspace => {}
        }
        Ok(update.apply(&self.interface, self.backend)?)
    }

    /// The interface is up now, so packets can be sent through it.
    pub fn start(&self, config: &Config, addresses: &HashMap<[u8; 32], SocketAddr>) -> Result<()> {
        self.nudge(config, addresses);
        Ok(())
    }

    /// Forget all sessions and shake hands again.
    ///
    /// WireGuard would wait for traffic first. In the kernel, a short keepalive
    /// starts it at once. boringtun cannot change a peer later, so there the
    /// interval has to be the final one, and `nudge` starts it.
    pub fn recreate_peers(&self, config: &Config, addresses: &HashMap<[u8; 32], SocketAddr>) -> Result<()> {
        let peers: Vec<PeerConfigBuilder> = config
            .peers
            .iter()
            .map(|peer| {
                let mut p = PeerConfigBuilder::new(&Key(peer.public_key)).replace_allowed_ips();
                if let Some(key) = &peer.preshared_key {
                    p = p.set_preshared_key(Key(key.0));
                }
                if let Some(address) = addresses.get(&peer.public_key) {
                    p = p.set_endpoint(*address);
                    let probe = (self.backend == Backend::Kernel).then_some(1);
                    if let Some(secs) = probe.or(peer.keepalive) {
                        p = p.set_persistent_keepalive_interval(secs);
                    }
                }
                peer.allowed_ips.iter().fold(p, |p, net| p.add_allowed_ip(net.network(), net.prefix_len()))
            })
            .collect();
        self.apply(DeviceUpdate::new().replace_peers().add_peers(&peers))?;
        self.nudge(config, addresses);
        Ok(())
    }

    /// Send an empty datagram into the tunnel, so that user-space WireGuard has a
    /// reason to shake hands. No route is needed: the socket is bound to the
    /// interface. Before the interface is up this has no effect.
    fn nudge(&self, config: &Config, addresses: &HashMap<[u8; 32], SocketAddr>) {
        if self.backend != Backend::Userspace {
            return;
        }
        for peer in config.peers.iter().filter(|p| addresses.contains_key(&p.public_key)) {
            if let Some(target) = nudge_target(&config.dns, &peer.allowed_ips) {
                let sent = Socket::new(Domain::IPV4, Type::DGRAM, None).and_then(|socket| {
                    socket.bind_device(Some(self.dev.as_bytes()))?;
                    // Port 9 is "discard".
                    socket.send_to(&[], &SocketAddr::from((target, 9)).into())
                });
                drop(sent); // the handshake then starts with the first real traffic
            }
        }
    }

    /// Back to the interval from the profile once the handshake is done.
    pub fn set_keepalive(&self, config: &Config) -> Result<()> {
        if self.backend != Backend::Kernel {
            return Ok(()); // already final, see `recreate_peers`
        }
        let peers: Vec<PeerConfigBuilder> = config
            .peers
            .iter()
            .map(|peer| {
                let p = PeerConfigBuilder::new(&Key(peer.public_key));
                match peer.keepalive {
                    Some(secs) => p.set_persistent_keepalive_interval(secs),
                    None => p.unset_persistent_keepalive(),
                }
            })
            .collect();
        self.apply(DeviceUpdate::new().add_peers(&peers))
    }

    pub fn remove_peers(&self) -> Result<()> {
        self.apply(DeviceUpdate::new().replace_peers())
    }

    fn apply(&self, update: DeviceUpdate) -> Result<()> {
        update.apply(&self.interface, self.backend).context("cannot configure the WireGuard peers")
    }

    pub fn read(&self) -> Result<Reading> {
        let device = Info::get(&self.interface, self.backend).context("the WireGuard interface is gone")?;
        if device.public_key.is_none() && self.backend == Backend::Kernel {
            bail!("the WireGuard interface was reset");
        }
        let sum = |f: fn(&wireguard_control::PeerStats) -> u64| device.peers.iter().map(|p| f(&p.stats)).sum::<u64>();
        let handshake = device.peers.iter().filter_map(|p| p.stats.last_handshake_time).max();
        Ok(Reading {
            rx_bytes: sum(|s| s.rx_bytes),
            tx_bytes: sum(|s| s.tx_bytes),
            handshake_age: handshake.filter(|t| *t > SystemTime::UNIX_EPOCH || self.backend == Backend::Userspace).map(
                |t| match self.backend {
                    // boringtun reports the age where a point in time belongs.
                    Backend::Userspace => t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs(),
                    Backend::Kernel => SystemTime::now().duration_since(t).unwrap_or_default().as_secs(),
                },
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ports_of_root_are_opened_by_the_helper() {
        let mut config = Config::parse(
            "[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.0.0.2\n\
             [Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nEndpoint = 192.0.2.1:51820",
        )
        .unwrap()
        .0;
        for (port, expected) in [(None, None), (Some(0), None), (Some(53), Some(53)), (Some(1023), Some(1023))] {
            config.listen_port = port;
            assert_eq!(privileged_port(&config), expected, "{port:?}");
        }
        config.listen_port = Some(1024);
        assert_eq!(privileged_port(&config), None);
    }

    #[test]
    fn nudges_stay_inside_the_allowed_networks() {
        let target = |dns: &[&str], allowed: &[&str]| {
            let dns: Vec<IpAddr> = dns.iter().map(|d| d.parse().unwrap()).collect();
            let allowed: Vec<IpNet> = allowed.iter().map(|a| a.parse().unwrap()).collect();
            nudge_target(&dns, &allowed).map(|t| t.to_string())
        };
        assert_eq!(target(&["10.0.0.1"], &["0.0.0.0/0"]).unwrap(), "10.0.0.1");
        assert_eq!(target(&["1.1.1.1"], &["10.0.0.0/8"]).unwrap(), "10.0.0.1");
        assert_eq!(target(&[], &["::/0", "0.0.0.0/0"]).unwrap(), "192.0.2.1");
        assert_eq!(target(&[], &["10.9.9.9/32"]).unwrap(), "10.9.9.9");
        assert_eq!(target(&["fd00::1"], &["fd00::/8"]), None);
    }
}
