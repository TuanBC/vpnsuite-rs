//! What is specific to Linux: options, accounts, signals and tun devices.

use crate::WireGuardDriver;
use crate::controller::{OpenVpnDriver, Programs};
use anyhow::{Context, Result};
use clap::Parser;
use std::cell::Cell;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vpnsuite_backend::Account;
use vpnsuite_backend_wireguard::Driver;
use vpnsuite_core_net::{
    Backend, DnsBackup, DnsConfig, DnsServer, Egress, KernelRoute, NetManager, ProcessRef, Route, SystemBackend,
    TunnelConfig,
};
use vpnsuite_protocol::VERSION;

#[derive(Clone, Copy, clap::ValueEnum)]
enum OpenVpnChoice {
    /// OpenVPN 3 Core, through ovpn3-engine
    Core3,
    /// OpenVPN 2.6 or newer, through its management interface
    Management,
}

#[derive(Parser)]
#[command(version = VERSION, about = "Privileged VPN daemon for VPN Suite")]
struct Args {
    /// Socket that vpn-gui and vpnctl connect to
    #[arg(long, default_value = vpnsuite_protocol::transport::DEFAULT_ADDRESS)]
    socket: PathBuf,
    /// Profiles and the crash-recovery journal
    #[arg(long, default_value = "/var/lib/vpnsuite")]
    state_dir: PathBuf,
    /// OpenVPN implementation
    #[arg(long, value_enum, default_value = "core3")]
    openvpn_driver: OpenVpnChoice,
    /// Program that speaks the OpenVPN protocol, for the "core3" driver
    #[arg(long, default_value = "/usr/libexec/vpnsuite/ovpn3-engine")]
    engine: PathBuf,
    /// OpenVPN 2.6 or newer, for the "management" driver
    #[arg(long, default_value = "/usr/sbin/openvpn")]
    openvpn: PathBuf,
    /// Directory for the management socket. The protocol helpers must be able to reach it
    #[arg(long, default_value = "/run/vpnsuite/openvpn")]
    openvpn_runtime_dir: PathBuf,
    /// User-space WireGuard, for kernels without it
    #[arg(long, default_value = "/usr/libexec/vpnsuite/wg-userspace")]
    wireguard_helper: PathBuf,
    /// WireGuard implementation
    #[arg(long, value_enum, default_value = "auto")]
    wireguard_driver: WireGuardDriver,
    /// Members of this group may control the VPN
    #[arg(long, default_value = "vpnsuite")]
    group: String,
    /// Account that the protocol helpers run as
    #[arg(long, default_value = "vpnsuite-engine")]
    engine_user: String,
    /// Name of the tunnel interface
    #[arg(long, default_value = "vpnsuite0")]
    dev: String,
}

pub fn main() -> Result<()> {
    let args = Args::parse();
    let account = find_account(&args.engine_user)
        .with_context(|| format!("the account \"{}\" does not exist or is root", args.engine_user))?;
    let programs = Programs {
        openvpn: match args.openvpn_driver {
            OpenVpnChoice::Core3 => OpenVpnDriver::Core3(vpnsuite_backend_openvpn::engine::Options {
                program: args.engine,
                dev: args.dev.clone(),
                account,
            }),
            OpenVpnChoice::Management => OpenVpnDriver::Management(vpnsuite_backend_openvpn::management::Options {
                program: args.openvpn,
                dev: args.dev.clone(),
                account,
                runtime_dir: args.openvpn_runtime_dir,
            }),
        },
        wireguard: vpnsuite_backend_wireguard::Options {
            driver: match args.wireguard_driver {
                WireGuardDriver::Auto => Driver::Auto,
                WireGuardDriver::Kernel => Driver::Kernel,
                WireGuardDriver::Userspace => Driver::Userspace,
            },
            helper: args.wireguard_helper,
            dev: args.dev.clone(),
            account,
        },
    };
    let (socket, group) = (args.socket.clone(), args.group);
    let listen = move || crate::ipc::bind(&socket, &group);
    crate::block_on_daemon(&args.state_dir, &args.dev, programs, listen, asked_to_stop(), || ())?;
    let _ = std::fs::remove_file(&args.socket);
    Ok(())
}

async fn asked_to_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
        return std::future::pending().await;
    };
    tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
}

fn find_account(name: &str) -> Option<Account> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    let fields = text.lines().map(|l| l.split(':').collect::<Vec<_>>()).find(|f| f[0] == name)?;
    let account = Account { uid: fields.get(2)?.parse().ok()?, gid: fields.get(3)?.parse().ok()? };
    (account.uid != 0 && account.gid != 0).then_some(account)
}

/// Time since boot, including time spent asleep, unaffected by clock changes.
pub fn boot_clock() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// Only its owner may use the profiles.
pub fn make_private(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
}

thread_local! {
    /// Set while [`System::create_wireguard`] should make a tun device instead.
    static TUN_OWNER: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Create a persistent tun device that `owner` may open without privileges.
///
/// Unlike an ordinary one it outlives its user, so it needs the journal. The
/// network manager has one way to create a journaled interface, and this
/// borrows it. TODO: replace by `NetManager::create_tun(owner)` in core-net.
pub fn create_tun(net: &mut NetManager<System>, owner: u32) -> Result<()> {
    TUN_OWNER.set(Some(owner));
    let result = net.create_wireguard();
    TUN_OWNER.set(None);
    result
}

/// core-net's Linux backend, extended by [`create_tun`].
#[derive(Default)]
pub struct System(SystemBackend);

impl Backend for System {
    fn create_wireguard(&mut self, dev: &str) -> Result<()> {
        match TUN_OWNER.get() {
            Some(owner) => persistent_tun(dev, owner).with_context(|| format!("cannot create the tun device {dev}")),
            None => self.0.create_wireguard(dev),
        }
    }

    fn routes(&self, ipv6: bool) -> Result<Vec<KernelRoute>> {
        self.0.routes(ipv6)
    }
    fn put_routes(&mut self, routes: &[Route]) -> Result<()> {
        self.0.put_routes(routes)
    }
    fn del_routes(&mut self, routes: &[Route]) -> Result<()> {
        self.0.del_routes(routes)
    }
    fn delete_interface(&mut self, dev: &str) -> Result<()> {
        self.0.delete_interface(dev)
    }
    fn configure_interface(&mut self, config: &TunnelConfig) -> Result<()> {
        self.0.configure_interface(config)
    }
    fn tunnel_needs_gateway(&self) -> bool {
        self.0.tunnel_needs_gateway()
    }
    fn ipv6_available(&self) -> bool {
        self.0.ipv6_available()
    }
    fn dns_backup(&self, dev: &str) -> Result<DnsBackup> {
        self.0.dns_backup(dev)
    }
    fn dns_apply(&mut self, backup: &DnsBackup, dns: &DnsConfig, full_tunnel: bool) -> Result<()> {
        self.0.dns_apply(backup, dns, full_tunnel)
    }
    fn dns_intact(&self, backup: &DnsBackup) -> bool {
        self.0.dns_intact(backup)
    }
    fn dns_revert(&mut self, backup: &DnsBackup) -> Result<()> {
        self.0.dns_revert(backup)
    }
    fn dns_servers(&self) -> Vec<DnsServer> {
        self.0.dns_servers()
    }
    fn egress(&self, ip: IpAddr) -> Result<Egress> {
        self.0.egress(ip)
    }
    fn kill(&mut self, process: &ProcessRef) -> Result<()> {
        self.0.kill(process)
    }
}

fn persistent_tun(dev: &str, owner: u32) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    const IFF_TUN: i16 = 0x0001;
    const IFF_NO_PI: i16 = 0x1000;
    /// Fail if the name is taken, rather than use somebody else's device.
    const IFF_TUN_EXCL: i16 = i16::MIN; // 0x8000
    /// `struct ifreq`: a name, then a union of which only the flags matter here.
    #[repr(C)]
    struct Request {
        name: [u8; 16],
        flags: i16,
        rest: [u8; 22],
    }
    const { assert!(size_of::<Request>() == size_of::<libc::ifreq>()) };

    let mut request = Request { name: [0; 16], flags: IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL, rest: [0; 22] };
    if dev.len() >= request.name.len() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    request.name[..dev.len()].copy_from_slice(dev.as_bytes());
    let tun = std::fs::File::options().read(true).write(true).open("/dev/net/tun")?;
    let check = |result: i32| if result < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) };
    // SAFETY: `tun` is open, and the request has the size and layout of
    // `struct ifreq`, which is all that TUNSETIFF reads and writes.
    check(unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &raw mut request) })?;
    // SAFETY: both take their argument by value.
    check(unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETOWNER, libc::c_ulong::from(owner)) })?;
    // SAFETY: as above.
    check(unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETPERSIST, 1 as libc::c_ulong) })
}
