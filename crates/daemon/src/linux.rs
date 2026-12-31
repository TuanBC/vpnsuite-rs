//! What is specific to Linux: options, accounts and signals.

use crate::controller::Programs;
use anyhow::{Context, Result};
use clap::Parser;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vpnsuite_backend::Account;
use vpnsuite_backend_wireguard::Driver;
use vpnsuite_protocol::VERSION;

#[derive(Clone, Copy, clap::ValueEnum)]
enum WireGuardDriver {
    /// The kernel's if it has one, else user space
    Auto,
    Kernel,
    Userspace,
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
    /// Program that speaks the OpenVPN protocol
    #[arg(long, default_value = "/usr/libexec/vpnsuite/ovpn3-engine")]
    engine: PathBuf,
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
    /// Put back routes, DNS and the packet filter as they were before the VPN,
    /// and exit. For when the service is gone after a crash and cannot start.
    #[arg(long)]
    recover: bool,
}

pub fn main() -> Result<()> {
    let args = Args::parse();
    if args.recover {
        return crate::recover(&args.state_dir, &args.dev);
    }
    // It holds passwords: no core dumps, and no debugger of another account.
    // The unit file says the same for the service and its helpers.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .context("cannot turn off core dumps")?;
    let account = find_account(&args.engine_user)
        .with_context(|| format!("the account \"{}\" does not exist or is root", args.engine_user))?;
    let programs = Programs {
        openvpn: vpnsuite_backend_openvpn::Options {
            program: args.engine,
            interface: args.dev.clone(),
            uid: account.uid,
            gid: account.gid,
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

pub enum Event {
    Information,
    Warning,
}

/// The journal keeps the log, so there is nothing to add.
pub fn record_event(_: Event, _: &str) {}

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
