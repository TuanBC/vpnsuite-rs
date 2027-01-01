//! What is specific to Linux: options, accounts and signals.

use crate::controller::Programs;
use anyhow::{Context, Result};
use clap::Parser;
use futures_util::StreamExt;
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

/// Call `woke` each time logind says that the computer woke from sleep.
pub async fn watch_power(woke: impl Fn() + Send + 'static) -> Result<()> {
    let connect = async { follow_sleep(zbus::Connection::system().await?, woke).await };
    // A bus that does not answer must not keep the service from starting.
    tokio::time::timeout(Duration::from_secs(5), connect).await.context("the system bus does not answer")?
}

async fn follow_sleep(bus: zbus::Connection, woke: impl Fn() + Send + 'static) -> Result<()> {
    const NAME: &str = "org.freedesktop.login1";
    let logind = zbus::Proxy::new(&bus, NAME, "/org/freedesktop/login1", "org.freedesktop.login1.Manager").await?;
    // Only what the owner of the name sends: anybody can emit such a signal.
    let mut signals = logind.receive_signal("PrepareForSleep").await?;
    tokio::spawn(async move {
        while let Some(signal) = signals.next().await {
            // True before sleeping, false after.
            if signal.body().deserialize::<bool>() == Ok(false) {
                woke();
            }
        }
    });
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    /// A private bus, or `None` where there is no `dbus-daemon`.
    async fn bus() -> Option<(tokio::process::Child, String)> {
        // nosemgrep: semgrep.programs-start-only-where-reviewed
        let mut daemon = tokio::process::Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .ok()?;
        let mut lines = tokio::io::BufReader::new(daemon.stdout.take()?).lines();
        let address = lines.next_line().await.ok()??;
        Some((daemon, address))
    }

    #[tokio::test]
    async fn waking_is_heard_from_logind_alone() {
        let Some((_daemon, address)) = bus().await else {
            assert!(std::env::var_os("VPNSUITE_STRICT").is_none(), "no dbus-daemon");
            eprintln!("SKIP: no dbus-daemon");
            return;
        };
        let join = || zbus::connection::Builder::address(address.as_str()).unwrap();
        let logind = join().name("org.freedesktop.login1").unwrap().build().await.unwrap();
        let impostor = join().build().await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let service = join().build().await.unwrap();
        let heard = move || {
            let _ = tx.send(());
        };
        follow_sleep(service, heard).await.unwrap();

        let say = async |who: &zbus::Connection, sleeping: bool| {
            let (path, interface) = ("/org/freedesktop/login1", "org.freedesktop.login1.Manager");
            who.emit_signal(None::<()>, path, interface, "PrepareForSleep", &sleeping).await.unwrap();
        };
        say(&impostor, false).await;
        say(&logind, true).await;
        say(&logind, false).await;
        tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("not heard").unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(rx.try_recv().is_err(), "heard more than the one waking");
    }
}
