//! Privileged VPN daemon.

#[cfg(not(target_os = "linux"))]
compile_error!("vpn-daemon only supports Linux so far; see docs/PLAN.md");

mod controller;
mod engine;
mod ipc;
mod logs;
mod store;
mod telemetry;

use anyhow::{Context, Result};
use clap::Parser;
use controller::{Controller, Msg};
use ovpn_core_net::{NetManager, SystemBackend};
use ovpn_protocol::Severity;
use std::path::PathBuf;
use tokio::sync::{broadcast, mpsc};

#[derive(Parser)]
#[command(version, about = "Privileged VPN daemon for OVPN Pause")]
struct Args {
    /// Socket that vpn-gui and vpnctl connect to
    #[arg(long, default_value = ovpn_protocol::transport::DEFAULT_ADDRESS)]
    socket: PathBuf,
    /// Profiles and the crash-recovery journal
    #[arg(long, default_value = "/var/lib/ovpn-pause")]
    state_dir: PathBuf,
    /// Protocol engine; defaults to ovpn3-engine next to this program
    #[arg(long)]
    engine: Option<PathBuf>,
    /// Members of this group may control the VPN
    #[arg(long, default_value = "ovpn-pause")]
    group: String,
    /// Name of the tunnel interface
    #[arg(long, default_value = "ovpnp0")]
    dev: String,
}

fn main() -> Result<()> {
    let args = Args::parse();
    // One thread: the engine's parent-death signal is tied to the thread that
    // spawned it, and the controller is sequential anyway.
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
    let engine = match args.engine {
        Some(path) => path,
        None => std::env::current_exe()?.with_file_name("ovpn3-engine"),
    };
    let store = store::Store::open(args.state_dir.join("profiles"))?;

    // Recovery would tear down a running daemon's session, so there must be
    // only one. The kernel drops the lock however the process ends.
    let lock = std::fs::File::create(args.state_dir.join("lock"))?;
    lock.try_lock().context("another vpn-daemon is already running")?;

    let net = NetManager::new(SystemBackend::default(), args.state_dir.join("journal.json"), &args.dev)?;
    let (tx, rx) = mpsc::unbounded_channel();
    let (events, _) = broadcast::channel(1024);
    let mut controller = Controller::new(net, store, engine, args.dev, tx.clone(), events.clone());
    controller.recover();
    controller.log(Severity::Info, concat!("vpn-daemon ", env!("CARGO_PKG_VERSION"), " started"));

    let listener = ipc::bind(&args.socket, &args.group)?;
    tokio::spawn(ipc::listen(listener, ipc::Hub { commands: tx.clone(), events }));
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else {
            return;
        };
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        let _ = tx.send(Msg::Shutdown);
    });
    controller.run(rx).await;
    let _ = std::fs::remove_file(&args.socket);
    Ok(())
}
