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
use std::path::PathBuf;
use tokio::sync::{broadcast, mpsc};
use vpnsuite_core_net::{NetManager, SystemBackend};
use vpnsuite_protocol::Severity;

#[derive(Parser)]
#[command(version, about = "Privileged VPN daemon for VPN Suite")]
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
    /// Members of this group may control the VPN
    #[arg(long, default_value = "vpnsuite")]
    group: String,
    /// Name of the tunnel interface
    #[arg(long, default_value = "vpnsuite0")]
    dev: String,
}

fn main() -> Result<()> {
    let args = Args::parse();
    // One thread: the engine asks to be killed when the thread that spawned it
    // ends, and the controller is sequential anyway.
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
    let store = store::Store::open(args.state_dir.join("profiles"))?;

    // Recovery would tear down a running daemon's session, so there must be
    // only one. The kernel drops the lock however the process ends.
    let lock = std::fs::File::create(args.state_dir.join("lock"))?;
    lock.try_lock().context("another vpn-daemon is already running")?;

    let net = NetManager::new(SystemBackend::default(), args.state_dir.join("journal.json"), &args.dev)?;
    let (tx, rx) = mpsc::unbounded_channel();
    let (events, _) = broadcast::channel(1024);
    let mut controller = Controller::new(net, store, args.engine, args.dev, tx.clone(), events.clone());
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
