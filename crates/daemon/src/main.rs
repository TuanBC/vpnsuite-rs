//! Privileged VPN daemon.

// A panic here takes down what protects the traffic: errors are returned instead.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::panic, clippy::todo, clippy::dbg_macro))]

mod controller;
mod ipc;
mod logs;
#[cfg_attr(unix, path = "linux.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod platform;
mod question;
mod store;
mod telemetry;

use anyhow::{Context, Result};
use controller::{Controller, Msg, Programs};
use std::path::Path;
use tokio::sync::{broadcast, mpsc};
use vpnsuite_core_net::{NetManager, SystemBackend};
use vpnsuite_protocol::{Severity, VERSION, crash};

fn main() -> Result<()> {
    platform::main()
}

/// Recovery would tear down a running daemon's session, so there must be only
/// one. The system drops the lock however the process ends.
fn lock(state_dir: &Path) -> Result<std::fs::File> {
    let lock = std::fs::File::create(state_dir.join("lock"))?;
    lock.try_lock().context("another vpn-daemon is already running")?;
    Ok(lock)
}

/// Undo what a daemon that died left behind, without serving anybody.
#[cfg(unix)]
fn recover(state_dir: &Path, dev: &str) -> Result<()> {
    // Never started, or removed: there is no journal, and nowhere to lock.
    let restored = state_dir.is_dir() && {
        let _lock = lock(state_dir)?;
        let mut net = NetManager::new(SystemBackend::default(), state_dir.join("journal.json"), dev)?;
        let restored = net.recover_all();
        for note in net.take_notes() {
            eprintln!("{note}");
        }
        restored?
    };
    println!("{}", if restored { "The network is restored" } else { "There was nothing to restore" });
    Ok(())
}

/// Run until `shutdown` is over, then undo everything and return.
///
/// One thread: the helpers ask to be killed when the thread that spawned them
/// ends, and the controller is sequential anyway.
fn block_on_daemon(
    state_dir: &Path,
    dev: &str,
    programs: Programs,
    listen: impl FnOnce() -> Result<ipc::Listener>,
    shutdown: impl Future<Output = ()> + Send + 'static,
    ready: impl FnOnce(),
) -> Result<()> {
    crash::install("vpn-daemon", state_dir.to_owned());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let store = store::Store::open(state_dir.join("profiles"))?;

        let _lock = lock(state_dir)?;

        let net = NetManager::new(SystemBackend::default(), state_dir.join("journal.json"), dev)?;
        let (tx, rx) = mpsc::unbounded_channel();
        let (events, _) = broadcast::channel(1024);
        let tunnels = Box::new(programs);
        let mut controller = Controller::new(net, store, tunnels, dev.to_owned(), tx.clone(), events.clone());
        // A Windows service has no journal that keeps what it says.
        if cfg!(windows) {
            controller.persist_logs(&state_dir.join("daemon.log"));
        }
        controller.recover();
        controller.log(Severity::Info, &format!("vpn-daemon {VERSION} started"));
        if let Some((what, file)) = crash::take_new(state_dir, "vpn-daemon") {
            controller.log(Severity::Warning, &format!("Earlier, {what}. Details are in {}", file.display()));
            platform::record_event(platform::Event::Warning, "The VPN Suite service had crashed. Its log says more.");
        }

        // Without it, changes are still found, only later.
        if let Err(e) = vpnsuite_core_net::watch_network(controller.network_changed()) {
            controller.log(Severity::Warning, &format!("Network changes are only polled for: {e:#}"));
        }

        if let Err(e) = platform::watch_power(controller.waker()).await {
            controller.log(Severity::Info, &format!("Waking from sleep is not reported: {e:#}"));
        }

        let listener = listen()?;
        tokio::spawn(ipc::listen(listener, ipc::Hub { commands: tx.clone(), events }));
        tokio::spawn(async move {
            shutdown.await;
            let _ = tx.send(Msg::Shutdown);
        });
        ready();
        // Every user of the computer can read the event log: no names, no addresses.
        platform::record_event(platform::Event::Information, &format!("VPN Suite service {VERSION} started"));
        controller.run(rx).await;
        platform::record_event(platform::Event::Information, "VPN Suite service stopped");
        Ok(())
    })
}
