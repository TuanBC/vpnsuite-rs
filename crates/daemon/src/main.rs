//! Privileged VPN daemon.

mod controller;
mod ipc;
mod logs;
#[cfg_attr(unix, path = "linux.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod platform;
mod store;
mod telemetry;

use anyhow::{Context, Result};
use controller::{Controller, Msg, Programs};
use std::path::Path;
use tokio::sync::{broadcast, mpsc};
use vpnsuite_core_net::NetManager;
use vpnsuite_protocol::{Severity, VERSION};

#[derive(Clone, Copy, clap::ValueEnum)]
enum WireGuardDriver {
    /// The kernel's if it has one, else user space
    Auto,
    Kernel,
    Userspace,
}

fn main() -> Result<()> {
    platform::main()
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
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let store = store::Store::open(state_dir.join("profiles"))?;

        // Recovery would tear down a running daemon's session, so there must be
        // only one. The system drops the lock however the process ends.
        let lock = std::fs::File::create(state_dir.join("lock"))?;
        lock.try_lock().context("another vpn-daemon is already running")?;

        let journal = state_dir.join("journal.json");
        let open_net = Box::new(move |dev: &str| NetManager::new(platform::System::default(), journal.clone(), dev));
        let (tx, rx) = mpsc::unbounded_channel();
        let (events, _) = broadcast::channel(1024);
        let mut controller = Controller::new(open_net, store, programs, dev.to_owned(), tx.clone(), events.clone())?;
        controller.recover();
        controller.log(Severity::Info, &format!("vpn-daemon {VERSION} started"));

        let listener = listen()?;
        tokio::spawn(ipc::listen(listener, ipc::Hub { commands: tx.clone(), events }));
        tokio::spawn(async move {
            shutdown.await;
            let _ = tx.send(Msg::Shutdown);
        });
        ready();
        controller.run(rx).await;
        Ok(())
    })
}
