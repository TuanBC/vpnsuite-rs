//! Serves clients on the local socket.

use crate::controller::Msg;
use anyhow::Result;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::sync::{Semaphore, broadcast, mpsc, oneshot};
use vpnsuite_protocol::transport::{read_message, write_message};
use vpnsuite_protocol::{Command, Event, Reply, Request, ServerMsg};
use zeroize::Zeroize;

const MAX_CLIENTS: usize = 32;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct Hub {
    pub commands: mpsc::UnboundedSender<Msg>,
    pub events: broadcast::Sender<Event>,
}

async fn write<W: AsyncWrite + Unpin>(writer: &mut W, message: &ServerMsg) -> std::io::Result<()> {
    tokio::time::timeout(WRITE_TIMEOUT, write_message(writer, message)).await?
}

async fn next_event(rx: &mut Option<broadcast::Receiver<Event>>) -> Option<Event> {
    let Some(events) = rx else { return std::future::pending().await };
    loop {
        match events.recv().await {
            Ok(event) => return Some(event),
            Err(broadcast::error::RecvError::Lagged(_)) => {} // slow client: skip ahead
            Err(broadcast::error::RecvError::Closed) => return None,
        }
    }
}

async fn serve<S: AsyncRead + AsyncWrite>(stream: S, hub: Hub) -> std::io::Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let mut events = None;
    loop {
        tokio::select! {
            message = read_message(&mut reader, &mut buf) => {
                let Some(mut line) = message? else { return Ok(()) };
                let request = serde_json::from_slice::<Request>(&line);
                line.zeroize(); // may hold credentials
                let (id, reply) = match request {
                    Ok(Request { id, command }) => {
                        if matches!(command, Command::Subscribe) {
                            // Before asking for the status, so no change is missed.
                            events = Some(hub.events.subscribe());
                        }
                        let (tx, rx) = oneshot::channel();
                        let _ = hub.commands.send(Msg::Command { command, reply: tx });
                        (id, rx.await.unwrap_or_else(|_| Reply::Error("the daemon is shutting down".into())))
                    }
                    Err(_) => (0, Reply::Error("malformed request".into())), // never echo the content
                };
                write(&mut writer, &ServerMsg::Reply { id, reply }).await?;
            }
            event = next_event(&mut events) => {
                let Some(event) = event else { return Ok(()) };
                write(&mut writer, &ServerMsg::Event { event }).await?;
            }
        }
    }
}

#[cfg(unix)]
pub type Listener = tokio::net::UnixListener;

fn spawn<S: AsyncRead + AsyncWrite + Send + 'static>(stream: S, hub: &Hub, slots: &Arc<Semaphore>) {
    if let Ok(slot) = slots.clone().try_acquire_owned() {
        let hub = hub.clone();
        tokio::spawn(async move {
            let _ = serve(stream, hub).await;
            drop(slot);
        });
    }
}

/// Bind the socket. Only root and members of `group` may connect.
#[cfg(unix)]
pub fn bind(path: &std::path::Path, group: &str) -> Result<Listener> {
    use anyhow::Context;
    use std::os::unix::fs::{PermissionsExt, chown};
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    // Nobody may connect before the group is set below.
    let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
    let listener = tokio::net::UnixListener::bind(path);
    rustix::process::umask(old);
    let listener = listener.with_context(|| format!("cannot listen on {}", path.display()))?;
    if let Some(gid) = group_id(group) {
        chown(path, None, Some(gid))?;
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o660))?;
    } else {
        eprintln!("group \"{group}\" does not exist: only root can control the VPN");
    }
    Ok(listener)
}

#[cfg(unix)]
fn group_id(name: &str) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/group").ok()?;
    text.lines().find_map(|l| {
        let mut f = l.split(':');
        (f.next() == Some(name)).then(|| f.nth(1)?.parse().ok())?
    })
}

#[cfg(unix)]
pub async fn listen(listener: Listener, hub: Hub) -> Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => spawn(stream, &hub, &slots),
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await; // out of descriptors
            }
        }
    }
}
