//! Serves clients on the local socket, or on the named pipe under Windows.

use crate::controller::Msg;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::sync::{broadcast, mpsc, oneshot};
use vpnsuite_protocol::transport::{read_message, write_message};
use vpnsuite_protocol::{Command, Event, Reply, Request, ServerMsg};
use zeroize::Zeroize;

const MAX_CLIENTS: usize = 128;
/// So that one user cannot lock the others out.
const MAX_CLIENTS_PER_USER: usize = 16;
/// Clients that only ask questions have no reason to stay longer.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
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
            () = tokio::time::sleep(IDLE_TIMEOUT), if events.is_none() => return Ok(()),
            event = next_event(&mut events) => {
                let Some(event) = event else { return Ok(()) };
                write(&mut writer, &ServerMsg::Event { event }).await?;
            }
        }
    }
}

/// Identifies the user behind a connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum UserId {
    #[cfg(unix)]
    Uid(u32),
    #[cfg(windows)]
    Sid(String),
    /// The system does not tell. All of these share one allowance.
    #[cfg(any(windows, test))]
    Unknown,
}

/// Open connections by user.
type Users = Arc<Mutex<HashMap<UserId, usize>>>;

/// Counts a connection for as long as it exists.
struct Slot {
    users: Users,
    user: UserId,
}

impl Slot {
    fn take(users: &Users, user: UserId) -> Option<Self> {
        let mut counts = users.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.values().sum::<usize>() >= MAX_CLIENTS
            || counts.get(&user).is_some_and(|n| *n >= MAX_CLIENTS_PER_USER)
        {
            return None;
        }
        *counts.entry(user.clone()).or_default() += 1;
        Some(Self { users: users.clone(), user })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self.users.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = counts.get_mut(&self.user) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.user);
            }
        }
    }
}

fn spawn<S: AsyncRead + AsyncWrite + Send + 'static>(stream: S, user: UserId, hub: &Hub, users: &Users) {
    if let Some(slot) = Slot::take(users, user) {
        let hub = hub.clone();
        tokio::spawn(async move {
            let _ = serve(stream, hub).await;
            drop(slot);
        });
    }
}

#[cfg(unix)]
pub use unix::{Listener, bind, listen};
#[cfg(windows)]
pub use windows::{Listener, bind, listen};

#[cfg(unix)]
mod unix {
    use super::*;
    use anyhow::Context;
    use std::os::unix::fs::{PermissionsExt, chown};
    use tokio::net::UnixListener;

    pub type Listener = UnixListener;

    /// Bind the socket. Only root and members of `group` may connect.
    pub fn bind(path: &std::path::Path, group: &str) -> Result<Listener> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        // Nobody may connect before the group is set below.
        let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o177));
        let listener = UnixListener::bind(path);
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

    fn group_id(name: &str) -> Option<u32> {
        let text = std::fs::read_to_string("/etc/group").ok()?;
        text.lines().find_map(|l| {
            let mut f = l.split(':');
            (f.next() == Some(name)).then(|| f.nth(1)?.parse().ok())?
        })
    }

    pub async fn listen(listener: Listener, hub: Hub) -> Result<()> {
        let users = Users::default();
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let Ok(peer) = stream.peer_cred() else { continue };
                    spawn(stream, UserId::Uid(peer.uid()), &hub, &users);
                }
                Err(e) => {
                    eprintln!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await; // out of descriptors
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_user_cannot_take_every_connection() {
        #[cfg(unix)]
        let (me, other) = (UserId::Uid(1000), UserId::Unknown);
        #[cfg(windows)]
        let (me, other) = (UserId::Sid("S-1-5-21-1".into()), UserId::Unknown);
        let users = Users::default();
        let mine: Vec<_> = (0..MAX_CLIENTS_PER_USER).map(|_| Slot::take(&users, me.clone()).unwrap()).collect();
        assert!(Slot::take(&users, me.clone()).is_none());
        assert!(Slot::take(&users, other).is_some());
        drop(mine);
        assert!(Slot::take(&users, me).is_some());
        assert!(users.lock().unwrap().is_empty());
    }
}
