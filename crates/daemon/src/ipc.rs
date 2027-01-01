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
/// How often an open connection that only listens is asked whether its user may
/// still be here.
const MEMBERSHIP_INTERVAL: Duration = Duration::from_secs(10);

/// Whether the user of a connection may still control the VPN.
type Allowed = Box<dyn Fn() -> bool + Send>;

/// Who a client is, as far as access goes.
#[cfg(any(windows, test))]
#[derive(Debug, Default)]
pub struct Identity {
    pub user: String,
    /// The groups that grant something in this token.
    pub groups: Vec<String>,
}

/// Whether `client` may control the VPN while `members` are in its group. The
/// system and elevated administrators always may.
///
/// The pipe's access list is made once and groups stay in a token until the user
/// signs out, so this is what makes removing somebody take effect. The group
/// itself does not count for that reason: only who is in it now.
#[cfg(any(windows, test))]
fn may_use(client: &Identity, members: &[String]) -> bool {
    const SYSTEM: &str = "S-1-5-18";
    const ADMINISTRATORS: &str = "S-1-5-32-544";
    client.user == SYSTEM
        || members.contains(&client.user)
        || client.groups.iter().any(|g| g == ADMINISTRATORS || members.contains(g))
}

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

async fn serve<S: AsyncRead + AsyncWrite>(stream: S, hub: Hub, allowed: Allowed) -> std::io::Result<()> {
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    let mut events = None;
    let mut check = tokio::time::interval(MEMBERSHIP_INTERVAL);
    loop {
        tokio::select! {
            message = read_message(&mut reader, &mut buf) => {
                let Some(mut line) = message? else { return Ok(()) };
                if !allowed() {
                    line.zeroize();
                    return Ok(()); // no longer a member: closed without a word
                }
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
            _ = check.tick(), if events.is_some() => {
                if !allowed() {
                    return Ok(());
                }
            }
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

fn spawn<S: AsyncRead + AsyncWrite + Send + 'static>(
    stream: S,
    user: UserId,
    allowed: Allowed,
    hub: &Hub,
    users: &Users,
) {
    if let Some(slot) = Slot::take(users, user) {
        let hub = hub.clone();
        tokio::spawn(async move {
            let _ = serve(stream, hub, allowed).await;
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
                    // The kernel checked the socket's permissions against the groups of
                    // the client's session.
                    spawn(stream, UserId::Uid(peer.uid()), Box::new(|| true), &hub, &users);
                }
                Err(e) => {
                    eprintln!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(200)).await; // out of descriptors
                }
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use crate::platform::security::{Descriptor, local_group, local_group_members, pipe_client};
    use anyhow::Context;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use vpnsuite_protocol::transport::CLIENT_ACCESS;

    pub struct Listener {
        name: String,
        descriptor: Descriptor,
        /// Waits for the next client. There is always one, so that nobody else can
        /// take over the name.
        next: NamedPipeServer,
        group: String,
    }

    /// Who may use the pipe: the system, administrators and `allowed` (the group
    /// and its members), but nobody over the network. Administrators own it, which clients
    /// check.
    ///
    /// The group mirrors Linux. "Everyone at the keyboard" would be simpler, but
    /// on a shared computer it would let any user redirect the others' traffic.
    ///
    /// Members get [`CLIENT_ACCESS`] and not "generic write", which contains the
    /// right to create further instances of the pipe. With it, one member could
    /// pose as the service and collect the passwords of others.
    fn access(allowed: &[String]) -> String {
        let members: String = allowed.iter().map(|sid| format!("(A;;{CLIENT_ACCESS:#x};;;{sid})")).collect();
        format!("O:BAD:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA){members}")
    }

    fn create(name: &str, descriptor: &Descriptor, first: bool) -> std::io::Result<NamedPipeServer> {
        let mut attributes = descriptor.attributes();
        let mut options = ServerOptions::new();
        options.first_pipe_instance(first).reject_remote_clients(true);
        // SAFETY: a valid SECURITY_ATTRIBUTES that outlives the call.
        unsafe { options.create_with_security_attributes_raw(name, (&raw mut attributes).cast()) }
    }

    pub fn bind(name: &str, group: &str) -> Result<Listener> {
        let mut allowed = Vec::new();
        match local_group(group) {
            Some(sid) => {
                allowed.push(sid);
                // Read once: who is added later gets in with the group, after
                // signing in again.
                allowed.extend(local_group_members(group));
            }
            None => eprintln!(
                "no group \"{group}\" on this computer, so only administrators can control the VPN \
                 (this is normal for the portable version)"
            ),
        }
        let descriptor = Descriptor::parse(&access(&allowed))?;
        // Fails if the name is taken, whoever took it.
        let next = create(name, &descriptor, true).with_context(|| format!("cannot listen on {name}"))?;
        Ok(Listener { name: name.to_owned(), descriptor, next, group: group.to_owned() })
    }

    pub async fn listen(mut listener: Listener, hub: Hub) -> Result<()> {
        let users = Users::default();
        loop {
            let connected = listener.next.connect().await;
            // The successor must exist before this one can end.
            let next = loop {
                match create(&listener.name, &listener.descriptor, false) {
                    Ok(next) => break next,
                    Err(e) => {
                        eprintln!("cannot accept more clients: {e}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            };
            let pipe = std::mem::replace(&mut listener.next, next);
            if connected.is_ok() {
                let client = pipe_client(&pipe);
                let user = client.as_ref().map_or(UserId::Unknown, |c| UserId::Sid(c.user.clone()));
                let group = listener.group.clone();
                // Somebody who cannot be told apart is let in by nobody.
                let allowed =
                    Box::new(move || client.as_ref().is_some_and(|c| may_use(c, &local_group_members(&group))));
                spawn(pipe, user, allowed, &hub, &users);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::controller::Msg;
        use vpnsuite_protocol::transport::Client;

        #[test]
        fn members_cannot_create_pipes() {
            const FILE_CREATE_PIPE_INSTANCE: u32 = 4;
            const { assert!(CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE == 0) };
            let two = ["S-1-5-32-545".to_owned(), "S-1-5-21-1-2-3-1001".to_owned()];
            assert!(Descriptor::parse(&access(&two)).is_ok());
            assert!(access(&two).contains("S-1-5-21-1-2-3-1001"));
            assert!(!access(&[]).contains("BU"));
            assert!(local_group_members("Administrators").iter().any(|sid| sid.starts_with("S-1-5-")));
            assert!(local_group_members("no such group").is_empty());
        }

        fn name(test: &str) -> String {
            format!(r"\\.\pipe\vpnsuite-{test}-{}", std::process::id())
        }

        /// Wine 9 ignores this, so there the test fails.
        #[tokio::test]
        async fn a_name_that_is_taken_is_refused() {
            let _first = bind(&name("taken"), "no such group").unwrap();
            assert!(bind(&name("taken"), "no such group").is_err());
        }

        #[tokio::test]
        async fn serves_clients_and_tells_users_apart() {
            let name = name("serves");
            let listener = bind(&name, "no such group").unwrap();
            let (commands, mut queue) = mpsc::unbounded_channel();
            let (events, _) = broadcast::channel(4);
            tokio::spawn(listen(listener, Hub { commands, events }));
            tokio::spawn(async move {
                while let Some(Msg::Command { reply, .. }) = queue.recv().await {
                    let _ = reply.send(Reply::Ok);
                }
            });
            for _ in 0..3 {
                let mut client = Client::connect(&name).await.unwrap();
                assert!(matches!(client.call(Command::Resume).await.unwrap(), Reply::Ok));
            }
            let server = create(&format!("{name}-2"), &Descriptor::parse(&access(&[])).unwrap(), true).unwrap();
            let client = std::fs::File::options().read(true).write(true).open(format!("{name}-2")).unwrap();
            server.connect().await.unwrap();
            let client_identity = pipe_client(&server).unwrap();
            assert!(client_identity.user.starts_with("S-1-") && !client_identity.groups.is_empty());
            drop(client);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_may_use_follows_the_members_of_the_moment() {
        let text = |all: &[&str]| all.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let client = |user: &str, groups: &[&str]| Identity { user: user.into(), groups: text(groups) };
        let (alice, group) = ("S-1-5-21-1-1001", "S-1-5-21-1-2000");
        // Signed in with the group, then removed from it.
        let removed = client(alice, &[group, "S-1-5-32-545"]);
        assert!(may_use(&removed, &text(&[alice])));
        assert!(!may_use(&removed, &[]));
        // Through a group that is a member, as "everyone who signs in".
        assert!(may_use(&client(alice, &["S-1-5-4"]), &text(&["S-1-5-4"])));
        assert!(may_use(&client(alice, &["S-1-5-32-544"]), &[]));
        assert!(may_use(&client("S-1-5-18", &[]), &[]));
    }

    /// A connection ends at the first request after its user lost the right.
    #[tokio::test]
    async fn a_user_who_lost_the_right_is_dropped() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(4096);
        let (commands, mut queue) = mpsc::unbounded_channel();
        let (events, _) = broadcast::channel(4);
        let allowed = Arc::new(AtomicBool::new(true));
        let asked = allowed.clone();
        let check = Box::new(move || asked.load(Ordering::Relaxed));
        let served = tokio::spawn(serve(server, Hub { commands, events }, check));
        let request = b"{\"id\":1,\"cmd\":\"disconnect\"}\n";
        client.write_all(request).await.unwrap();
        let Some(Msg::Command { reply, .. }) = queue.recv().await else { panic!() };
        reply.send(Reply::Ok).unwrap();
        let mut answer = [0; 256];
        assert!(client.read(&mut answer).await.unwrap() > 0);
        allowed.store(false, Ordering::Relaxed);
        client.write_all(request).await.unwrap();
        assert_eq!(client.read(&mut answer).await.unwrap(), 0, "the connection is still open");
        served.await.unwrap().unwrap();
        assert!(queue.try_recv().is_err(), "the command reached the controller");
    }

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
