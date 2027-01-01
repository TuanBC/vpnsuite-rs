use crate::conf::{Config, Endpoint};
use crate::device::{Device, Options};
use anyhow::{Context, Result, anyhow};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
};
use vpnsuite_backend::Severity;
use vpnsuite_backend::{BackendEvent, EventSink, Progress, Stats, TunnelSession};
#[cfg(unix)]
use {crate::device::Driver, vpnsuite_core_net::ProcessRef};

const NO_DEVICE: &str = "there is no WireGuard interface";
const POLL: Duration = Duration::from_millis(250);
/// A peer that is alive answers data within 10 seconds, if only with an empty
/// packet. Twice that means it is gone.
const UNANSWERED: Duration = Duration::from_secs(20);
/// How often to look up the server again and start over while there is no answer.
const RETRY: Duration = Duration::from_secs(10);
/// Length of an empty packet, which needs no answer.
const KEEPALIVE_BYTES: u64 = 32;

enum Request {
    Ack(u64, bool),
    Resolved(u64, Option<Vec<IpAddr>>),
    Reconnect,
    Stop,
    Dormant(bool),
}

/// Handle to a session, which runs on a thread of its own.
pub struct WireGuard {
    requests: Sender<Request>,
    shared: Arc<Shared>,
}

struct Shared {
    events: EventSink,
    ended: AtomicBool,
    /// Held while the session changes anything; see [`Shared::touch`].
    changing: Mutex<()>,
    #[cfg(unix)]
    helper: Mutex<Option<Child>>,
}

/// How long the end waits for a change of the device that is under way. One
/// that hangs must not hang the daemon, which kills the session for that.
const STUCK: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 5000 });

impl Shared {
    /// Report the end once, whoever notices it first.
    fn end(&self, reason: Option<String>) {
        // First, so that a change that waits for the helper returns.
        self.kill_helper();
        // From here on no change begins.
        let first = !self.ended.swap(true, Ordering::SeqCst);
        let give_up = Instant::now() + STUCK;
        while matches!(self.changing.try_lock(), Err(TryLockError::WouldBlock)) && Instant::now() < give_up {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.kill_helper(); // one that was started in the meantime
        if first {
            (self.events)(BackendEvent::Exit(reason));
        }
    }

    fn kill_helper(&self) {
        #[cfg(unix)]
        if let Some(mut helper) = self.helper.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = helper.kill();
            let _ = helper.wait();
        }
    }

    /// Change the device, unless the session has ended. The thread may have
    /// been stuck while it was killed, and the interface of that name may be
    /// the next session's by now. No change begins once the session has ended,
    /// and the end is reported after the one under way, unless that one hangs.
    fn touch<T>(&self, change: impl FnOnce() -> T) -> Result<T, Stopped> {
        let _changing = self.changing.lock().unwrap_or_else(PoisonError::into_inner);
        if self.ended.load(Ordering::SeqCst) { Err(Stopped) } else { Ok(change()) }
    }

    fn emit(&self, event: BackendEvent) {
        if !self.ended.load(Ordering::SeqCst) {
            (self.events)(event);
        }
    }
}

impl WireGuard {
    pub fn start(config: Config, options: Options, events: EventSink) -> Result<Self> {
        let (requests, inbox) = channel();
        let shared = Arc::new(Shared {
            events,
            ended: AtomicBool::new(false),
            changing: Mutex::new(()),
            #[cfg(unix)]
            helper: Mutex::new(None),
        });
        let session = Session {
            config,
            options,
            device: None,
            inbox,
            shared: shared.clone(),
            next_id: 1,
            pending: VecDeque::new(),
            addresses: HashMap::new(),
            earlier: (0, 0),
            current: (0, 0),
        };
        std::thread::Builder::new().name("wireguard".into()).spawn(move || session.run())?;
        Ok(Self { requests, shared })
    }
}

impl TunnelSession for WireGuard {
    fn ack(&mut self, id: u64, ok: bool) {
        let _ = self.requests.send(Request::Ack(id, ok));
    }
    fn resolved(&mut self, id: u64, addresses: Option<Vec<IpAddr>>) {
        let _ = self.requests.send(Request::Resolved(id, addresses));
    }
    fn reconnect(&mut self) {
        let _ = self.requests.send(Request::Reconnect);
    }
    fn stop(&mut self) {
        let _ = self.requests.send(Request::Stop);
    }
    fn kill(&mut self) {
        self.shared.end(None); // the thread may be stuck in a name lookup
    }
    fn supports_dormant(&self) -> bool {
        true
    }
    fn set_dormant(&mut self, dormant: bool) {
        let _ = self.requests.send(Request::Dormant(dormant));
    }
}

impl Drop for WireGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Stopped;

/// Why a session ends.
enum End {
    Stopped,
    Failed(anyhow::Error),
}

impl From<Stopped> for End {
    fn from(_: Stopped) -> Self {
        Self::Stopped
    }
}
impl From<anyhow::Error> for End {
    fn from(e: anyhow::Error) -> Self {
        Self::Failed(e)
    }
}

#[derive(Clone, Copy)]
enum Link {
    /// Waiting for a handshake; start over at this time.
    Waiting(Instant),
    /// Working, with the time since which data has been unanswered.
    Up(Option<Instant>),
    Dormant,
}

struct Session {
    config: Config,
    options: Options,
    device: Option<Device>,
    inbox: Receiver<Request>,
    shared: Arc<Shared>,
    next_id: u64,
    /// Requests that arrived while an answer was awaited.
    pending: VecDeque<Request>,
    /// Resolved endpoints by peer.
    addresses: HashMap<[u8; 32], SocketAddr>,
    /// Bytes counted before the peers were last recreated.
    earlier: (u64, u64),
    current: (u64, u64),
}

/// The daemon's answer to a lookup, or the system's. The system is also asked
/// when the daemon found nothing: it knows names that no name server does, and
/// the packet filter decides what it may send for that.
fn addresses(answer: Option<Vec<IpAddr>>, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    match answer {
        Some(found) if !found.is_empty() => Ok(found.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()),
        _ => (host, port).to_socket_addrs().map(Iterator::collect),
    }
}

/// The addresses to try, in order, for a peer that uses `known`; none to stay.
/// `rotate`: it did not answer there, so the others come first, one after the
/// other on each retry.
fn candidates(mut found: Vec<SocketAddr>, known: Option<&SocketAddr>, rotate: bool) -> Vec<SocketAddr> {
    let Some(known) = known.filter(|known| found.contains(known)) else { return found };
    if !rotate {
        return Vec::new();
    }
    // Name servers change the order of their answers.
    found.sort();
    found.dedup();
    let at = found.iter().position(|a| a == known).unwrap_or(0);
    found.rotate_left(at);
    found.split_off(1)
}

/// Whether a process has given up every identity but `uid`.
#[cfg(unix)]
fn runs_as(pid: u32, uid: u32) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let ids = status.lines().find_map(|l| l.strip_prefix("Uid:"));
    ids.is_some_and(|ids| ids.split_whitespace().all(|id| id.parse() == Ok(uid)))
}

impl Session {
    fn run(mut self) {
        let reason = match self.session() {
            Err(End::Failed(e)) => Some(format!("{e:#}")),
            Err(End::Stopped) | Ok(()) => None,
        };
        // Before the daemon hears of the end and takes the tunnel down.
        self.device = None;
        self.shared.end(reason);
    }

    fn log(&self, severity: Severity, text: impl Into<String>) {
        self.shared.emit(BackendEvent::Note(severity, text.into()));
    }

    fn progress(&self, progress: Progress) {
        self.shared.emit(BackendEvent::Progress(progress));
    }

    /// Send an event that wants an answer, and wait for it.
    fn ask(&mut self, event: impl FnOnce(u64) -> BackendEvent) -> Result<bool, Stopped> {
        let id = self.next_id;
        self.next_id += 1;
        self.shared.emit(event(id));
        loop {
            match self.inbox.recv() {
                Ok(Request::Ack(answered, ok)) if answered == id => return Ok(ok),
                Ok(Request::Stop) | Err(_) => return Err(Stopped),
                Ok(other) => self.pending.push_back(other),
            }
        }
    }

    fn session(&mut self) -> Result<(), End> {
        self.progress(Progress::Resolving);
        self.resolve(false)?;
        if self.addresses.is_empty() {
            return Err(anyhow!("The server cannot be found or reached").into());
        }

        self.progress(Progress::SettingUp);
        let device = self.create_device()?;
        self.shared.touch(|| device.configure(&self.config))?.context("cannot configure WireGuard")?;
        self.device = Some(device);
        self.recreate_peers()?;
        let tunnel = self.config.tunnel(&self.options.dev);
        let config = Box::new(tunnel.clone());
        if !self.ask(|id| BackendEvent::BringUp { id, config })? {
            return Err(End::Stopped); // the daemon knows the reason
        }

        if let Some(device) = &self.device {
            self.shared.touch(|| device.start(&self.config, &self.addresses))??;
        }

        self.progress(Progress::Securing);
        let mut link = Link::Waiting(Instant::now() + RETRY);
        let mut announced = false;
        let mut explained = false;
        loop {
            let request = match self.pending.pop_front() {
                Some(request) => Ok(request),
                None => self.inbox.recv_timeout(POLL),
            };
            match request {
                Ok(Request::Stop) | Err(RecvTimeoutError::Disconnected) => return Err(End::Stopped),
                Ok(Request::Dormant(true)) => {
                    self.remove_peers()?;
                    link = Link::Dormant;
                }
                Ok(Request::Reconnect) if matches!(link, Link::Dormant) => {} // stay silent
                Ok(Request::Reconnect | Request::Dormant(false)) => {
                    self.recreate_peers()?;
                    self.progress(Progress::Retrying);
                    link = Link::Waiting(Instant::now() + RETRY);
                }
                Ok(Request::Ack(..) | Request::Resolved(..)) | Err(RecvTimeoutError::Timeout) => {}
            }
            let before = self.current;
            let stats = self.poll()?;
            self.shared.emit(BackendEvent::Stats(stats));
            let now = Instant::now();
            link = match link {
                Link::Dormant => Link::Dormant,
                Link::Waiting(_) if stats.last_handshake_secs.is_some() => {
                    let device = self.device.as_ref().context(NO_DEVICE)?;
                    self.shared.touch(|| device.set_keepalive(&self.config))??;
                    if !announced {
                        announced = true;
                        let cipher = Some("ChaCha20-Poly1305".to_owned());
                        let control = Some("Noise IKpsk2, Curve25519".to_owned());
                        self.shared.emit(BackendEvent::Cipher { data: cipher, digest: None, control });
                        let config = Box::new(tunnel.clone());
                        if !self.ask(|id| BackendEvent::Tunnel { id, config })? {
                            return Err(End::Stopped);
                        }
                    }
                    let endpoint = self.addresses.values().next().map(ToString::to_string).unwrap_or_default();
                    self.shared.emit(BackendEvent::Connected {
                        endpoint,
                        transport: "UDP".into(),
                        servers: self.addresses.values().map(SocketAddr::ip).collect(),
                    });
                    Link::Up(None)
                }
                Link::Waiting(until) if now >= until => {
                    if !explained {
                        explained = true;
                        self.log(
                            Severity::Warning,
                            "No answer from the server. WireGuard gives no reason: check the keys, the address and port, \
                             and that UDP is not blocked",
                        );
                    }
                    self.resolve(true)?;
                    self.recreate_peers()?;
                    Link::Waiting(now + RETRY)
                }
                Link::Waiting(until) => Link::Waiting(until),
                Link::Up(_) if self.current.0 > before.0 => Link::Up(None),
                Link::Up(None) if self.current.1 > before.1 + KEEPALIVE_BYTES => Link::Up(Some(now)),
                Link::Up(Some(since)) if now - since > UNANSWERED => {
                    self.log(Severity::Warning, "The server stopped answering");
                    self.progress(Progress::Retrying);
                    self.resolve(true)?;
                    self.recreate_peers()?;
                    Link::Waiting(now + RETRY)
                }
                up => up,
            };
        }
    }

    /// The addresses of a server. While traffic is held, only the daemon can
    /// look a name up: the system's lookups would lead into the tunnel.
    fn look_up(&mut self, endpoint: &Endpoint) -> Result<std::io::Result<Vec<SocketAddr>>, Stopped> {
        let (host, port) = (endpoint.host.as_str(), endpoint.port);
        if let Ok(ip) = host.parse() {
            return Ok(Ok(vec![SocketAddr::new(ip, port)]));
        }
        let id = self.next_id;
        self.next_id += 1;
        self.shared.emit(BackendEvent::Resolve { id, host: host.to_owned() });
        let answer = loop {
            match self.inbox.recv() {
                Ok(Request::Resolved(answered, addresses)) if answered == id => break addresses,
                Ok(Request::Stop) | Err(_) => return Err(Stopped),
                Ok(other) => self.pending.push_back(other),
            }
        };
        Ok(addresses(answer, host, port))
    }

    /// Look up every endpoint and have its address kept outside the tunnel.
    /// An address that cannot be looked up now keeps its earlier value. With
    /// `rotate`, a server with several addresses gets the next one.
    fn resolve(&mut self, rotate: bool) -> Result<(), Stopped> {
        let endpoints: Vec<([u8; 32], Endpoint)> =
            self.config.peers.iter().filter_map(|p| Some((p.public_key, p.endpoint.clone()?))).collect();
        for (peer, endpoint) in endpoints {
            let answer = self.look_up(&endpoint)?;
            // The system's lookup can outlast a kill.
            if self.shared.ended.load(Ordering::SeqCst) {
                return Err(Stopped);
            }
            let found = match answer {
                Ok(addresses) => addresses,
                Err(e) => {
                    self.log(Severity::Warning, format!("Cannot look up {}: {e}", endpoint.host));
                    continue;
                }
            };
            for address in candidates(found, self.addresses.get(&peer), rotate) {
                let ip = address.ip();
                if self.ask(|id| BackendEvent::Protect { id, ip })? {
                    self.log(Severity::Info, format!("Contacting {address} via UDP"));
                    self.addresses.insert(peer, address);
                    break;
                }
            }
        }
        Ok(())
    }

    /// The kernel's interface, or one from the helper program.
    #[cfg(unix)]
    fn create_device(&mut self) -> Result<Device, End> {
        if self.options.driver != Driver::Userspace {
            if self.ask(|id| BackendEvent::CreateInterface { id })? {
                self.log(Severity::Info, "Using WireGuard in the kernel");
                return Ok(Device::kernel(&self.options.dev)?);
            }
            if self.options.driver == Driver::Kernel {
                return Err(anyhow!("This kernel does not support WireGuard").into());
            }
        }
        self.log(Severity::Info, "Using WireGuard in user space");
        let socket = PathBuf::from("/var/run/wireguard").join(format!("{}.sock", self.options.dev));
        self.shared.touch(|| std::fs::remove_file(&socket).ok())?; // left by a crash
        let program = &self.options.helper;
        let mut command = Command::new(program);
        command
            .arg(&self.options.dev)
            .arg(self.options.account.uid.to_string())
            .arg(self.options.account.gid.to_string())
            .args(crate::device::privileged_port(&self.config).map(|port| port.to_string()))
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        let pid = self.shared.touch(|| -> std::io::Result<u32> {
            let helper = command.spawn()?;
            let pid = helper.id();
            *self.shared.helper.lock().unwrap_or_else(PoisonError::into_inner) = Some(helper);
            Ok(pid)
        })?;
        let pid = pid.with_context(|| format!("cannot start {}", program.display()))?;
        if let Some(process) = ProcessRef::of(pid) {
            self.shared.emit(BackendEvent::Process(process));
        }
        let device = Device::userspace(&self.options.dev)?;
        let uid = self.options.account.uid;
        for _ in 0..100 {
            // Configured only once it runs as that account: see `Device::configure`.
            if device.read().is_ok() && runs_as(pid, uid) {
                return Ok(device);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(anyhow!("User-space WireGuard did not start").into())
    }

    /// The adapter exists for as long as the returned value.
    #[cfg(windows)]
    fn create_device(&mut self) -> Result<Device, End> {
        Ok(self.shared.touch(|| Device::create(&self.options))??)
    }

    /// Recreated peers count from zero.
    fn count_and_reset(&mut self) {
        self.earlier = (self.earlier.0 + self.current.0, self.earlier.1 + self.current.1);
        self.current = (0, 0);
    }

    /// Forget all sessions and shake hands again.
    fn recreate_peers(&mut self) -> Result<(), End> {
        self.count_and_reset();
        self.shared.touch(|| {
            let device = self.device.as_ref().context(NO_DEVICE)?;
            device.recreate_peers(&self.config, &self.addresses)
        })??;
        Ok(())
    }

    fn remove_peers(&mut self) -> Result<(), End> {
        self.count_and_reset();
        self.shared.touch(|| self.device.as_ref().context(NO_DEVICE)?.remove_peers())??;
        Ok(())
    }

    fn poll(&mut self) -> Result<Stats> {
        let reading = self.device.as_ref().context(NO_DEVICE)?.read()?;
        self.current = (reading.rx_bytes, reading.tx_bytes);
        Ok(Stats {
            rx_bytes: self.earlier.0 + self.current.0,
            tx_bytes: self.earlier.1 + self.current.1,
            last_handshake_secs: reading.handshake_age,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_that_does_not_answer_gets_its_next_address() {
        let at = |last: u8| SocketAddr::from(([192, 0, 2, last], 1));
        let all = vec![at(3), at(1), at(2)];
        assert_eq!(candidates(all.clone(), None, false), all);
        assert!(candidates(all.clone(), Some(&at(1)), false).is_empty());
        assert_eq!(candidates(all.clone(), Some(&at(9)), true), all, "it has moved");
        assert_eq!(candidates(all.clone(), Some(&at(1)), true), [at(2), at(3)]);
        assert_eq!(candidates(all.clone(), Some(&at(3)), true), [at(1), at(2)]);
        assert!(candidates(vec![at(1)], Some(&at(1)), true).is_empty());
    }

    #[test]
    fn the_system_is_asked_when_the_daemon_finds_nothing() {
        let found = addresses(Some(vec![IpAddr::from([192, 0, 2, 1])]), "localhost", 5).unwrap();
        assert_eq!(found, [SocketAddr::from(([192, 0, 2, 1], 5))]);
        for answer in [None, Some(Vec::new())] {
            let found = addresses(answer, "localhost", 5).unwrap();
            assert!(found.iter().all(|a| a.ip().is_loopback() && a.port() == 5) && !found.is_empty());
        }
        assert!(addresses(Some(Vec::new()), "nowhere.invalid", 5).is_err());
    }

    #[cfg(unix)]
    fn session(config: Config) -> Session {
        let account = vpnsuite_backend::Account { uid: 990, gid: 990 };
        let options = Options { driver: Driver::Auto, helper: "wg-userspace".into(), dev: "tun".into(), account };
        let events: EventSink = Arc::new(|_| {});
        let shared = Arc::new(Shared {
            events,
            ended: AtomicBool::new(false),
            changing: Mutex::new(()),
            helper: Mutex::new(None),
        });
        Session {
            config,
            options,
            device: None,
            inbox: channel().1,
            shared,
            next_id: 1,
            pending: VecDeque::new(),
            addresses: HashMap::new(),
            earlier: (0, 0),
            current: (0, 0),
        }
    }

    /// A session that was killed while its thread was busy, as that thread sees
    /// it: the daemon has been told of the end, and may have begun another.
    #[cfg(unix)]
    fn killed() -> Session {
        // Keys of all ones and all twos: 32 bytes each.
        let (one, two) = (format!("{}E=", "AQEB".repeat(10) + "AQ"), format!("{}I=", "AgIC".repeat(10) + "Ag"));
        let text = format!(
            "[Interface]\nPrivateKey = {one}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {two}\n\
             AllowedIPs = 10.0.0.0/24\nEndpoint = 192.0.2.1:51820\n"
        );
        let mut session = session(Config::parse(&text).unwrap().0);
        for peer in &session.config.peers {
            session.addresses.insert(peer.public_key, "192.0.2.1:51820".parse().unwrap());
        }
        session.shared.end(None);
        session
    }

    #[cfg(unix)]
    #[test]
    fn a_change_that_hangs_does_not_hang_the_end() {
        let shared = session(killed().config.clone()).shared;
        let (begun, wait) = (channel(), channel::<()>());
        let busy = shared.clone();
        let change = std::thread::spawn(move || {
            busy.touch(|| {
                begun.0.send(()).unwrap();
                // Released only after the end, or by the test giving up.
                wait.1.recv_timeout(Duration::from_secs(30)).is_ok()
            })
        });
        begun.1.recv().unwrap();
        shared.end(None);
        wait.0.send(()).unwrap();
        assert!(matches!(change.join().unwrap(), Ok(true)), "the end waited for the change");
    }

    #[cfg(unix)]
    #[test]
    fn a_killed_session_does_not_go_on_after_a_lookup() {
        assert!(killed().resolve(true).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_killed_session_leaves_the_device_alone() {
        // Without a device, an attempt to write to one is an error of its own.
        assert!(matches!(killed().recreate_peers(), Err(End::Stopped)));
        assert!(matches!(killed().remove_peers(), Err(End::Stopped)));
    }
}
