use crate::conf::{Config, Endpoint};
use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use socket2::{Domain, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use vpnsuite_backend::{Account, BackendEvent, EventSink, Progress, Stats, TunnelSession};
use vpnsuite_core_net::ProcessRef;
use wireguard_control::{Backend, Device, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder};

const POLL: Duration = Duration::from_millis(250);
/// A peer that is alive answers data within 10 seconds, if only with an empty
/// packet. Twice that means it is gone.
const UNANSWERED: Duration = Duration::from_secs(20);
/// How often to look up the server again and start over while there is no answer.
const RETRY: Duration = Duration::from_secs(10);
/// Length of an empty packet, which needs no answer.
const KEEPALIVE_BYTES: u64 = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    /// The kernel module, or user space if there is none.
    Auto,
    Kernel,
    Userspace,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub driver: Driver,
    /// The `wg-userspace` program.
    pub helper: PathBuf,
    pub dev: String,
    pub account: Account,
}

enum Request {
    Ack(u64, bool),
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
    helper: Mutex<Option<Child>>,
}

impl Shared {
    /// Report the end once, whoever notices it first.
    fn end(&self, reason: Option<String>) {
        if let Some(mut helper) = self.helper.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = helper.kill();
            let _ = helper.wait();
        }
        if !self.ended.swap(true, Ordering::SeqCst) {
            (self.events)(BackendEvent::Exit(reason));
        }
    }

    fn emit(&self, event: BackendEvent) {
        if !self.ended.load(Ordering::SeqCst) {
            (self.events)(event);
        }
    }
}

impl WireGuard {
    pub fn start(config: Config, options: Options, events: EventSink) -> Result<Self> {
        let interface: InterfaceName = options.dev.parse().map_err(|_| anyhow!("invalid interface name"))?;
        let (requests, inbox) = channel();
        let shared = Arc::new(Shared { events, ended: AtomicBool::new(false), helper: Mutex::new(None) });
        let session = Session {
            config,
            options,
            interface,
            backend: Backend::Kernel,
            inbox,
            shared: shared.clone(),
            next_id: 1,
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

/// An address inside the tunnel that an empty packet may be sent to.
fn nudge_target(dns: &[IpAddr], allowed: &[IpNet]) -> Option<Ipv4Addr> {
    let v4 = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    };
    let server = dns.iter().find(|ip| allowed.iter().any(|net| net.contains(*ip))).copied();
    server.and_then(v4).or_else(|| {
        allowed.iter().find_map(|net| match net {
            // "Everything": an address reserved for documentation reaches nobody.
            IpNet::V4(net) if net.prefix_len() == 0 => Some(Ipv4Addr::new(192, 0, 2, 1)),
            IpNet::V4(net) => net.hosts().next(),
            IpNet::V6(_) => None,
        })
    })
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
    interface: InterfaceName,
    backend: Backend,
    inbox: Receiver<Request>,
    shared: Arc<Shared>,
    next_id: u64,
    /// Resolved endpoints by peer.
    addresses: HashMap<[u8; 32], SocketAddr>,
    /// Bytes counted before the peers were last recreated.
    earlier: (u64, u64),
    current: (u64, u64),
}

impl Session {
    fn run(mut self) {
        let reason = match self.session() {
            Err(End::Failed(e)) => Some(format!("{e:#}")),
            Err(End::Stopped) | Ok(()) => None,
        };
        self.shared.end(reason);
    }

    fn log(&self, text: impl Into<String>) {
        self.shared.emit(BackendEvent::Log(text.into()));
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
                Ok(_) => {} // nothing is connected yet that could be paused or moved
            }
        }
    }

    fn session(&mut self) -> Result<(), End> {
        self.progress(Progress::Resolving);
        self.resolve()?;
        if self.addresses.is_empty() {
            return Err(anyhow!("The server cannot be found or reached").into());
        }

        self.progress(Progress::SettingUp);
        self.create_interface()?;
        let mut update = DeviceUpdate::new().set_private_key(Key(self.config.private_key.0));
        if let Some(port) = self.config.listen_port {
            update = update.set_listen_port(port);
        }
        update.apply(&self.interface, self.backend).context("cannot configure WireGuard")?;
        self.recreate_peers()?;
        let tunnel = self.config.tunnel(&self.options.dev);
        let config = Box::new(tunnel.clone());
        if !self.ask(|id| BackendEvent::BringUp { id, config })? {
            return Err(End::Stopped); // the daemon knows the reason
        }

        self.nudge();

        self.progress(Progress::Securing);
        let mut link = Link::Waiting(Instant::now() + RETRY);
        let mut announced = false;
        let mut explained = false;
        loop {
            match self.inbox.recv_timeout(POLL) {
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
                Ok(Request::Ack(..)) | Err(RecvTimeoutError::Timeout) => {}
            }
            let before = self.current;
            let stats = self.poll()?;
            self.shared.emit(BackendEvent::Stats(stats));
            let now = Instant::now();
            link = match link {
                Link::Dormant => Link::Dormant,
                Link::Waiting(_) if stats.last_handshake_secs.is_some() => {
                    self.set_keepalive()?;
                    if !announced {
                        announced = true;
                        let cipher = Some("ChaCha20-Poly1305".to_owned());
                        let control = Some("Noise IKpsk2, Curve25519".to_owned());
                        self.shared.emit(BackendEvent::Cipher { data: cipher, control });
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
                            "No answer from the server. WireGuard gives no reason: check the keys, the address and port, \
                             and that UDP is not blocked",
                        );
                    }
                    self.resolve()?;
                    self.recreate_peers()?;
                    Link::Waiting(now + RETRY)
                }
                Link::Waiting(until) => Link::Waiting(until),
                Link::Up(_) if self.current.0 > before.0 => Link::Up(None),
                Link::Up(None) if self.current.1 > before.1 + KEEPALIVE_BYTES => Link::Up(Some(now)),
                Link::Up(Some(since)) if now - since > UNANSWERED => {
                    self.log("The server stopped answering");
                    self.progress(Progress::Retrying);
                    self.resolve()?;
                    self.recreate_peers()?;
                    Link::Waiting(now + RETRY)
                }
                up => up,
            };
        }
    }

    /// Look up every endpoint and have its address kept outside the tunnel.
    /// An address that cannot be looked up now keeps its earlier value.
    fn resolve(&mut self) -> Result<(), Stopped> {
        let endpoints: Vec<([u8; 32], Endpoint)> =
            self.config.peers.iter().filter_map(|p| Some((p.public_key, p.endpoint.clone()?))).collect();
        for (peer, endpoint) in endpoints {
            let found: Vec<SocketAddr> = match (endpoint.host.as_str(), endpoint.port).to_socket_addrs() {
                Ok(addresses) => addresses.collect(),
                Err(e) => {
                    self.log(format!("Cannot look up {}: {e}", endpoint.host));
                    continue;
                }
            };
            if self.addresses.get(&peer).is_some_and(|known| found.contains(known)) {
                continue;
            }
            for address in found {
                let ip = address.ip();
                if self.ask(|id| BackendEvent::Protect { id, ip })? {
                    self.log(format!("Contacting {address} via UDP"));
                    self.addresses.insert(peer, address);
                    break;
                }
            }
        }
        Ok(())
    }

    fn create_interface(&mut self) -> Result<(), End> {
        if self.options.driver != Driver::Userspace {
            if self.ask(|id| BackendEvent::CreateInterface { id })? {
                self.backend = Backend::Kernel;
                self.log("Using WireGuard in the kernel");
                return Ok(());
            }
            if self.options.driver == Driver::Kernel {
                return Err(anyhow!("This kernel does not support WireGuard").into());
            }
        }
        self.log("Using WireGuard in user space");
        let socket = PathBuf::from("/var/run/wireguard").join(format!("{}.sock", self.options.dev));
        let _ = std::fs::remove_file(&socket); // left by a crash
        let program = &self.options.helper;
        let helper = Command::new(program)
            .arg(&self.options.dev)
            .arg(self.options.account.uid.to_string())
            .arg(self.options.account.gid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .with_context(|| format!("cannot start {}", program.display()))?;
        let pid = helper.id();
        *self.shared.helper.lock().unwrap_or_else(PoisonError::into_inner) = Some(helper);
        if let Some(process) = ProcessRef::of(pid) {
            self.shared.emit(BackendEvent::Process(process));
        }
        self.backend = Backend::Userspace;
        for _ in 0..100 {
            if Device::get(&self.interface, self.backend).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(anyhow!("User-space WireGuard did not start").into())
    }

    /// Forget all sessions and shake hands again.
    ///
    /// WireGuard would wait for traffic first. In the kernel, a short keepalive
    /// starts it at once. boringtun cannot change a peer later, so there the
    /// interval has to be the final one, and [`Self::nudge`] starts it.
    fn recreate_peers(&mut self) -> Result<()> {
        self.count_and_reset();
        let peers: Vec<PeerConfigBuilder> = self
            .config
            .peers
            .iter()
            .map(|peer| {
                let mut p = PeerConfigBuilder::new(&Key(peer.public_key)).replace_allowed_ips();
                if let Some(key) = &peer.preshared_key {
                    p = p.set_preshared_key(Key(key.0));
                }
                if let Some(address) = self.addresses.get(&peer.public_key) {
                    p = p.set_endpoint(*address);
                    let probe = (self.backend == Backend::Kernel).then_some(1);
                    if let Some(secs) = probe.or(peer.keepalive) {
                        p = p.set_persistent_keepalive_interval(secs);
                    }
                }
                peer.allowed_ips.iter().fold(p, |p, net| p.add_allowed_ip(net.network(), net.prefix_len()))
            })
            .collect();
        self.apply(DeviceUpdate::new().replace_peers().add_peers(&peers))?;
        self.nudge();
        Ok(())
    }

    /// Send an empty datagram into the tunnel, so that user-space WireGuard has a
    /// reason to shake hands. No route is needed: the socket is bound to the
    /// interface. Before the interface is up this has no effect.
    fn nudge(&self) {
        if self.backend != Backend::Userspace {
            return;
        }
        for peer in self.config.peers.iter().filter(|p| self.addresses.contains_key(&p.public_key)) {
            if let Some(target) = nudge_target(&self.config.dns, &peer.allowed_ips) {
                let sent = Socket::new(Domain::IPV4, Type::DGRAM, None).and_then(|socket| {
                    socket.bind_device(Some(self.options.dev.as_bytes()))?;
                    // Port 9 is "discard".
                    socket.send_to(&[], &SocketAddr::from((target, 9)).into())
                });
                drop(sent); // the handshake then starts with the first real traffic
            }
        }
    }

    /// Back to the interval from the profile once the handshake is done.
    fn set_keepalive(&self) -> Result<()> {
        if self.backend != Backend::Kernel {
            return Ok(()); // already final, see `recreate_peers`
        }
        let peers: Vec<PeerConfigBuilder> = self
            .config
            .peers
            .iter()
            .map(|peer| {
                let p = PeerConfigBuilder::new(&Key(peer.public_key));
                match peer.keepalive {
                    Some(secs) => p.set_persistent_keepalive_interval(secs),
                    None => p.unset_persistent_keepalive(),
                }
            })
            .collect();
        self.apply(DeviceUpdate::new().add_peers(&peers))
    }

    fn remove_peers(&mut self) -> Result<()> {
        self.count_and_reset();
        self.apply(DeviceUpdate::new().replace_peers())
    }

    fn apply(&self, update: DeviceUpdate) -> Result<()> {
        update.apply(&self.interface, self.backend).context("cannot configure the WireGuard peers")
    }

    /// Recreated peers count from zero.
    fn count_and_reset(&mut self) {
        self.earlier = (self.earlier.0 + self.current.0, self.earlier.1 + self.current.1);
        self.current = (0, 0);
    }

    fn poll(&mut self) -> Result<Stats> {
        let device = Device::get(&self.interface, self.backend).context("the WireGuard interface is gone")?;
        if device.public_key.is_none() && self.backend == Backend::Kernel {
            bail!("the WireGuard interface was reset");
        }
        let sum = |f: fn(&wireguard_control::PeerStats) -> u64| device.peers.iter().map(|p| f(&p.stats)).sum::<u64>();
        self.current = (sum(|s| s.rx_bytes), sum(|s| s.tx_bytes));
        let handshake = device.peers.iter().filter_map(|p| p.stats.last_handshake_time).max();
        Ok(Stats {
            rx_bytes: self.earlier.0 + self.current.0,
            tx_bytes: self.earlier.1 + self.current.1,
            last_handshake_secs: handshake
                .filter(|t| *t > SystemTime::UNIX_EPOCH || self.backend == Backend::Userspace)
                .map(|t| match self.backend {
                    // boringtun reports the age where a point in time belongs.
                    Backend::Userspace => t.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs(),
                    Backend::Kernel => SystemTime::now().duration_since(t).unwrap_or_default().as_secs(),
                }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nudges_stay_inside_the_allowed_networks() {
        let target = |dns: &[&str], allowed: &[&str]| {
            let dns: Vec<IpAddr> = dns.iter().map(|d| d.parse().unwrap()).collect();
            let allowed: Vec<IpNet> = allowed.iter().map(|a| a.parse().unwrap()).collect();
            nudge_target(&dns, &allowed).map(|t| t.to_string())
        };
        assert_eq!(target(&["10.0.0.1"], &["0.0.0.0/0"]).unwrap(), "10.0.0.1");
        assert_eq!(target(&["1.1.1.1"], &["10.0.0.0/8"]).unwrap(), "10.0.0.1");
        assert_eq!(target(&[], &["::/0", "0.0.0.0/0"]).unwrap(), "192.0.2.1");
        assert_eq!(target(&[], &["10.9.9.9/32"]).unwrap(), "10.9.9.9");
        assert_eq!(target(&["fd00::1"], &["fd00::/8"]), None);
    }
}
