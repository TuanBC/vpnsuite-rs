//! Supervision of OpenVPN 2.6 or newer through its management interface.
//!
//! OpenVPN 2 normally sets addresses, routes and DNS itself. Here it may not:
//! it runs without scripts, `ifconfig` or routes, and is told to drop every
//! pushed option that would change the system. This module reads those options
//! from the log instead and hands them to the daemon.
//!
//! * The configuration goes in through standard input, so keys never touch the disk.
//! * OpenVPN connects back to the daemon, not the other way round, so there is
//!   never a listener that somebody else could reach first. See `channel.rs`.
//! * On Linux it runs as an ordinary user from its first instruction. It opens a
//!   persistent tun device that belongs to this user.

use crate::channel::{Channel, Listener, Reader};
use crate::push::{HANDLED, Negotiation, WITHHELD};
use crate::{BROWSER, ONE_TIME_CODE, PASSWORD_FORGOTTEN, REJECTED};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
#[cfg(unix)]
use vpnsuite_backend::Account;
use vpnsuite_backend::{BackendEvent, EventSink, Failure, Progress, Stats, TunnelSession};
use vpnsuite_core_net::{ProcessRef, TunnelConfig};
use vpnsuite_protocol::Credentials;
use vpnsuite_protocol::profile::{Profile, Remote};
use vpnsuite_protocol::transport::read_message;
use zeroize::Zeroizing;

/// OpenVPN connects to us before it does anything slow.
const START_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest pause between two attempts. OpenVPN's own grows to minutes.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(3);
const STATS_INTERVAL: Duration = Duration::from_millis(250);
/// Addresses to try, over all servers of a profile.
const MAX_ADDRESSES: usize = 64;
/// OpenVPN reads commands into a buffer of 1024 bytes.
const MAX_COMMAND: usize = 1000;
/// Log lines about our own doing, or with advice that does not apply.
const NOISE: &[&str] = &[
    "MANAGEMENT: ",
    "Pushed option removed by filter: ",
    "Note: --cipher is not set.",
    "WARNING: this configuration may cache passwords in memory",
    "******** NOTE:  Please manually set the ",
    "NOTE: the current --script-security setting",
];
/// Lines that begin like this mean that somebody else answered. "VERIFY OK" is
/// followed by the certificate's name, so nothing else may count.
const BAD_CERTIFICATE: &[&str] =
    &["VERIFY ERROR: ", "VERIFY X509NAME ERROR: ", "VERIFY KU ERROR", "VERIFY EKU ERROR", "VERIFY nsCertType ERROR: "];
const PUSH_REPLY: &str = "PUSH: Received control message: 'PUSH_REPLY";

/// The driver behind OpenVPN's network adapter. Both carry every cipher. The third
/// one, ovpn-dco, does not know the older ones that VPN Gate uses.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adapter {
    /// Plain IP packets. Needs LocalSystem, and OpenVPN before 2.7.
    Wintun,
    /// Looks like an Ethernet card.
    Tap,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// OpenVPN 2.6 or newer.
    pub program: PathBuf,
    /// The tunnel interface. On Windows, an adapter that already exists.
    pub dev: String,
    #[cfg(windows)]
    pub adapter: Adapter,
    #[cfg(unix)]
    pub account: Account,
    /// Where the management socket or its password file goes. Created if missing.
    pub runtime_dir: PathBuf,
}

enum Request {
    Ack(u64, bool),
    Reconnect,
    Stop,
    Kill,
}

/// Handle to a session, which runs as a task.
pub struct OpenVpn2 {
    requests: mpsc::UnboundedSender<Request>,
}

impl OpenVpn2 {
    pub fn start(options: Options, profile: Profile, credentials: Credentials, events: EventSink) -> Self {
        let (requests, inbox) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut starting = Starting { options, profile, events: events.clone(), inbox, next_id: 1 };
            let reason = match starting.launch().await {
                Ok(launched) => Session::new(starting, launched, credentials).run().await,
                Err(End::Stopped) => None,
                Err(End::Failed(e)) => Some(format!("{e:#}")),
            };
            events(BackendEvent::Exit(reason));
        });
        Self { requests }
    }
}

impl TunnelSession for OpenVpn2 {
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
        let _ = self.requests.send(Request::Kill);
    }
}

enum End {
    Stopped,
    Failed(anyhow::Error),
}

impl From<anyhow::Error> for End {
    fn from(e: anyhow::Error) -> Self {
        Self::Failed(e)
    }
}

fn failed<T>(message: &str) -> Result<T, End> {
    Err(End::Failed(anyhow::Error::msg(message.to_owned())))
}

/// Everything up to the moment OpenVPN connects to us.
struct Starting {
    options: Options,
    profile: Profile,
    events: EventSink,
    inbox: mpsc::UnboundedReceiver<Request>,
    next_id: u64,
}

struct Launched {
    /// Every server address in the configuration.
    servers: Vec<IpAddr>,
    child: Child,
    channel: Channel,
}

/// Run `work` unless the session is stopped first.
async fn unless_stopped<T>(
    inbox: &mut mpsc::UnboundedReceiver<Request>,
    work: impl Future<Output = T>,
) -> Result<T, End> {
    tokio::pin!(work);
    loop {
        tokio::select! {
            result = &mut work => return Ok(result),
            request = inbox.recv() => match request {
                Some(Request::Stop | Request::Kill) | None => return Err(End::Stopped),
                Some(_) => {} // nothing is running yet that could reconnect
            }
        }
    }
}

/// On a thread of its own: a lookup cannot be cancelled, and the runtime would
/// wait for its own threads when the daemon stops.
async fn look_up(host: String) -> std::io::Result<Vec<IpAddr>> {
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new().name("lookup".into()).spawn(move || {
        let found = (host.as_str(), 0).to_socket_addrs();
        let _ = tx.send(found.map(|all| all.map(|a| a.ip()).collect()));
    })?;
    rx.await.unwrap_or_else(|_| Err(std::io::ErrorKind::Other.into()))
}

/// "udp4" and "tcp6-client" ask for one address family.
fn family_allows(proto: &str, ip: IpAddr) -> bool {
    if proto.contains('4') {
        ip.is_ipv4()
    } else if proto.contains('6') {
        ip.is_ipv6()
    } else {
        true
    }
}

impl Starting {
    fn log(&self, text: impl Into<String>) {
        (self.events)(BackendEvent::Log(text.into()));
    }

    /// Send an event that wants an answer, and wait for it.
    async fn ask(&mut self, event: impl FnOnce(u64) -> BackendEvent) -> Result<bool, End> {
        let id = self.next_id;
        self.next_id += 1;
        (self.events)(event(id));
        loop {
            match self.inbox.recv().await {
                Some(Request::Ack(answered, ok)) if answered == id => return Ok(ok),
                Some(Request::Stop | Request::Kill) | None => return Err(End::Stopped),
                Some(_) => {}
            }
        }
    }

    /// Look up every server and have its addresses kept outside the tunnel.
    /// This must happen first: while the tunnel is held, lookups go nowhere.
    async fn resolve(&mut self) -> Result<HashMap<String, Vec<IpAddr>>, End> {
        (self.events)(BackendEvent::Progress(Progress::Resolving));
        let mut usable: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let mut protected = HashMap::new();
        for Remote { host, .. } in self.profile.remotes() {
            if usable.contains_key(&host) {
                continue;
            }
            let found = match unless_stopped(&mut self.inbox, look_up(host.clone())).await? {
                Ok(found) => found,
                Err(e) => {
                    self.log(format!("Cannot look up {host}: {e}"));
                    vec![]
                }
            };
            let mut kept = Vec::new();
            for ip in found {
                if !protected.contains_key(&ip) && protected.len() < MAX_ADDRESSES {
                    let ok = self.ask(|id| BackendEvent::Protect { id, ip }).await?;
                    protected.insert(ip, ok);
                }
                if protected.get(&ip) == Some(&true) && !kept.contains(&ip) {
                    kept.push(ip);
                }
            }
            usable.insert(host, kept);
        }
        Ok(usable)
    }

    async fn launch(&mut self) -> Result<Launched, End> {
        let addresses = self.resolve().await?;
        let mut servers: Vec<IpAddr> = addresses.values().flatten().copied().collect();
        servers.sort();
        servers.dedup();
        let config = render(&self.profile, &addresses);
        let Some(config) = config else {
            return failed("The server cannot be found or reached");
        };
        (self.events)(BackendEvent::Progress(Progress::Contacting));

        #[cfg(unix)]
        {
            let owner = self.options.account.uid;
            if !self.ask(|id| BackendEvent::CreateTun { id, owner }).await? {
                return failed("Cannot create the tunnel interface");
            }
        }
        let mut listener = Listener::bind(&self.options)?;
        let mut child = spawn(&self.options, &listener)?;
        let pid = child.id().context("OpenVPN has already exited")?;
        if let Some(process) = ProcessRef::of(pid) {
            (self.events)(BackendEvent::Process(process));
        }
        let mut stdin = child.stdin.take().context("OpenVPN has no stdin")?;
        tokio::spawn(async move {
            // Errors show up as a complaint from OpenVPN about its configuration.
            let _ = stdin.write_all(config.as_bytes()).await;
            let _ = stdin.shutdown().await;
        });

        // Until it has connected, OpenVPN explains problems on standard output.
        let mut stdout = BufReader::new(child.stdout.take().context("OpenVPN has no stdout")?).lines();
        let mut early: Vec<String> = Vec::new();
        let started = async {
            let accepted = listener.accept(pid);
            tokio::pin!(accepted);
            loop {
                tokio::select! {
                    channel = &mut accepted => break channel.map(Some),
                    line = stdout.next_line() => match line {
                        Ok(Some(line)) => early.push(line),
                        _ => break Ok(None),
                    }
                }
            }
        };
        let started = tokio::time::timeout(START_TIMEOUT, started);
        match unless_stopped(&mut self.inbox, started).await? {
            Ok(Ok(Some(channel))) => {
                // The same lines arrive through the channel from here on, but the
                // pipe must not fill up.
                tokio::spawn(async move { tokio::io::copy(&mut stdout.into_inner(), &mut tokio::io::sink()).await });
                Ok(Launched { servers, child, channel })
            }
            Ok(Ok(None)) => {
                early.iter().for_each(|line| self.log(redact(line)));
                let options = early.iter().find_map(|l| l.strip_prefix("Options error: "));
                let reason = options.or(early.last().map(String::as_str)).unwrap_or("no reason given");
                failed(&format!("OpenVPN does not start: {}", redact(reason)))
            }
            Ok(Err(e)) => Err(e.context("cannot reach OpenVPN").into()),
            Err(_) => failed("OpenVPN does not start"),
        }
    }
}

/// The configuration OpenVPN reads, or `None` if no server is left.
fn render(profile: &Profile, addresses: &HashMap<String, Vec<IpAddr>>) -> Option<Zeroizing<String>> {
    let known = |r: &Remote| {
        let all = addresses.get(&r.host).into_iter().flatten();
        all.filter(|ip| family_allows(&r.proto, **ip)).copied().collect()
    };
    let resolved = profile.with_addresses(HANDLED, known);
    if resolved.remotes().is_empty() {
        return None;
    }
    let mut config = String::new();
    // Defaults go first: the profile's own values win.
    config += "connect-timeout 10\n";
    if profile.needs_legacy_ciphers()
        && let Some(cipher) = profile.value("cipher").filter(|c| is_cipher_name(c))
        && !profile.has("data-ciphers")
        && !profile.has("ncp-ciphers")
    {
        // OpenVPN 2.6 no longer uses `cipher` unless told to.
        config += &format!("data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:{cipher}\n");
        config += &format!("data-ciphers-fallback {cipher}\n");
    }
    config += &resolved.render();
    Some(Zeroizing::new(config))
}

fn is_cipher_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Everything that is not in the profile, and that it cannot override: later
/// options win, and the profile is read at `--config`.
fn arguments(options: &Options) -> Vec<String> {
    let dev = &options.dev;
    let mut args: Vec<String> = vec!["--suppress-timestamps".into(), "--verb".into(), "3".into()];
    // The first matching filter decides, so ours come before the profile's.
    for prefix in WITHHELD {
        args.extend(["--pull-filter", "ignore", prefix].map(str::to_owned));
    }
    let mut add = |line: &str| args.extend(line.split(' ').map(str::to_owned));
    add("--config stdin");
    // Level 0 runs no external program at all, not even netsh or ip. Nothing
    // needs one, because OpenVPN neither sets addresses nor routes.
    add("--script-security 0 --ifconfig-noexec --route-noexec");
    add("--management-query-passwords --management-hold --management-client");
    add("--auth-retry none --persist-tun --persist-key --nobind --verb 3");
    // The kernel module would need privileges, and the Windows one another adapter.
    add("--disable-dco");
    add(&format!("--dev-type tun --dev {dev}"));
    #[cfg(windows)]
    {
        let driver = match options.adapter {
            Adapter::Wintun => "wintun",
            Adapter::Tap => "tap-windows6",
        };
        // "manual" keeps OpenVPN from setting addresses by way of the driver.
        add(&format!("--dev-node {dev} --windows-driver {driver} --ip-win32 manual"));
    }
    args
}

fn spawn(options: &Options, listener: &Listener) -> Result<Child> {
    let program = &options.program;
    if !program.is_file() {
        anyhow::bail!("OpenVPN is not installed: there is no {}", program.display());
    }
    let mut command = Command::new(program);
    command.args(arguments(options)).args(listener.arguments());
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true).env_clear();
    #[cfg(unix)]
    {
        command.current_dir("/").uid(options.account.uid).gid(options.account.gid);
        let daemon = rustix::process::getpid();
        // SAFETY: the closure runs between fork and exec, where only
        // async-signal-safe calls are allowed. It makes plain system calls.
        unsafe { command.pre_exec(move || restrict(daemon)) };
    }
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // DLLs are also searched for in the current directory. This one is safe.
        command.current_dir(program.parent().unwrap_or(Path::new("."))).creation_flags(CREATE_NO_WINDOW);
        // Windows sockets do not work without it.
        if let Some(root) = std::env::var_os("SystemRoot") {
            command.env("SystemRoot", root);
        }
    }
    command.spawn().with_context(|| format!("cannot start {}", program.display()))
}

/// In the new process, after it has become an ordinary user.
#[cfg(unix)]
fn restrict(daemon: rustix::process::Pid) -> std::io::Result<()> {
    use rustix::process::{Resource, Rlimit, Signal, getppid, set_parent_process_death_signal, setrlimit};
    rustix::thread::set_no_new_privs(true)?;
    set_parent_process_death_signal(Some(Signal::KILL))?;
    if getppid() != Some(daemon) {
        return Err(std::io::ErrorKind::BrokenPipe.into()); // it died before the line above
    }
    // The memory holds credentials.
    setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) })?;
    Ok(())
}

/// One running OpenVPN process.
struct Session {
    child: Child,
    lines: Lines,
    /// Written by a task, so that a stuck OpenVPN cannot block the daemon.
    commands: mpsc::UnboundedSender<Zeroizing<String>>,
    inbox: mpsc::UnboundedReceiver<Request>,
    next_id: u64,
    state: State,
}

struct Lines {
    reader: BufReader<Reader>,
    buffer: Vec<u8>,
}

/// What we know about the session. Separate from the input and output, which
/// makes it testable.
struct State {
    events: EventSink,
    servers: Vec<IpAddr>,
    credentials: Option<Credentials>,
    /// `auth-nocache`: use the password for the first connection only.
    forget: bool,
    negotiation: Negotiation,
    tunnel: Option<TunnelConfig>,
    transport: String,
    /// A rejected sign-in ends the session, unless OpenVPN asks again: then it
    /// was the token of an earlier sign-in that expired.
    rejected: Option<Failure>,
    fatal: Option<String>,
    /// OpenVPN waits for permission to connect, given at this time.
    release: Option<Instant>,
    /// The first connection attempt has begun.
    begun: bool,
    /// Do not wait before the next attempt.
    hurry: bool,
    /// Report "connected" to this server once the daemon has set up the tunnel.
    connecting: Option<SocketAddr>,
    stopping: bool,
}

/// What a line from OpenVPN calls for.
#[derive(Debug, PartialEq)]
enum Action {
    Send(Zeroizing<String>),
    /// Ask the daemon to set up the tunnel.
    SetUp(Box<TunnelConfig>),
    /// Before the next attempt: once connected, the daemon has withdrawn the
    /// exception for every server but the one in use.
    Protect(Vec<IpAddr>),
}

impl Session {
    fn new(starting: Starting, launched: Launched, credentials: Credentials) -> Self {
        let Starting { options, profile, events, inbox, next_id } = starting;
        let Launched { servers, child, channel } = launched;
        let (commands, mut queue) = mpsc::unbounded_channel::<Zeroizing<String>>();
        let mut writer = channel.writer;
        tokio::spawn(async move {
            while let Some(command) = queue.recv().await {
                if writer.write_all(command.as_bytes()).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
        });
        let state = State::new(&options.dev, &profile, servers, credentials, events);
        let session = Self {
            child,
            lines: Lines { reader: BufReader::new(channel.reader), buffer: Vec::new() },
            commands,
            inbox,
            next_id,
            state,
        };
        // Also repeats what was logged before we were connected.
        session.send("log on all");
        session.send("state on");
        session
    }

    fn send(&self, command: &str) {
        let _ = self.commands.send(Zeroizing::new(format!("{command}\n")));
    }

    /// Returns the reason if the session ended by itself.
    async fn run(mut self) -> Option<String> {
        let mut stats = tokio::time::interval(STATS_INTERVAL);
        let mut awaited = 0;
        let mut protecting: HashSet<u64> = HashSet::new();
        loop {
            // An address that cannot be protected fails to connect, no more.
            let release = self.state.release.filter(|_| protecting.is_empty());
            tokio::select! {
                line = read_message(&mut self.lines.reader, &mut self.lines.buffer) => {
                    let Ok(Some(line)) = line else { break };
                    let line = Zeroizing::new(String::from_utf8_lossy(&line).into_owned());
                    match self.state.line(line.trim_end_matches('\r')) {
                        None => {}
                        Some(Action::Send(command)) => { let _ = self.commands.send(command); }
                        Some(Action::SetUp(config)) => {
                            awaited = self.next_id;
                            self.next_id += 1;
                            (self.state.events)(BackendEvent::Tunnel { id: awaited, config });
                        }
                        Some(Action::Protect(servers)) => for ip in servers {
                            protecting.insert(self.next_id);
                            (self.state.events)(BackendEvent::Protect { id: self.next_id, ip });
                            self.next_id += 1;
                        }
                    }
                }
                request = self.inbox.recv() => match request {
                    Some(Request::Ack(id, ok)) if id == awaited => self.state.set_up(ok),
                    Some(Request::Ack(id, _)) => { protecting.remove(&id); }
                    Some(Request::Reconnect) => {
                        if self.state.reconnect() {
                            self.send("signal SIGUSR1");
                        }
                    }
                    Some(Request::Stop) => {
                        self.state.stopping = true;
                        self.send("signal SIGTERM");
                    }
                    Some(Request::Kill) | None => {
                        self.state.stopping = true;
                        let _ = self.child.start_kill();
                        break;
                    }
                },
                () = tokio::time::sleep_until(release.unwrap_or_else(Instant::now)), if release.is_some() => {
                    self.state.release = None;
                    self.send("hold release");
                }
                _ = stats.tick() => self.send("load-stats"),
            }
        }
        // The channel is closed, so OpenVPN is on its way out. The tunnel must
        // not be taken down while it still runs.
        let _ = tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await;
        let _ = self.child.kill().await;
        self.state.reason()
    }
}

impl State {
    fn new(dev: &str, profile: &Profile, servers: Vec<IpAddr>, credentials: Credentials, events: EventSink) -> Self {
        Self {
            events,
            servers,
            credentials: Some(credentials),
            forget: profile.has("auth-nocache"),
            negotiation: Negotiation::new(dev, profile),
            tunnel: None,
            transport: "UDP".into(),
            rejected: None,
            fatal: None,
            release: None,
            begun: false,
            hurry: false,
            connecting: None,
            stopping: false,
        }
    }

    fn emit(&self, event: BackendEvent) {
        (self.events)(event);
    }

    fn fail(&self, message: &str, credentials: bool) {
        // The daemon answers with a request to stop.
        self.emit(BackendEvent::Fatal(Failure { message: message.to_owned(), credentials }));
    }

    /// Returns whether OpenVPN must be told. If it waits, it only waits less.
    fn reconnect(&mut self) -> bool {
        if self.release.is_some() {
            self.release = Some(Instant::now());
            return false;
        }
        self.hurry = true;
        !self.stopping
    }

    /// The daemon's answer to [`Action::SetUp`]. If it failed, it stops us.
    fn set_up(&mut self, ok: bool) {
        if let Some(endpoint) = self.connecting.take().filter(|_| ok) {
            if self.forget {
                self.credentials = None;
            }
            self.emit(BackendEvent::Connected {
                endpoint: endpoint.to_string(),
                transport: self.transport.clone(),
                servers: vec![endpoint.ip()],
            });
        }
    }

    fn reason(&mut self) -> Option<String> {
        if let Some(failure) = self.rejected.take().filter(|_| !self.stopping) {
            self.emit(BackendEvent::Fatal(failure));
        }
        if self.stopping {
            return None;
        }
        Some(self.fatal.take().unwrap_or_else(|| "OpenVPN stopped unexpectedly".into()))
    }

    /// Handle one line. Real-time messages start with `>`; the rest answers
    /// commands. Unknown lines are not logged, since some carry secrets.
    fn line(&mut self, line: &str) -> Option<Action> {
        if let Some(stats) = line.strip_prefix("SUCCESS: nclients=") {
            if let Some(stats) = parse_stats(stats) {
                self.emit(BackendEvent::Stats(stats));
            }
            return None;
        }
        if let Some(error) = line.strip_prefix("ERROR: ") {
            self.emit(BackendEvent::Log(format!("OpenVPN refused a command: {}", redact(error))));
            return None;
        }
        let Some((kind, text)) = line.strip_prefix('>').and_then(|l| l.split_once(':')) else {
            // `log on all` lists earlier lines without a prefix.
            if line.starts_with(|c: char| c.is_ascii_digit()) {
                self.log(line);
            }
            return None;
        };
        match kind {
            "LOG" => self.log(text),
            "STATE" => return self.openvpn_state(text),
            "PASSWORD" => return self.password(text),
            "HOLD" => return self.hold(text),
            "FATAL" => {
                let text = redact(text);
                self.emit(BackendEvent::Log(format!("Fatal: {text}")));
                self.fatal.get_or_insert(text);
            }
            "INFOMSG" if text.starts_with("OPEN_URL") || text.starts_with("WEB_AUTH") => self.fail(BROWSER, false),
            "INFOMSG" if text.starts_with("CR_TEXT") => self.fail(ONE_TIME_CODE, false),
            "NEED-OK" | "NEED-STR" | "NEED-CERTIFICATE" | "PK_SIGN" | "RSA_SIGN" => {
                self.fail("OpenVPN needs something that is not supported yet", false);
            }
            _ => {}
        }
        None
    }

    fn hold(&mut self, text: &str) -> Option<Action> {
        let wanted = text
            .rsplit(':')
            .next()
            .and_then(|s| s.trim().parse().ok())
            .map_or(MAX_RETRY_DELAY, |secs| Duration::from_secs(secs).min(MAX_RETRY_DELAY));
        let first = !std::mem::replace(&mut self.begun, true);
        let hurry = std::mem::take(&mut self.hurry);
        if !first {
            self.lost();
        }
        self.release = Some(Instant::now() + if first || hurry { Duration::ZERO } else { wanted });
        (!first).then(|| Action::Protect(self.servers.clone()))
    }

    /// The connection is gone. Routes stay, so traffic is held.
    fn lost(&mut self) {
        self.negotiation.reset();
        self.connecting = None;
        self.emit(BackendEvent::Progress(Progress::Retrying));
    }

    /// `time,flags,text`
    fn log(&mut self, line: &str) {
        let Some(text) = line.splitn(3, ',').nth(2) else { return };
        if NOISE.iter().any(|n| text.starts_with(n)) {
            return;
        }
        self.emit(BackendEvent::Log(redact(text)));
        if let Some(options) = text.strip_prefix(PUSH_REPLY) {
            // OpenVPN cuts off overlong lines; half a configuration is none.
            let result = match options.strip_suffix('\'') {
                Some(options) => self.negotiation.feed(options),
                None => Err("The server's settings are too long".to_owned()),
            };
            match result {
                Ok(None) => {}
                Ok(Some((config, warnings))) => {
                    warnings.into_iter().for_each(|w| self.emit(BackendEvent::Log(w)));
                    self.tunnel = Some(config);
                }
                Err(message) => {
                    self.tunnel = None;
                    self.fail(&message, false);
                }
            }
        }
        // Servers influence parts of many lines, so only accept the exact form
        // and position in which OpenVPN writes these.
        if let Some(rest) = text.strip_prefix("Data Channel: cipher '")
            && let Some((cipher, _)) = rest.split_once('\'')
            && is_cipher_name(cipher)
        {
            self.emit(BackendEvent::Cipher { data: Some(cipher.to_owned()), control: None });
        }
        if let Some(rest) = text.strip_prefix("Control Channel: TLSv")
            && let Some((_, rest)) = rest.split_once(", cipher ")
            && let Some((version, cipher)) = rest.split(',').next().and_then(|c| c.split_once(' '))
            && [version, cipher].into_iter().all(is_cipher_name)
        {
            self.emit(BackendEvent::Cipher { data: None, control: Some(format!("{cipher} {version}")) });
        }
        if let Some((protocol, _)) = text.split_once(" link remote: [AF_INET") {
            // "UDPv4" or "TCPv4_CLIENT"
            let protocol = protocol.split('_').next().unwrap_or_default();
            if ["UDPv4", "UDPv6", "TCPv4", "TCPv6"].contains(&protocol) {
                protocol.clone_into(&mut self.transport);
            }
        }
        if BAD_CERTIFICATE.iter().any(|b| text.starts_with(b)) {
            // OpenVPN would try again forever and never say why.
            self.fail("The server's certificate is not the right one", false);
        }
    }

    /// `time,name,detail,tunnel IPv4,server address,server port,...`
    fn openvpn_state(&mut self, text: &str) -> Option<Action> {
        let fields: Vec<&str> = text.split(',').collect();
        let field = |i: usize| fields.get(i).copied().unwrap_or_default();
        let step = match field(1) {
            "RESOLVE" | "WAIT" | "TCP_CONNECT" => Progress::Contacting,
            "AUTH" => Progress::Securing,
            "GET_CONFIG" | "AUTH_PENDING" => Progress::Authenticating,
            "ASSIGN_IP" | "ADD_ROUTES" => Progress::SettingUp,
            "RECONNECTING" => {
                self.emit(BackendEvent::Log(format!("Reconnecting: {}", redact(field(2)))));
                self.lost();
                return None;
            }
            "CONNECTED" => {
                let Some(config) = self.tunnel.clone().filter(|_| field(2) == "SUCCESS") else {
                    self.fail("OpenVPN could not set up the tunnel", false);
                    return None;
                };
                let (Ok(ip), Ok(port)) = (field(4).parse(), field(5).parse()) else {
                    self.fail("OpenVPN did not say which server it is connected to", false);
                    return None;
                };
                self.connecting = Some(SocketAddr::new(ip, port));
                return Some(Action::SetUp(Box::new(config)));
            }
            _ => return None,
        };
        self.emit(BackendEvent::Progress(step));
        None
    }

    fn password(&mut self, text: &str) -> Option<Action> {
        if let Some(what) = text.strip_prefix("Verification Failed: ") {
            self.rejected = Some(if what.starts_with("'Private Key'") {
                Failure { message: "The passphrase of the private key is wrong".into(), credentials: true }
            } else if what.contains("['CRV1:") {
                Failure { message: ONE_TIME_CODE.into(), credentials: false }
            } else {
                Failure { message: REJECTED.into(), credentials: true }
            });
            return None;
        }
        let wanted = text.strip_prefix("Need ")?; // the rest includes tokens
        self.rejected = None;
        if wanted.contains(" SC:") {
            self.fail(ONE_TIME_CODE, false);
            return None;
        }
        let Some(credentials) = &self.credentials else {
            self.fail(PASSWORD_FORGOTTEN, true);
            return None;
        };
        let commands = match wanted {
            "'Auth' username/password" => {
                let username = command("username", "Auth", &credentials.username);
                let password = command("password", "Auth", &credentials.password.0);
                username.zip(password).map(|(mut both, password)| {
                    both.push_str(&password);
                    both
                })
            }
            "'Private Key' password" if credentials.key_passphrase.0.is_empty() => {
                self.fail("The private key needs a passphrase", true);
                return None;
            }
            "'Private Key' password" => command("password", "Private Key", &credentials.key_passphrase.0),
            _ => {
                self.fail("OpenVPN asks for a password that is not supported", false);
                return None;
            }
        };
        if commands.is_none() {
            self.fail("The username or password is too long or contains characters that OpenVPN cannot take", true);
        }
        commands.map(Action::Send)
    }
}

/// `name "about" "value"`, or `None` if the value cannot be sent.
fn command(name: &str, about: &str, value: &str) -> Option<Zeroizing<String>> {
    if value.chars().any(char::is_control) {
        return None; // a line break would start another command
    }
    let mut line = Zeroizing::new(String::with_capacity(2 * value.len() + about.len() + name.len() + 8));
    line.push_str(name);
    line.push_str(" \"");
    line.push_str(about);
    line.push_str("\" \"");
    for c in value.chars() {
        if matches!(c, '"' | '\\') {
            line.push('\\');
        }
        line.push(c);
    }
    line.push_str("\"\n");
    (line.len() <= MAX_COMMAND).then_some(line)
}

/// `0,bytesin=1,bytesout=2`
fn parse_stats(text: &str) -> Option<Stats> {
    let get = |name: &str| text.split(',').find_map(|f| f.strip_prefix(name)?.parse().ok());
    Some(Stats { rx_bytes: get("bytesin=")?, tx_bytes: get("bytesout=")?, last_handshake_secs: None })
}

/// Remove what lets somebody sign in as this user. OpenVPN hides tokens itself
/// at this log level; this covers other versions and messages.
fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let secrets = ["auth-token ", "auth-token-user ", "SESS_ID_", "CRV1:"];
        let Some((at, marker)) = secrets.iter().filter_map(|m| Some((rest.find(m)?, *m))).min() else {
            return out + rest;
        };
        let value = at + marker.len();
        out += &rest[..value];
        out += "[hidden]";
        let end = if marker == "CRV1:" { None } else { rest[value..].find([',', '\'']) };
        rest = end.map_or("", |e| &rest[value + e..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use vpnsuite_protocol::Secret;

    const PUSH: &str = ">LOG:1,,PUSH: Received control message: 'PUSH_REPLY,redirect-gateway,\
        route-gateway 10.8.0.1,topology subnet,ifconfig 10.8.0.2 255.255.255.0'";
    const CONNECTED: &str = ">STATE:1,CONNECTED,SUCCESS,10.8.0.2,192.0.2.1,1194,,";

    type Seen = Arc<Mutex<Vec<BackendEvent>>>;

    fn state(profile: &str) -> (State, Seen) {
        let (profile, _) = Profile::parse(&format!("client\nremote a\nauth-user-pass\n{profile}")).unwrap();
        let credentials = Credentials {
            username: "me".into(),
            password: Secret("p\"\\ ä".into()),
            key_passphrase: Secret("phrase".into()),
        };
        let seen = Seen::default();
        let sink = seen.clone();
        let servers = vec!["192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap()];
        (State::new("tun", &profile, servers, credentials, Arc::new(move |e| sink.lock().unwrap().push(e))), seen)
    }

    fn sent(action: Option<Action>) -> String {
        match action {
            Some(Action::Send(text)) => text.to_string(),
            other => panic!("{other:?}"),
        }
    }

    fn failures(seen: &Seen) -> Vec<Failure> {
        let mut seen = seen.lock().unwrap();
        let all = seen.drain(..).filter_map(|e| if let BackendEvent::Fatal(f) = e { Some(f) } else { None });
        all.collect()
    }

    #[tokio::test]
    async fn connects_when_the_daemon_has_set_up_the_tunnel() {
        let (mut s, seen) = state("");
        assert!(s.line(">LOG:1,,UDPv4 link remote: [AF_INET]192.0.2.1:1194").is_none());
        assert!(s.line(PUSH).is_none());
        let Some(Action::SetUp(config)) = s.line(CONNECTED) else { panic!() };
        assert!(config.full_ipv4);
        let connected = || {
            seen.lock().unwrap().iter().any(|e| matches!(e, BackendEvent::Connected { endpoint, transport, servers } if servers.len() == 1 && endpoint == "192.0.2.1:1194" && transport == "UDPv4"))
        };
        assert!(!connected());
        s.set_up(true);
        assert!(connected());
        // Lost while the daemon was busy: never claim to be connected.
        seen.lock().unwrap().clear();
        s.line(CONNECTED);
        s.line(">STATE:1,RECONNECTING,ping-restart,,,,,");
        s.set_up(true);
        assert!(!connected());
    }

    #[tokio::test]
    async fn half_a_configuration_is_refused() {
        let (mut s, seen) = state("");
        s.line(PUSH.trim_end_matches('\''));
        assert_eq!(failures(&seen).len(), 1);
        assert!(s.line(CONNECTED).is_none());
        assert_eq!(failures(&seen).len(), 1);
        let (mut s, seen) = state("");
        s.line(PUSH);
        assert!(s.line(">STATE:1,CONNECTED,ERROR,10.8.0.2,192.0.2.1,1194,,").is_none());
        assert_eq!(failures(&seen).len(), 1);
    }

    #[tokio::test]
    async fn answers_password_questions() {
        let (mut s, seen) = state("");
        assert_eq!(
            sent(s.line(">PASSWORD:Need 'Auth' username/password")),
            "username \"Auth\" \"me\"\npassword \"Auth\" \"p\\\"\\\\ ä\"\n"
        );
        assert_eq!(sent(s.line(">PASSWORD:Need 'Private Key' password")), "password \"Private Key\" \"phrase\"\n");
        assert!(s.line(">PASSWORD:Need 'Auth' username/password SC:1,Code").is_none());
        assert!(s.line(">PASSWORD:Need 'HTTP Proxy' username/password").is_none());
        assert_eq!(failures(&seen).len(), 2);
        // Nothing may start a second command.
        for bad in ["a\nsignal SIGHUP", "a\r", "a\0"] {
            assert!(command("password", "Auth", bad).is_none());
        }
        assert!(command("password", "Auth", &"\\".repeat(600)).is_none());
    }

    #[tokio::test]
    async fn a_rejected_password_ends_the_session_but_an_expired_token_does_not() {
        let (mut s, seen) = state("");
        s.line(">PASSWORD:Verification Failed: 'Auth'");
        assert!(failures(&seen).is_empty());
        s.line(">PASSWORD:Need 'Auth' username/password");
        assert!(s.reason().is_some() && failures(&seen).is_empty());
        s.line(">PASSWORD:Verification Failed: 'Auth' ['CRV1:R,E:token:dXNlcg==:Code']");
        s.reason();
        assert_eq!(failures(&seen), [Failure { message: ONE_TIME_CODE.into(), credentials: false }]);
        s.line(">PASSWORD:Verification Failed: 'Auth'");
        s.reason();
        assert!(failures(&seen)[0].credentials);
    }

    #[tokio::test]
    async fn auth_nocache_forgets_the_password_once_connected() {
        let (mut s, seen) = state("auth-nocache\n");
        // Two servers may be tried before one answers.
        sent(s.line(">PASSWORD:Need 'Auth' username/password"));
        sent(s.line(">PASSWORD:Need 'Auth' username/password"));
        s.line(PUSH);
        s.line(CONNECTED);
        s.set_up(true);
        assert!(s.line(">PASSWORD:Need 'Auth' username/password").is_none());
        assert_eq!(failures(&seen), [Failure { message: PASSWORD_FORGOTTEN.into(), credentials: true }]);
    }

    #[tokio::test]
    async fn waits_between_attempts_but_not_for_minutes() {
        let (mut s, _) = state("");
        assert!(s.line(">HOLD:Waiting for hold release:0").is_none());
        assert!(s.release.take().unwrap() <= Instant::now());
        // The daemon protects only the server in use, and the next may be another.
        let Some(Action::Protect(servers)) = s.line(">HOLD:Waiting for hold release:300") else { panic!() };
        assert_eq!(servers.len(), 2);
        let wait = s.release.unwrap() - Instant::now();
        assert!(wait > MAX_RETRY_DELAY / 2 && wait <= MAX_RETRY_DELAY);
        // The network is back: no need to wait, nor to restart anything.
        assert!(!s.reconnect());
        assert!(s.release.take().unwrap() <= Instant::now());
        assert!(s.reconnect());
        s.line(">HOLD:Waiting for hold release:300");
        assert!(s.release.unwrap() <= Instant::now());
    }

    #[tokio::test]
    async fn tokens_and_unknown_lines_are_not_logged() {
        let (mut s, seen) = state("");
        for line in [
            ">PASSWORD:Auth-Token:S3CRET",
            ">LOG:1,,PUSH: Received control message: 'PUSH_REPLY,auth-token S3CRET,auth-token-user S3CRET,ping 1'",
            ">LOG:1,,AUTH: Received control message: AUTH_FAILED,CRV1:R,E:S3CRET:dXNlcg==:Code",
            "1,,SESS_ID_S3CRET",
            ">ECHO:1,S3CRET",
            "S3CRET",
        ] {
            s.line(line);
        }
        let text = format!("{:?}", seen.lock().unwrap());
        assert!(!text.contains("S3CRET") && text.contains("ping 1"), "{text}");
    }

    #[tokio::test]
    async fn a_server_cannot_forge_the_cipher() {
        let (mut s, seen) = state("");
        let mut found = |text: &str| {
            s.line(&format!(">LOG:1,,{text}"));
            let mut seen = seen.lock().unwrap();
            let find = |e| if let BackendEvent::Cipher { data, control } = e { data.or(control) } else { None };
            seen.drain(..).find_map(find)
        };
        let control = "Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384, peer certificate: 256 bits";
        assert_eq!(found(control).unwrap(), "TLS_AES_256_GCM_SHA384 TLSv1.3");
        assert_eq!(found("Data Channel: cipher 'AES-256-GCM', peer-id: 0").unwrap(), "AES-256-GCM");
        assert_eq!(found("Data Channel: cipher 'x y', peer-id: 0"), None);
        assert_eq!(found(&format!("VERIFY OK: depth=0, CN={control}")), None);
        assert_eq!(
            found("PUSH: Received control message: 'PUSH_REPLY,setenv-safe y Data Channel: cipher 'FAKE''"),
            None
        );
    }

    #[tokio::test]
    async fn a_wrong_certificate_ends_the_session() {
        let (mut s, seen) = state("");
        s.line(">LOG:1,,VERIFY OK: depth=0, CN=VERIFY ERROR: x");
        assert!(failures(&seen).is_empty());
        s.line(">LOG:1,,VERIFY ERROR: depth=0, error=self-signed certificate: CN=rogue");
        assert!(!failures(&seen)[0].credentials);
    }

    #[test]
    fn statistics() {
        let stats = Stats { rx_bytes: 5, tx_bytes: 7, last_handshake_secs: None };
        assert_eq!(parse_stats("0,bytesin=5,bytesout=7"), Some(stats));
        assert_eq!(parse_stats("0,bytesin=x,bytesout=7"), None);
    }

    #[test]
    fn the_configuration_names_addresses_only() {
        let text = "client\nremote a.example 1194 udp4\nremote gone.example\nroute 10.0.0.0 255.0.0.0\n\
            cipher AES-128-CBC\nconnect-timeout 3\npull-filter ignore \"route \"\n";
        let (profile, _) = Profile::parse(text).unwrap();
        let found = ["2001:db8::1", "192.0.2.1"].map(|a| a.parse().unwrap()).to_vec();
        let config = render(&profile, &HashMap::from([("a.example".to_owned(), found)])).unwrap();
        assert_eq!(
            *config,
            "connect-timeout 10\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC\n\
             data-ciphers-fallback AES-128-CBC\nclient\nremote 192.0.2.1 1194 udp4\ncipher AES-128-CBC\n\
             connect-timeout 3\npull-filter ignore \"route \"\n"
        );
        assert!(render(&profile, &HashMap::new()).is_none());
        assert!(!is_cipher_name("--up") || !is_cipher_name("x y"));
    }

    /// Later options win, so nothing a profile says may come after ours.
    #[test]
    fn our_restrictions_come_after_the_profile() {
        let args = arguments(&Options {
            program: PathBuf::new(),
            dev: "tun".into(),
            #[cfg(windows)]
            adapter: Adapter::Wintun,
            #[cfg(unix)]
            account: Account { uid: 1, gid: 1 },
            runtime_dir: PathBuf::new(),
        });
        let at = |name: &str| args.iter().rposition(|a| a == name).unwrap();
        for option in ["--script-security", "--ifconfig-noexec", "--route-noexec", "--dev", "--auth-retry", "--verb"] {
            assert!(at(option) > at("--config"), "{option}");
        }
        assert!(at("--pull-filter") < at("--config"));
        assert_eq!(args[at("--script-security") + 1], "0");
    }

    /// Starts a real OpenVPN 2.6 as the service does, with a server that is not
    /// there. Goes as far as possible without a tunnel adapter.
    #[cfg(windows)]
    #[tokio::test]
    async fn openvpn_starts_and_can_be_stopped() {
        let Some(program) = std::env::var_os("VPNSUITE_TEST_OPENVPN").map(PathBuf::from) else {
            eprintln!("skipped: VPNSUITE_TEST_OPENVPN does not name an openvpn.exe");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let options =
            Options { program, dev: "x".into(), adapter: Adapter::Wintun, runtime_dir: dir.path().to_owned() };
        // The certificate is only an example; it is the name that matters here.
        let text = "client\nremote 127.0.0.1 9\nauth-user-pass\npeer-fingerprint \
            00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff\n";
        let (profile, _) = Profile::parse(text).unwrap();
        let credentials =
            Credentials { username: "me".into(), password: Secret("p\"\\ x".into()), ..Default::default() };
        let (tx, mut events) = mpsc::unbounded_channel();
        let mut session = OpenVpn2::start(options, profile, credentials, Arc::new(move |e| drop(tx.send(e))));
        let mut seen = Vec::new();
        let run = async {
            while let Some(event) = events.recv().await {
                match event {
                    BackendEvent::Protect { id, .. } => session.ack(id, true),
                    BackendEvent::Log(text) => {
                        println!("{text}");
                        if text.contains("link remote: ") {
                            session.stop();
                        }
                        seen.push(text);
                    }
                    BackendEvent::Exit(reason) => return reason,
                    _ => {}
                }
            }
            panic!("no exit")
        };
        assert_eq!(tokio::time::timeout(Duration::from_secs(30), run).await.unwrap(), None);
        assert!(seen.iter().any(|t| t.contains("link remote: ")), "{seen:?}");
        assert!(!seen.iter().any(|t| t.contains("p\"")));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
