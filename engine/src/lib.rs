//! Run OpenVPN 3 Core from Rust, in a process of its own and without privileges.
//!
//! OpenVPN usually changes routes and DNS by itself. Here your program stays in
//! charge: the engine *reports* what the server wants and waits for your answer.
//!
//! - **You decide about the system.** [`Event::Tunnel`] carries addresses, routes
//!   and DNS servers. Apply them, change them or refuse them.
//! - **You hear about a server before it is contacted.** On [`Event::Protect`], make
//!   sure that its address stays reachable outside the tunnel.
//! - **OpenVPN is kept apart.** It runs in the program `ovpn3-engine`, which gives up
//!   its privileges before it reads the profile or anything from the network. If it
//!   crashes, you get [`Event::Exit`].
//!
//! ```no_run
//! # async fn example() -> std::io::Result<()> {
//! use ovpn_engine::{Config, Engine, Event, Options};
//! use std::sync::{Arc, mpsc};
//!
//! let options = Options::new("/usr/libexec/ovpn3-engine", "tun0");
//! let config = Config { profile: std::fs::read_to_string("office.ovpn")?.into(), ..Config::default() };
//! let (events, inbox) = mpsc::channel();
//! let mut engine = Engine::start(&options, config, Arc::new(move |e| drop(events.send(e))))?;
//! # tokio::task::spawn_blocking(move || {
//! for event in inbox {
//!     match event {
//!         Event::Protect { id, .. } => engine.ack(id, true),
//!         Event::Tunnel { id, settings } => {
//!             println!("{settings:?}"); // set up the interface here
//!             engine.ack(id, true);
//!         }
//!         Event::Exit(reason) => return println!("ended: {reason:?}"),
//!         other => println!("{other:?}"),
//!     }
//! }
//! # });
//! # Ok(())
//! # }
//! ```
//!
//! The profile goes to OpenVPN as it is. OpenVPN 3 runs no commands from profiles,
//! but settings in a profile from somebody else can still weaken the connection.
//!
//! The program itself is built with CMake; see the README. A Tokio runtime is needed.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

#[cfg_attr(unix, path = "unix.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod platform;
pub use platform::Options;

/// What to connect to, and as whom. The texts are wiped from memory on drop; make
/// them with `.into()`.
#[derive(Clone, Default)]
pub struct Config {
    /// The profile's text. Keys and certificates must be inline.
    pub profile: Zeroizing<String>,
    pub username: String,
    pub password: Zeroizing<String>,
    /// The answer to the profile's `static-challenge`, or, with
    /// `challenge_cookie`, to the server's question. It is used once.
    pub response: Zeroizing<String>,
    /// The password includes a one-time code, as with `static-challenge ... concat`.
    /// Once the server has given out a session token, the password is then never
    /// sent again: if the token is no longer accepted, the session ends with "sign
    /// in again" instead.
    pub password_has_code: bool,
    /// From [`Event::Challenge`] of the session that ended with a question.
    pub challenge_cookie: Zeroizing<String>,
    /// For an encrypted private key.
    pub key_passphrase: Zeroizing<String>,
    /// For an HTTP proxy that asks for a sign-in. The profile has to name how, as
    /// in `http-proxy HOST PORT auto`.
    pub proxy_username: String,
    pub proxy_password: Zeroizing<String>,
    /// How to introduce your program to the server: "name version". By default the
    /// name of this package.
    pub client: Option<String>,
    /// Also allow ciphers such as AES-CBC, which OpenVPN 3 no longer offers by
    /// itself, and certificates signed with SHA-1.
    pub allow_legacy_ciphers: bool,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Config { .. }") // everything in it is, or may contain, a secret
    }
}

/// Reported by a running engine, in order.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// A message from OpenVPN. Servers influence its text.
    Log(String),
    Step(Step),
    /// The session ends soon, for this reason.
    Fatal(Failure),
    /// The server wants an answer from the user, such as a one-time code.
    Challenge {
        /// The server's words.
        text: String,
        /// Whether the answer may be shown while it is typed.
        echo: bool,
        /// `None`: answer with [`Engine::respond`]. Otherwise this session ends
        /// now; start a new one with the answer and this in [`Config`].
        cookie: Option<Cookie>,
    },
    /// About to contact this server. Waits for [`Engine::ack`]; `false` refuses.
    Protect {
        id: u64,
        ip: IpAddr,
    },
    /// The tunnel is negotiated. Waits for [`Engine::ack`]; `false` ends the session.
    Tunnel {
        id: u64,
        settings: Box<TunnelSettings>,
    },
    Connected {
        /// The server as `address:port`; through an HTTP proxy `name:port`, as
        /// the proxy was asked for it.
        endpoint: String,
        /// The address this computer is connected to, the proxy's if there is
        /// one, if it could be read.
        server: Option<IpAddr>,
        transport: String,
    },
    Cipher {
        data: Option<String>,
        /// What authenticates the data, where the data cipher does not itself.
        digest: Option<String>,
        control: Option<String>,
    },
    /// The server wants the user to sign in on a web page. The address is the
    /// server's: check it before opening it, show it, and do not log it.
    OpenUrl {
        url: String,
    },
    /// The server holds the sign-in until something happens elsewhere, such as
    /// a sign-in on a web page or an approval on a phone.
    AuthPending {
        /// How long the server says it waits.
        timeout_secs: Option<u64>,
    },
    /// Bytes since the session began.
    Stats {
        received: u64,
        sent: u64,
    },
    /// The last event. `Some` if the session ended by itself with an error.
    Exit(Option<String>),
}

/// What the server needs to match an answer to its question (`CRV1`). Treat it
/// like a password.
#[derive(Clone, PartialEq, Eq)]
pub struct Cookie(Zeroizing<String>);

impl Cookie {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Cookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cookie(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Step {
    Resolving,
    Contacting,
    Securing,
    Authenticating,
    SettingUp,
    /// The connection was lost and is being established again.
    Retrying,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    /// Other credentials can fix it.
    pub credentials: bool,
}

/// What the server and the profile ask for.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TunnelSettings {
    /// The network interface. It exists as long as the engine runs.
    pub interface: String,
    pub addresses: Vec<IpNet>,
    pub gateways: Vec<IpAddr>,
    pub mtu: Option<u32>,
    pub routes: Vec<IpNet>,
    /// Networks that stay outside the tunnel.
    pub excluded: Vec<IpNet>,
    /// All IPv4 traffic goes through the tunnel; then `routes` does not repeat it.
    pub all_ipv4: bool,
    pub all_ipv6: bool,
    pub dns_servers: Vec<IpAddr>,
    pub search_domains: Vec<String>,
    /// Only these domains belong to `dns_servers`, if there are any.
    pub split_domains: Vec<String>,
}

/// Receives the events of one engine. Must not block for long.
pub type EventSink = Arc<dyn Fn(Event) + Send + Sync>;

/// A running engine program.
struct Helper {
    stdin: Box<dyn AsyncWrite + Send + Unpin>,
    /// Standard output: the messages of the protocol.
    output: Box<dyn AsyncRead + Send + Unpin>,
    /// Standard error: whatever a library prints. Only ever text for the log.
    errors: Box<dyn AsyncRead + Send + Unpin>,
    pid: Option<u32>,
    process: platform::Process,
}

/// Longest line accepted from the engine. A tunnel configuration with thousands
/// of routes stays well below it.
const MAX_LINE: usize = 1024 * 1024;
/// Longest text of an event. Log lines may be as long as a line, because the core
/// lists everything a server sends in one of them.
const MAX_TEXT: usize = 16 * 1024;

/// The next line of `reader`, without holding more than `max` bytes of it. What
/// is longer is skipped to its end, and reported in its place. Bytes that are
/// not UTF-8 are replaced.
async fn next_line<R: tokio::io::AsyncBufRead + Unpin>(reader: &mut R, max: usize) -> io::Result<Option<String>> {
    let mut line = Vec::new();
    let mut overlong = false;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() && line.is_empty() && !overlong {
            return Ok(None);
        }
        let end = chunk.iter().position(|&b| b == b'\n');
        let part = &chunk[..end.unwrap_or(chunk.len())];
        overlong |= part.len() > max - line.len();
        if overlong {
            line.clear();
        } else {
            line.extend_from_slice(part);
        }
        let done = end.is_some() || chunk.is_empty();
        let used = end.map_or(chunk.len(), |i| i + 1);
        reader.consume(used);
        if done {
            break;
        }
    }
    if overlong {
        return Ok(Some(format!("a line of the engine was longer than {max} bytes and was dropped")));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

/// Read `stream` to its end, and send on what `read` makes of each line.
fn forward(stream: Box<dyn AsyncRead + Send + Unpin>, read: fn(&str) -> Vec<Event>, events: mpsc::Sender<Vec<Event>>) {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stream);
        while let Ok(Some(line)) = next_line(&mut reader, MAX_LINE).await {
            let _ = events.send(read(&line)).await;
        }
    });
}

fn shorten(mut text: String, max: usize) -> String {
    if text.len() > max {
        let end = (0..=max).rev().find(|&i| text.is_char_boundary(i)).unwrap_or(0);
        text.truncate(end);
        text.push_str(" [shortened]");
    }
    text
}

/// Handle to a session. Methods only send a request and return at once; after the
/// session has ended they do nothing. Dropping it ends the engine.
pub struct Engine {
    requests: mpsc::UnboundedSender<Zeroizing<Vec<u8>>>,
    process: platform::Process,
    pid: Option<u32>,
}

impl Engine {
    /// Start a session. Must be called within a Tokio runtime.
    pub fn start(options: &Options, config: Config, events: EventSink) -> io::Result<Self> {
        let Helper { mut stdin, output, errors, pid, process } = platform::start(options)?;

        // Bounded, so that a flood of output waits in the engine, not in our memory.
        // Few, because each may be `MAX_LINE` long; the engine waits meanwhile.
        let (lines_tx, mut lines) = mpsc::channel(16);
        forward(output, parse, lines_tx.clone());
        forward(errors, printed, lines_tx);
        tokio::spawn(async move {
            let mut exit = Some("the VPN engine stopped unexpectedly".to_owned());
            // The core ends such sessions without repeating why.
            let mut fatal = None;
            while let Some(read) = lines.recv().await {
                for event in read {
                    match event {
                        Event::Exit(reason) => exit = reason.or(fatal.take()),
                        Event::Fatal(failure) => {
                            fatal = Some(failure.message.clone());
                            events(Event::Fatal(failure));
                        }
                        event => events(event),
                    }
                }
            }
            events(Event::Exit(exit));
        });

        let (requests, mut queue) = mpsc::unbounded_channel::<Zeroizing<Vec<u8>>>();
        tokio::spawn(async move {
            while let Some(line) = queue.recv().await {
                if stdin.write_all(&line).await.is_err() || stdin.flush().await.is_err() {
                    break;
                }
            }
        });

        let session = Self { requests, process, pid };
        let mut profile = config.profile.clone();
        let has = |tag: &str| profile.lines().any(|l| l.trim_start().starts_with(tag));
        if !has("<cert>") && !has("<key>") && !has("<pkcs12>") {
            // Otherwise the core expects an external certificate store.
            profile.push_str("\nsetenv CLIENT_CERT 0\n");
        }
        let client = config.client.as_deref().unwrap_or(concat!("ovpn-engine ", env!("CARGO_PKG_VERSION")));
        // Written straight from the borrowed texts into a buffer that is wiped,
        // so that no other copy of them is made here.
        let start = Start {
            cmd: "start",
            client,
            config: &profile,
            username: &config.username,
            password: &config.password,
            response: &config.response,
            password_has_code: config.password_has_code,
            cookie: &config.challenge_cookie,
            key_passphrase: &config.key_passphrase,
            allow_legacy_ciphers: config.allow_legacy_ciphers,
            proxy_username: &config.proxy_username,
            proxy_password: &config.proxy_password,
        };
        let _ = session.requests.send(start.line()?);
        Ok(session)
    }

    fn send(&self, message: &serde_json::Value) {
        let _ = self.requests.send(Zeroizing::new(format!("{message}\n").into_bytes()));
    }

    /// Answer an event that waits.
    pub fn ack(&self, id: u64, ok: bool) {
        self.send(&serde_json::json!({"cmd": "ack", "id": id, "ok": ok}));
    }

    /// Answer an [`Event::Challenge`] that came without a cookie.
    pub fn respond(&self, answer: &str) {
        let respond = Respond { cmd: "respond", text: answer };
        if let Ok(line) = wiped_line(&respond, answer.len()) {
            let _ = self.requests.send(line);
        }
    }

    /// The network changed: contact the server again.
    pub fn reconnect(&self) {
        self.send(&serde_json::json!({"cmd": "reconnect"}));
    }

    /// End the session; [`Event::Exit`] follows.
    pub fn stop(&self) {
        self.send(&serde_json::json!({"cmd": "stop"}));
    }

    /// End it by force, after `stop` had no effect.
    pub fn kill(&mut self) {
        self.process.kill();
    }

    /// Process id of the engine program.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }
}

/// The first line for the engine. It holds every secret of the session.
#[derive(Serialize)]
struct Start<'a> {
    cmd: &'a str,
    client: &'a str,
    config: &'a str,
    username: &'a str,
    password: &'a str,
    response: &'a str,
    password_has_code: bool,
    cookie: &'a str,
    key_passphrase: &'a str,
    allow_legacy_ciphers: bool,
    proxy_username: &'a str,
    proxy_password: &'a str,
}

impl Start<'_> {
    fn line(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        let texts = [self.client, self.config, self.username, self.password, self.response, self.cookie];
        let more = [self.key_passphrase, self.proxy_username, self.proxy_password];
        wiped_line(self, texts.iter().chain(&more).map(|t| t.len()).sum())
    }
}

#[derive(Serialize)]
struct Respond<'a> {
    cmd: &'a str,
    text: &'a str,
}

/// `message` as a line, in a buffer that is wiped on drop. `text` is how many
/// bytes of text it holds: the buffer is made large enough for all of them
/// escaped, because a buffer that grows leaves its old content behind.
fn wiped_line(message: &impl Serialize, text: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(6 * text + 512));
    serde_json::to_writer(&mut *line, message)?;
    line.push(b'\n');
    Ok(line)
}

#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum Wire {
    Log { text: String },
    Event { name: String, info: String, fatal: bool },
    Protect { id: u64, ip: IpAddr },
    Tun { id: u64, dev: String, config: Box<Capture> },
    Connected { endpoint: String, proto: String, proxy: Option<String> },
    Stats { rx: u64, tx: u64 },
    Exit { error: bool, message: String },
}

/// OpenVPN 3 Core's `TunBuilderCapture`, as far as we use it.
#[derive(Deserialize)]
struct Capture {
    #[serde(default)]
    mtu: u32,
    #[serde(default)]
    tunnel_addresses: Vec<CapturedRoute>,
    #[serde(default)]
    add_routes: Vec<CapturedRoute>,
    #[serde(default)]
    exclude_routes: Vec<CapturedRoute>,
    reroute_gw: Reroute,
    #[serde(default)]
    dns_options: CapturedDns,
}

#[derive(Deserialize)]
struct CapturedRoute {
    address: IpAddr,
    prefix_length: u8,
    #[serde(default)]
    gateway: String,
}

#[derive(Deserialize)]
struct Reroute {
    ipv4: bool,
    ipv6: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CapturedDns {
    servers: BTreeMap<String, CapturedServer>,
    search_domains: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CapturedServer {
    addresses: Vec<CapturedAddress>,
    domains: Vec<String>,
}

#[derive(Deserialize)]
struct CapturedAddress {
    address: IpAddr,
}

/// Domain names come from the server and end up in `resolv.conf` and on command
/// lines, so accept nothing but host name characters.
fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

/// Whether the machine keeps such addresses for itself. Traffic to them must never
/// go to a server, whatever it says.
fn is_local(ip: IpAddr) -> bool {
    let special = match ip {
        IpAddr::V4(ip) => ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some(),
    };
    special || ip.is_loopback() || ip.is_multicast()
}

/// Remove "everything" from the routes and return whether it was there. Some
/// servers push it as an ordinary route, or as two halves. It must still count as a
/// full tunnel, or IPv6 would be left open.
fn take_default(routes: &mut Vec<IpNet>, v6: bool) -> bool {
    let halves = if v6 { ["::/1", "8000::/1"] } else { ["0.0.0.0/1", "128.0.0.0/1"] };
    let halves = halves.map(|n| n.parse::<IpNet>().expect("constant"));
    let is_default = |r: &IpNet| r.prefix_len() == 0 && r.addr().is_ipv6() == v6;
    let full = routes.iter().any(is_default) || halves.iter().all(|h| routes.contains(h));
    if full {
        routes.retain(|r| !is_default(r) && !halves.contains(r));
    }
    full
}

fn tunnel_settings(interface: String, c: Capture) -> TunnelSettings {
    let nets = |routes: &[CapturedRoute]| {
        routes.iter().filter_map(|r| IpNet::new(r.address, r.prefix_length).ok()).collect::<Vec<_>>()
    };
    let mut servers: Vec<(i64, CapturedServer)> =
        c.dns_options.servers.into_iter().map(|(p, s)| (p.parse().unwrap_or(i64::MAX), s)).collect();
    servers.sort_by_key(|(priority, _)| *priority);
    let search_domains = c.dns_options.search_domains.into_iter().filter(|d| valid_domain(d)).collect();
    let (mut dns_servers, mut split_domains) = (Vec::new(), Vec::new());
    for (_, server) in servers {
        let usable = |ip: &IpAddr| !is_local(*ip) && !ip.is_unspecified();
        dns_servers.extend(server.addresses.iter().map(|a| a.address).filter(usable));
        split_domains.extend(server.domains.into_iter().filter(|d| valid_domain(d)));
    }
    let mut routes = nets(&c.add_routes);
    routes.retain(|r| r.prefix_len() == 0 || !is_local(r.addr()));
    let (all_ipv4, all_ipv6) = (take_default(&mut routes, false), take_default(&mut routes, true));
    TunnelSettings {
        interface,
        addresses: nets(&c.tunnel_addresses),
        gateways: c.tunnel_addresses.iter().filter_map(|a| a.gateway.parse().ok()).collect(),
        mtu: (c.mtu > 0).then_some(c.mtu),
        routes,
        excluded: nets(&c.exclude_routes),
        all_ipv4: c.reroute_gw.ipv4 || all_ipv4,
        all_ipv6: c.reroute_gw.ipv6 || all_ipv6,
        dns_servers,
        search_domains,
        split_domains,
    }
}

/// For the fuzz tests in `fuzz/`: read a line as if the engine had written it.
#[cfg(fuzzing)]
pub fn fuzz_line(line: &str) {
    let _ = parse(line);
}

fn parse(line: &str) -> Vec<Event> {
    match serde_json::from_str(line) {
        Ok(Wire::Log { text }) => log(text), // as long as a line may be
        Ok(Wire::Event { name, info, fatal }) => progress(&shorten(name, 100), &shorten(info, MAX_TEXT), fatal),
        Ok(Wire::Protect { id, ip }) => vec![Event::Protect { id, ip }],
        Ok(Wire::Tun { id, dev, config }) => {
            vec![Event::Tunnel { id, settings: Box::new(tunnel_settings(dev, *config)) }]
        }
        Ok(Wire::Connected { endpoint, proto, proxy }) => {
            // With a proxy, the endpoint names the server, which is not where
            // this computer is connected to, even if it is an address.
            let server = match proxy {
                Some(address) => address.parse().ok(),
                None => endpoint.parse::<SocketAddr>().map(|a| a.ip()).ok(),
            };
            vec![Event::Connected { endpoint, server, transport: proto }]
        }
        Ok(Wire::Stats { rx, tx }) => {
            vec![Event::Stats { received: rx, sent: tx }]
        }
        Ok(Wire::Exit { error, message }) => vec![Event::Exit(error.then_some(message))],
        Err(_) if line.trim().is_empty() => vec![],
        Err(_) => vec![Event::Log(without_proxy_sign_in(line.to_owned()))],
    }
}

/// A line of standard error. It is no message, whatever it looks like.
fn printed(line: &str) -> Vec<Event> {
    if line.trim().is_empty() {
        return vec![];
    }
    let text = without_sign_in_address(without_proxy_sign_in(line.to_owned()));
    vec![Event::Log(shorten(text, MAX_TEXT))]
}

/// The core writes what the server sends to its log, too.
fn without_sign_in_address(mut text: String) -> String {
    if let Some(at) = ["WEB_AUTH:", "OPEN_URL:"].iter().filter_map(|m| text.find(m)).min() {
        text.truncate(at);
        text.push_str("(sign-in address left out)");
    }
    text
}

/// The core writes its request to an HTTP proxy to the log, with the header that
/// holds the name and password. Leave out what the header says.
fn without_proxy_sign_in(text: String) -> String {
    const HEADER: &str = "Proxy-Authorization:";
    if !text.to_ascii_lowercase().contains(&HEADER.to_ascii_lowercase()) {
        return text;
    }
    let line = |line: &str| match line.to_ascii_lowercase().find(&HEADER.to_ascii_lowercase()) {
        Some(at) => format!("{}{HEADER} (left out)", &line[..at]),
        None => line.to_owned(),
    };
    text.split('\n').map(line).collect::<Vec<_>>().join("\n")
}

/// The core reports ciphers only in its log. Servers influence other log lines,
/// so only accept the exact form and position in which the core writes them.
fn log(text: String) -> Vec<Event> {
    let text = without_sign_in_address(without_proxy_sign_in(text));
    let mut events = Vec::new();
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if text.starts_with("PROTOCOL OPTIONS:") {
        let line = text.lines().find_map(|l| l.strip_prefix("  data channel: cipher "));
        let mut fields = line.unwrap_or_default().split(", ");
        let cipher = fields.next().filter(|c| !c.is_empty() && c.chars().all(name));
        let digest = fields.next().and_then(|f| f.strip_prefix("digest ")).filter(|d| d.chars().all(name));
        let digest = digest.map(str::to_owned);
        events.extend(cipher.map(|c| Event::Cipher { data: Some(c.to_owned()), digest, control: None }));
    }
    if text.starts_with("SSL Handshake: ") {
        // "..., cipher: TLS_AES_256_GCM_SHA384   TLSv1.3 Kx=any ...". The last one,
        // because the name in the certificate comes before it.
        let words = text.rsplit_once(", cipher: ").map(|(_, c)| c.split_whitespace().take(2).collect::<Vec<_>>());
        let words = words.filter(|w| w.iter().all(|w| w.chars().all(name)));
        events.extend(words.map(|w| Event::Cipher { data: None, digest: None, control: Some(w.join(" ")) }));
    }
    events.push(Event::Log(text));
    events
}

/// A question that fails the session: `CRV1:FLAGS:STATE:USER:TEXT`. The whole of
/// it goes back with the answer.
fn dynamic_challenge(cookie: &str) -> Option<Event> {
    let mut fields = cookie.splitn(5, ':');
    let ("CRV1", flags) = (fields.next()?, fields.next()?) else { return None };
    let text = fields.nth(2)?.to_owned();
    let echo = flags.split(',').any(|f| f == "E");
    Some(Event::Challenge { text, echo, cookie: Some(Cookie(Zeroizing::new(cookie.to_owned()))) })
}

/// A question during sign-in, while the server waits: `CR_TEXT:FLAGS:TEXT`.
fn text_challenge(info: &str) -> Option<Event> {
    let (flags, text) = info.strip_prefix("CR_TEXT:")?.split_once(':')?;
    let echo = flags.split(',').any(|f| f == "E");
    Some(Event::Challenge { text: text.to_owned(), echo, cookie: None })
}

/// `OPEN_URL:URL`, or `WEB_AUTH:FLAGS:URL`.
fn sign_in_url(info: &str) -> Option<&str> {
    if let Some(url) = info.strip_prefix("OPEN_URL:") {
        return Some(url);
    }
    info.strip_prefix("WEB_AUTH:")?.split_once(':').map(|(_, url)| url)
}

/// The number in `timeout N`, among the words of `AUTH_PENDING`.
fn pending_timeout(info: &str) -> Option<u64> {
    let mut words = info.split([' ', ',', ':']);
    words.find(|w| *w == "timeout")?;
    words.next()?.parse().ok()
}

fn progress(name: &str, info: &str, fatal: bool) -> Vec<Event> {
    let step = match name {
        "RESOLVE" => Some(Step::Resolving),
        "WAIT" => Some(Step::Contacting),
        "CONNECTING" => Some(Step::Securing),
        "GET_CONFIG" => Some(Step::Authenticating),
        "ASSIGN_IP" | "ADD_ROUTES" => Some(Step::SettingUp),
        "RECONNECTING" => Some(Step::Retrying),
        _ => None,
    };
    // The info of a dynamic challenge is the cookie, which must not be logged.
    let secret = name == "DYNAMIC_CHALLENGE";
    // The address of a sign-in page may hold a token for this session.
    let url = if name == "INFO" { sign_in_url(info) } else { None };
    let text = if info.is_empty() || secret {
        name.to_owned()
    } else if url.is_some() {
        format!("{name}: the server sent a sign-in address")
    } else {
        format!("{name}: {info}")
    };
    let mut events = vec![Event::Log(text)];
    events.extend(step.map(Event::Step));
    if name == "INFO" {
        events.extend(text_challenge(info));
    }
    let challenge = if secret { dynamic_challenge(info) } else { None };
    let asked = challenge.is_some();
    events.extend(challenge);
    events.extend(url.map(|url| Event::OpenUrl { url: url.to_owned() }));
    if name == "AUTH_PENDING" {
        events.push(Event::AuthPending { timeout_secs: pending_timeout(info) });
    }
    if fatal {
        let readable = name.replace('_', " ").to_lowercase();
        let (message, credentials) = match name {
            // The server's words, for example "Data channel cipher negotiation
            // failed (no shared cipher)". Only selects between our own texts.
            "AUTH_FAILED" if info.to_ascii_lowercase().contains("cipher") => (
                "This VPN uses outdated encryption that is not supported. Ask its administrator to update the server"
                    .to_owned(),
                false,
            ),
            "AUTH_FAILED" => ("The server rejected the username or password".to_owned(), true),
            // The core's words say which of the two happened.
            "PROXY_NEED_CREDS" if info.contains("not accepted") => {
                ("The HTTP proxy rejected the username or password".to_owned(), true)
            }
            "PROXY_NEED_CREDS" => ("The HTTP proxy asks for a username and password".to_owned(), true),
            "PKCS12_PASSPHRASE" => ("The passphrase of the PKCS#12 bundle is wrong".to_owned(), true),
            // Only happens with `auth-nocache`, set by the profile or the server.
            "NEED_CREDS" => (
                "The connection was lost, and this VPN does not allow keeping the password. Sign in again.".to_owned(),
                true,
            ),
            "DYNAMIC_CHALLENGE" if asked => ("The server asks for more to sign you in".to_owned(), false),
            "DYNAMIC_CHALLENGE" => ("The server's request for a one-time code cannot be read".to_owned(), false),
            // The server no longer accepts the token it gave out, and asking
            // again needs the user, for example for a new code.
            "SESSION_EXPIRED" => ("The sign-in has expired. Sign in again.".to_owned(), true),
            _ if info.is_empty() => (readable, false),
            _ => (format!("{readable}: {info}"), false),
        };
        events.push(Event::Fatal(Failure { message, credentials }));
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn through_a_proxy_the_server_is_shown_and_the_proxys_address_is_reported() {
        let connected = |line| match parse(line).as_slice() {
            [Event::Connected { endpoint, server, .. }] => (endpoint.clone(), server.map(|ip| ip.to_string())),
            other => panic!("{other:?}"),
        };
        let (shown, used) =
            connected(r#"{"t":"connected","endpoint":"vpn.example:443","proto":"TCPv4-via-HTTP","proxy":"192.0.2.9"}"#);
        assert_eq!((shown.as_str(), used.as_deref()), ("vpn.example:443", Some("192.0.2.9")));
        // An address that cannot be read loses neither the event nor puts the
        // server's address in the proxy's place.
        let (shown, used) =
            connected(r#"{"t":"connected","endpoint":"192.0.2.1:443","proto":"TCPv4-via-HTTP","proxy":""}"#);
        assert_eq!((shown.as_str(), used), ("192.0.2.1:443", None));
        let (shown, used) = connected(r#"{"t":"connected","endpoint":"[2001:db8::1]:1194","proto":"UDPv6"}"#);
        assert_eq!((shown.as_str(), used.as_deref()), ("[2001:db8::1]:1194", Some("2001:db8::1")));
    }

    #[test]
    fn the_sign_in_to_a_proxy_stays_out_of_the_log() {
        // The forms in which the core writes them; "dXNlcjpodW50ZXIy" is user:hunter2.
        let request = "TO PROXY: CONNECT vpn:443 HTTP/1.0\r\nProxy-Authorization: Basic dXNlcjpodW50ZXIy\r\n\r\n";
        let digest = "TO PROXY: x\r\nproxy-authorization: Digest username=\"hunter2\", response=\"ab\"\r\n";
        for text in [request, digest] {
            let json = serde_json::json!({"t": "log", "text": text}).to_string();
            for line in [json.as_str(), &text.replace(['\r', '\n'], " ")] {
                let events = format!("{:?}", parse(line));
                assert!(events.contains("TO PROXY"), "{events}");
                assert!(!events.contains("dXNlcj") && !events.contains("hunter2"), "{events}");
            }
        }
    }

    #[test]
    fn says_what_the_proxy_wants() {
        for (info, words) in
            [("HTTP proxy credentials were not accepted", "rejected"), ("HTTP proxy requires credentials", "asks for")]
        {
            let events = progress("PROXY_NEED_CREDS", info, true);
            let Some(Event::Fatal(failure)) = events.last() else { panic!("{events:?}") };
            assert!(failure.credentials && failure.message.contains(words), "{failure:?}");
        }
    }

    #[test]
    fn understands_the_captured_tunnel_configuration() {
        let line = r#"{"t":"tun","id":2,"dev":"tun0","config":{"mtu":1500,"layer":3,
            "tunnel_addresses":[{"address":"10.8.0.2","prefix_length":24,"gateway":"10.8.0.1","metric":-1,"ipv6":false,"net30":false}],
            "reroute_gw":{"ipv4":true,"ipv6":false,"flags":3},
            "add_routes":[{"address":"172.16.0.0","prefix_length":12,"gateway":"","metric":-1,"ipv6":false,"net30":false}],
            "exclude_routes":[],
            "dns_options":{"servers":{"10":{"addresses":[{"address":"10.8.0.3"}]},"2":{"addresses":[{"address":"10.8.0.1"}]}},
            "search_domains":["corp.example","x\nnameserver 6.6.6.6","-evil"]}}}"#
            .replace('\n', " ");
        let [Event::Tunnel { id: 2, settings }] = &parse(&line)[..] else { panic!() };
        assert_eq!(settings.addresses, ["10.8.0.2/24".parse().unwrap()]);
        assert!(settings.all_ipv4 && !settings.all_ipv6);
        let want: Vec<IpAddr> = vec!["10.8.0.1".parse().unwrap(), "10.8.0.3".parse().unwrap()];
        assert_eq!(settings.dns_servers, want);
        assert_eq!(settings.search_domains, ["corp.example"]);
    }

    #[test]
    fn everything_as_an_ordinary_route_is_a_full_tunnel() {
        let tunnel = |routes: &[(&str, u8)]| {
            let route = |(address, prefix_length): &(&str, u8)| CapturedRoute {
                address: address.parse().unwrap(),
                prefix_length: *prefix_length,
                gateway: String::new(),
            };
            let capture = Capture {
                mtu: 0,
                tunnel_addresses: vec![route(&("10.8.0.2", 24))],
                add_routes: routes.iter().map(route).collect(),
                exclude_routes: vec![],
                reroute_gw: Reroute { ipv4: false, ipv6: false },
                dns_options: CapturedDns::default(),
            };
            tunnel_settings("tun".into(), capture)
        };
        for all in [&[("0.0.0.0", 0)][..], &[("0.0.0.0", 1), ("128.0.0.0", 1)]] {
            let t = tunnel(all);
            assert!(t.all_ipv4 && !t.all_ipv6 && t.routes.is_empty());
        }
        assert!(tunnel(&[("0.0.0.0", 0), ("::", 0)]).all_ipv6);
        // Never the machine's own addresses.
        let t = tunnel(&[("127.0.0.0", 8), ("224.0.0.0", 4), ("fe80::", 10), ("::1", 128), ("10.0.0.0", 8)]);
        assert_eq!(t.routes, ["10.0.0.0/8".parse().unwrap()]);
        assert!(!t.all_ipv4 && !t.all_ipv6);
    }

    #[test]
    fn a_server_cannot_forge_the_cipher() {
        let ciphers = |text: &str| {
            let find = |e| match e {
                Event::Cipher { data, control, .. } => data.or(control),
                _ => None,
            };
            log(text.to_owned()).into_iter().find_map(find)
        };
        let real = "SSL Handshake: peer certificate: CN=x, cipher: FAKE TLSv9, 256 bit EC, cipher: TLS_AES_256_GCM_SHA384   TLSv1.3 Kx=any";
        assert_eq!(ciphers(real).unwrap(), "TLS_AES_256_GCM_SHA384 TLSv1.3");
        assert_eq!(ciphers("PROTOCOL OPTIONS:\n  data channel: cipher AES-256-GCM, peer-id 0").unwrap(), "AES-256-GCM");
        assert_eq!(ciphers("OPTIONS:\n0 [setenv-safe] [SSL Handshake: , cipher: FAKE TLSv9]"), None);
        assert_eq!(ciphers("OPTIONS:\n  data channel: cipher FAKE, x"), None);
        let digest = |line: &str| match &log(format!("PROTOCOL OPTIONS:\n  data channel: {line}"))[0] {
            Event::Cipher { digest, .. } => digest.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(digest("cipher AES-256-CBC, digest none, peer-id 0").as_deref(), Some("none"));
        assert_eq!(digest("cipher AES-256-GCM, peer-id 0"), None);
    }

    #[test]
    fn questions_of_the_server_are_passed_on() {
        // "alice" in base64.
        let cookie = "CRV1:R,E:state-id:YWxpY2U=:Code: from your app";
        let events = progress("DYNAMIC_CHALLENGE", cookie, true);
        let [Event::Log(log), Event::Challenge { text, echo: true, cookie: Some(c) }, Event::Fatal(f)] = &events[..]
        else {
            panic!("{events:?}");
        };
        assert_eq!((log.as_str(), text.as_str(), c.expose()), ("DYNAMIC_CHALLENGE", "Code: from your app", cookie));
        assert!(!f.credentials && !format!("{events:?}").contains("state-id"));
        for broken in ["CRV1:R:s", "SCRV1:a:b:c:d", ""] {
            let events = progress("DYNAMIC_CHALLENGE", broken, true);
            assert!(matches!(&events[..], [Event::Log(_), Event::Fatal(_)]), "{events:?}");
        }
        let events = progress("INFO", "CR_TEXT:R:Enter the code: now", false);
        assert!(matches!(&events[..], [Event::Log(_), Event::Challenge { text, echo: false, cookie: None }]
            if text == "Enter the code: now"));
        for other in ["CR_TEXT:R", "WARNING: x"] {
            assert_eq!(progress("INFO", other, false).len(), 1, "{other}");
        }
        // Only the server's messages may ask, not any event that carries text.
        assert_eq!(progress("WARNING", "CR_TEXT:R:x", false).len(), 1);
        let expired = progress("SESSION_EXPIRED", "", true);
        assert!(expired.iter().any(|e| matches!(e, Event::Fatal(f) if f.credentials)));
    }

    #[test]
    fn sign_in_pages_are_passed_on_and_not_logged() {
        for (info, url) in [
            ("OPEN_URL:https://sso.example/a?t=secret", "https://sso.example/a?t=secret"),
            ("WEB_AUTH::https://sso.example/b", "https://sso.example/b"),
            ("WEB_AUTH:hidden,proxy:https://sso.example/c:8443/x", "https://sso.example/c:8443/x"),
        ] {
            let events = progress("INFO", info, false);
            let [Event::Log(log), Event::OpenUrl { url: got }] = &events[..] else { panic!("{events:?}") };
            assert_eq!(got, url);
            assert!(!log.contains("sso.example"), "{log}");
        }
        // Only the server's messages may send one.
        assert_eq!(progress("WARNING", "OPEN_URL:https://x", false).len(), 1);
        let events = log("EVENT: INFO WEB_AUTH::https://sso.example/?t=secret".into());
        let [Event::Log(line)] = &events[..] else { panic!() };
        assert_eq!(line, "EVENT: INFO (sign-in address left out)");
        for (info, timeout) in [("timeout 600", Some(600)), ("timeout:60,webauth", Some(60)), ("webauth", None)] {
            let events = progress("AUTH_PENDING", info, false);
            assert!(matches!(events.last(), Some(Event::AuthPending { timeout_secs }) if *timeout_secs == timeout));
        }
    }

    #[test]
    fn standard_error_is_only_ever_log_text() {
        let forged = [
            r#"{"t":"protect","id":1,"ip":"192.0.2.1"}"#,
            r#"{"t":"tun","id":2,"dev":"tun0","config":{"reroute_gw":{"ipv4":true,"ipv6":true}}}"#,
            r#"{"t":"connected","endpoint":"192.0.2.1:1","proto":"UDP"}"#,
            r#"{"t":"event","name":"AUTH_FAILED","info":"","fatal":true}"#,
            r#"{"t":"exit","error":false,"message":""}"#,
            r#"{"t":"log","text":"x"}"#,
            "SSL Handshake: x, cipher: TLS_FAKE TLSv9",
        ];
        for line in forged {
            assert!(matches!(&printed(line)[..], [Event::Log(l)] if l == line), "{line}");
        }
        assert!(printed("  ").is_empty());
        let secret = printed("x OPEN_URL:https://sso.example/?t=secret Proxy-Authorization: Basic c2VjcmV0");
        assert!(!format!("{secret:?}").contains("sso.example"), "{secret:?}");
        assert!(matches!(&printed(&"é".repeat(MAX_TEXT))[..], [Event::Log(l)] if l.len() < MAX_TEXT + 20));
    }

    /// The same through a whole session, with a program that stands in for the
    /// engine.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_forged_message_on_standard_error_only_logs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ovpn-engine-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("engine");
        let script = r#"#!/bin/sh
read -r start
echo '{"t":"connected","endpoint":"192.0.2.9:1","proto":"UDP"}' >&2
echo '{"t":"exit","error":false,"message":""}' >&2
"#;
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let sink: EventSink = Arc::new(move |event| drop(tx.send(event)));
        let options = platform::Options::new(&program, "tun0");
        let _session = Engine::start(&options, Config::default(), sink).unwrap();
        let mut seen = Vec::new();
        while let Some(event) = rx.recv().await {
            let last = matches!(event, Event::Exit(_));
            seen.push(event);
            if last {
                break;
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!seen.iter().any(|e| matches!(e, Event::Connected { .. })), "{seen:?}");
        assert_eq!(seen.iter().filter(|e| matches!(e, Event::Log(_))).count(), 2, "{seen:?}");
        // The forged message did not make the end a clean one.
        assert!(matches!(seen.last(), Some(Event::Exit(Some(_)))), "{seen:?}");
    }

    #[test]
    fn unstructured_output_becomes_a_log_line() {
        assert!(matches!(&parse("terminate called")[..], [Event::Log(l)] if l == "terminate called"));
        assert!(parse("").is_empty());
    }

    #[tokio::test]
    async fn endless_lines_are_dropped_and_texts_shortened() {
        let long = "x".repeat(100);
        let input = format!("one\r\n{long}\ntwo\n\nbad \u{fffd}\n{long}");
        let mut bytes = input.into_bytes();
        bytes.extend_from_slice(b"\n\xff\nlast");
        // A small buffer, so that lines arrive in pieces.
        let mut reader = BufReader::with_capacity(7, &bytes[..]);
        let mut lines = Vec::new();
        while let Some(line) = next_line(&mut reader, 10).await.unwrap() {
            lines.push(line);
        }
        let dropped = "a line of the engine was longer than 10 bytes and was dropped";
        assert_eq!(lines, ["one", dropped, "two", "", "bad \u{fffd}", dropped, "\u{fffd}", "last"]);

        let huge = "é".repeat(MAX_TEXT);
        assert!(shorten(huge.clone(), MAX_TEXT).ends_with("é [shortened]"));
        let line = serde_json::json!({"t": "event", "name": "INFO", "info": huge, "fatal": true}).to_string();
        let texts = parse(&line).into_iter().map(|e| match e {
            Event::Log(t) => t.len(),
            Event::Fatal(f) => f.message.len(),
            _ => 0,
        });
        assert!(texts.max().unwrap() < MAX_TEXT + 100);
    }

    #[test]
    fn the_start_line_is_built_without_growing() {
        // Control characters are the longest when escaped.
        let secret = "\u{1}\"\\\n".repeat(200);
        let start = Start {
            cmd: "start",
            client: "c",
            config: &secret,
            username: &secret,
            password: &secret,
            response: &secret,
            password_has_code: true,
            cookie: &secret,
            key_passphrase: &secret,
            allow_legacy_ciphers: false,
            proxy_username: &secret,
            proxy_password: &secret,
        };
        let line = start.line().unwrap();
        assert!(line.len() <= 6 * (8 * secret.len() + 1) + 512 && line.ends_with(b"}\n"));
        let value: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!((value["cmd"].as_str(), value["password"].as_str()), (Some("start"), Some(&secret[..])));
    }

    #[test]
    fn rejected_passwords_are_told_apart_from_other_failures() {
        let failure = |name| {
            progress(name, "", true).into_iter().find_map(|e| match e {
                Event::Fatal(f) => Some(f),
                _ => None,
            })
        };
        assert!(failure("AUTH_FAILED").unwrap().credentials);
        assert!(failure("PKCS12_PASSPHRASE").unwrap().credentials);
        let cipher = progress("AUTH_FAILED", "Data channel cipher negotiation failed (no shared cipher)", true);
        assert!(
            cipher.iter().any(|e| matches!(e, Event::Fatal(f) if !f.credentials && f.message.contains("outdated")))
        );
        assert_eq!(failure("TLS_VERSION_MIN").unwrap().message, "tls version min");
    }
}
