//! OpenVPN sessions: supervision of `ovpn3-engine`, which speaks the protocol.

use anyhow::Result;
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use vpnsuite_backend::{BackendEvent, EventSink, Failure, Progress, Stats, TunnelSession};
use vpnsuite_core_net::{DnsConfig, ProcessRef, TunnelConfig};
use vpnsuite_protocol::Credentials;
use vpnsuite_protocol::profile::Profile;
use zeroize::Zeroizing;

#[cfg_attr(unix, path = "unix.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod platform;
pub use platform::Options;

/// A running engine.
struct Helper {
    stdin: Box<dyn AsyncWrite + Send + Unpin>,
    /// Standard output and standard error.
    output: Vec<Box<dyn AsyncRead + Send + Unpin>>,
    pid: Option<u32>,
    process: platform::Process,
}

/// Handle to a session. Requests go through a task, so that a stuck engine
/// cannot block the daemon.
pub struct OpenVpn {
    requests: mpsc::UnboundedSender<Zeroizing<Vec<u8>>>,
    process: platform::Process,
}

impl OpenVpn {
    pub fn start(options: &Options, profile: &Profile, credentials: &Credentials, events: EventSink) -> Result<Self> {
        let Helper { mut stdin, output, pid, process } = platform::start(options)?;
        if let Some(process) = pid.and_then(ProcessRef::of) {
            events(BackendEvent::Process(process));
        }

        // Bounded, so that a flood of output waits in the engine, not in our memory.
        let (lines_tx, mut lines) = mpsc::channel(256);
        for stream in output {
            let tx = lines_tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let _ = tx.send(line).await;
                }
            });
        }
        drop(lines_tx);
        tokio::spawn(async move {
            let mut exit = Some("the VPN engine stopped unexpectedly".to_owned());
            while let Some(line) = lines.recv().await {
                for event in parse(&line) {
                    match event {
                        BackendEvent::Exit(reason) => exit = reason,
                        event => events(event),
                    }
                }
            }
            events(BackendEvent::Exit(exit));
        });

        let (requests, mut queue) = mpsc::unbounded_channel::<Zeroizing<Vec<u8>>>();
        tokio::spawn(async move {
            while let Some(line) = queue.recv().await {
                if stdin.write_all(&line).await.is_err() || stdin.flush().await.is_err() {
                    break;
                }
            }
        });

        let mut config = profile.render();
        if !profile.has_inline("cert") && !profile.has_inline("key") {
            // Otherwise the core expects an external certificate store.
            config += "setenv CLIENT_CERT 0\n";
        }
        let session = Self { requests, process };
        session.send(&serde_json::json!({
            "cmd": "start",
            "config": config,
            "username": credentials.username,
            "password": credentials.password,
            "key_passphrase": credentials.key_passphrase,
            "allow_legacy_ciphers": profile.needs_legacy_ciphers(),
        }));
        Ok(session)
    }

    fn send(&self, message: &serde_json::Value) {
        let _ = self.requests.send(Zeroizing::new(format!("{message}\n").into_bytes()));
    }
}

impl TunnelSession for OpenVpn {
    fn ack(&mut self, id: u64, ok: bool) {
        self.send(&serde_json::json!({"cmd": "ack", "id": id, "ok": ok}));
    }
    fn reconnect(&mut self) {
        self.send(&serde_json::json!({"cmd": "reconnect"}));
    }
    fn stop(&mut self) {
        self.send(&serde_json::json!({"cmd": "stop"}));
    }
    fn kill(&mut self) {
        self.process.kill();
    }
}

#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum Wire {
    Log { text: String },
    Event { name: String, info: String, fatal: bool },
    Protect { id: u64, ip: IpAddr },
    Tun { id: u64, dev: String, config: Box<Capture> },
    Connected { endpoint: String, proto: String },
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

fn tunnel_config(dev: String, c: Capture) -> TunnelConfig {
    let nets = |routes: &[CapturedRoute]| {
        routes.iter().filter_map(|r| IpNet::new(r.address, r.prefix_length).ok()).collect::<Vec<_>>()
    };
    let mut servers: Vec<(i64, CapturedServer)> =
        c.dns_options.servers.into_iter().map(|(p, s)| (p.parse().unwrap_or(i64::MAX), s)).collect();
    servers.sort_by_key(|(priority, _)| *priority);
    let mut dns = DnsConfig {
        search: c.dns_options.search_domains.into_iter().filter(|d| valid_domain(d)).collect(),
        ..DnsConfig::default()
    };
    for (_, server) in servers {
        let usable = |ip: &IpAddr| !is_local(*ip) && !ip.is_unspecified();
        dns.servers.extend(server.addresses.iter().map(|a| a.address).filter(usable));
        dns.split_domains.extend(server.domains.into_iter().filter(|d| valid_domain(d)));
    }
    let mut routes = nets(&c.add_routes);
    routes.retain(|r| r.prefix_len() == 0 || !is_local(r.addr()));
    let (all_ipv4, all_ipv6) = (take_default(&mut routes, false), take_default(&mut routes, true));
    TunnelConfig {
        dev,
        addresses: nets(&c.tunnel_addresses),
        gateways: c.tunnel_addresses.iter().filter_map(|a| a.gateway.parse().ok()).collect(),
        mtu: (c.mtu > 0).then_some(c.mtu),
        routes,
        excluded: nets(&c.exclude_routes),
        full_ipv4: c.reroute_gw.ipv4 || all_ipv4,
        full_ipv6: c.reroute_gw.ipv6 || all_ipv6,
        dns,
    }
}

fn parse(line: &str) -> Vec<BackendEvent> {
    match serde_json::from_str(line) {
        Ok(Wire::Log { text }) => log(text),
        Ok(Wire::Event { name, info, fatal }) => progress(&name, &info, fatal),
        Ok(Wire::Protect { id, ip }) => vec![BackendEvent::Protect { id, ip }],
        Ok(Wire::Tun { id, dev, config }) => {
            vec![BackendEvent::Tunnel { id, config: Box::new(tunnel_config(dev, *config)) }]
        }
        Ok(Wire::Connected { endpoint, proto }) => {
            let servers = endpoint.parse::<SocketAddr>().map(|a| a.ip()).into_iter().collect();
            vec![BackendEvent::Connected { endpoint, transport: proto, servers }]
        }
        Ok(Wire::Stats { rx, tx }) => {
            vec![BackendEvent::Stats(Stats { rx_bytes: rx, tx_bytes: tx, last_handshake_secs: None })]
        }
        Ok(Wire::Exit { error, message }) => vec![BackendEvent::Exit(error.then_some(message))],
        Err(_) if line.trim().is_empty() => vec![],
        Err(_) => vec![BackendEvent::Log(line.to_owned())],
    }
}

/// The core reports ciphers only in its log. Servers influence other log lines,
/// so only accept the exact form and position in which the core writes them.
fn log(text: String) -> Vec<BackendEvent> {
    let mut events = Vec::new();
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if text.starts_with("PROTOCOL OPTIONS:") {
        let line = text.lines().find_map(|l| l.strip_prefix("  data channel: cipher "));
        let cipher = line.and_then(|l| l.split(',').next()).filter(|c| c.chars().all(name));
        events.extend(cipher.map(|c| BackendEvent::Cipher { data: Some(c.to_owned()), control: None }));
    }
    if text.starts_with("SSL Handshake: ") {
        // "..., cipher: TLS_AES_256_GCM_SHA384   TLSv1.3 Kx=any ...". The last one,
        // because the name in the certificate comes before it.
        let words = text.rsplit_once(", cipher: ").map(|(_, c)| c.split_whitespace().take(2).collect::<Vec<_>>());
        let words = words.filter(|w| w.iter().all(|w| w.chars().all(name)));
        events.extend(words.map(|w| BackendEvent::Cipher { data: None, control: Some(w.join(" ")) }));
    }
    events.push(BackendEvent::Log(text));
    events
}

fn progress(name: &str, info: &str, fatal: bool) -> Vec<BackendEvent> {
    let step = match name {
        "RESOLVE" => Some(Progress::Resolving),
        "WAIT" => Some(Progress::Contacting),
        "CONNECTING" => Some(Progress::Securing),
        "GET_CONFIG" => Some(Progress::Authenticating),
        "ASSIGN_IP" | "ADD_ROUTES" => Some(Progress::SettingUp),
        "RECONNECTING" => Some(Progress::Retrying),
        _ => None,
    };
    let text = if info.is_empty() { name.to_owned() } else { format!("{name}: {info}") };
    let mut events = vec![BackendEvent::Log(text)];
    events.extend(step.map(BackendEvent::Progress));
    if name == "INFO" && (info.starts_with("OPEN_URL") || info.starts_with("WEB_AUTH")) {
        let message = "This server requires signing in with a browser, which is not supported yet".into();
        events.push(BackendEvent::Fatal(Failure { message, credentials: false }));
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
            // Only happens with `auth-nocache`, set by the profile or the server.
            "NEED_CREDS" => (
                "The connection was lost, and this VPN does not allow keeping the password. Sign in again.".to_owned(),
                true,
            ),
            "DYNAMIC_CHALLENGE" => {
                ("This server asks for a one-time code, which is not supported yet".to_owned(), false)
            }
            _ if info.is_empty() => (readable, false),
            _ => (format!("{readable}: {info}"), false),
        };
        events.push(BackendEvent::Fatal(Failure { message, credentials }));
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn understands_the_captured_tunnel_configuration() {
        let line = r#"{"t":"tun","id":2,"dev":"vpnsuite0","config":{"mtu":1500,"layer":3,
            "tunnel_addresses":[{"address":"10.8.0.2","prefix_length":24,"gateway":"10.8.0.1","metric":-1,"ipv6":false,"net30":false}],
            "reroute_gw":{"ipv4":true,"ipv6":false,"flags":3},
            "add_routes":[{"address":"172.16.0.0","prefix_length":12,"gateway":"","metric":-1,"ipv6":false,"net30":false}],
            "exclude_routes":[],
            "dns_options":{"servers":{"10":{"addresses":[{"address":"10.8.0.3"}]},"2":{"addresses":[{"address":"10.8.0.1"}]}},
            "search_domains":["corp.example","x\nnameserver 6.6.6.6","-evil"]}}}"#
            .replace('\n', " ");
        let [BackendEvent::Tunnel { id: 2, config }] = &parse(&line)[..] else { panic!() };
        assert_eq!(config.addresses, ["10.8.0.2/24".parse().unwrap()]);
        assert!(config.full_ipv4 && config.blocks_ipv6());
        let want: Vec<IpAddr> = vec!["10.8.0.1".parse().unwrap(), "10.8.0.3".parse().unwrap()];
        assert_eq!(config.dns.servers, want);
        assert_eq!(config.dns.search, ["corp.example"]);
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
            tunnel_config("tun".into(), capture)
        };
        for all in [&[("0.0.0.0", 0)][..], &[("0.0.0.0", 1), ("128.0.0.0", 1)]] {
            let t = tunnel(all);
            assert!(t.full_ipv4 && t.blocks_ipv6() && t.routes.is_empty());
        }
        assert!(tunnel(&[("0.0.0.0", 0), ("::", 0)]).full_ipv6);
        // Never the machine's own addresses.
        let t = tunnel(&[("127.0.0.0", 8), ("224.0.0.0", 4), ("fe80::", 10), ("::1", 128), ("10.0.0.0", 8)]);
        assert_eq!(t.routes, ["10.0.0.0/8".parse().unwrap()]);
        assert!(!t.full_ipv4 && !t.blocks_ipv6());
    }

    #[test]
    fn a_server_cannot_forge_the_cipher() {
        let ciphers = |text: &str| {
            let find = |e| match e {
                BackendEvent::Cipher { data, control } => data.or(control),
                _ => None,
            };
            log(text.to_owned()).into_iter().find_map(find)
        };
        let real = "SSL Handshake: peer certificate: CN=x, cipher: FAKE TLSv9, 256 bit EC, cipher: TLS_AES_256_GCM_SHA384   TLSv1.3 Kx=any";
        assert_eq!(ciphers(real).unwrap(), "TLS_AES_256_GCM_SHA384 TLSv1.3");
        assert_eq!(ciphers("PROTOCOL OPTIONS:\n  data channel: cipher AES-256-GCM, peer-id 0").unwrap(), "AES-256-GCM");
        assert_eq!(ciphers("OPTIONS:\n0 [setenv-safe] [SSL Handshake: , cipher: FAKE TLSv9]"), None);
        assert_eq!(ciphers("OPTIONS:\n  data channel: cipher FAKE, x"), None);
    }

    #[test]
    fn unstructured_output_becomes_a_log_line() {
        assert!(matches!(&parse("terminate called")[..], [BackendEvent::Log(l)] if l == "terminate called"));
        assert!(parse("").is_empty());
    }

    #[test]
    fn rejected_passwords_are_told_apart_from_other_failures() {
        let failure = |name| {
            progress(name, "", true).into_iter().find_map(|e| match e {
                BackendEvent::Fatal(f) => Some(f),
                _ => None,
            })
        };
        assert!(failure("AUTH_FAILED").unwrap().credentials);
        let cipher = progress("AUTH_FAILED", "Data channel cipher negotiation failed (no shared cipher)", true);
        assert!(
            cipher
                .iter()
                .any(|e| matches!(e, BackendEvent::Fatal(f) if !f.credentials && f.message.contains("outdated")))
        );
        assert_eq!(failure("TLS_VERSION_MIN").unwrap().message, "tls version min");
    }
}
