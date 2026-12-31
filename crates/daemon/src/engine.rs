//! Supervision of the process that speaks the OpenVPN protocol.

use anyhow::{Context, Result};
use ovpn_core_net::{DnsConfig, TunnelConfig};
use ovpn_protocol::Credentials;
use ovpn_protocol::profile::Profile;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc;
use zeroize::Zeroize;

/// What the engine tells the controller.
#[derive(Debug)]
pub enum EngineEvent {
    Log(String),
    Progress {
        name: String,
        info: String,
        fatal: bool,
    },
    /// The engine is about to contact this server and waits for [`Engine::ack`].
    Protect {
        id: u64,
        ip: IpAddr,
    },
    /// The tunnel is negotiated; the engine waits for [`Engine::ack`].
    Tunnel {
        id: u64,
        config: Box<TunnelConfig>,
    },
    Connected {
        endpoint: String,
        transport: String,
    },
    Stats {
        rx: u64,
        tx: u64,
    },
    /// The last event. `Some` if the session ended by itself with an error.
    Exit(Option<String>),
}

pub struct Engine {
    child: Child,
    stdin: ChildStdin,
}

impl Engine {
    /// Start a session. `events` receives everything until [`EngineEvent::Exit`].
    pub async fn start(
        program: &Path,
        dev: &str,
        profile: &Profile,
        credentials: &Credentials,
        events: impl Fn(EngineEvent) + Send + 'static,
    ) -> Result<Self> {
        let mut command = Command::new(program);
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        #[cfg(target_os = "linux")]
        // SAFETY: prctl is async-signal-safe and takes no pointers. The signal is
        // tied to the spawning thread, which is the daemon's only runtime thread.
        unsafe {
            command.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
        let mut child = command.spawn().with_context(|| format!("cannot start {}", program.display()))?;
        let stdin = child.stdin.take().context("engine has no stdin")?;
        let stdout = child.stdout.take().context("engine has no stdout")?;
        let stderr = child.stderr.take().context("engine has no stderr")?;

        let (lines_tx, mut lines) = mpsc::unbounded_channel();
        for stream in [Box::new(stdout) as Box<dyn tokio::io::AsyncRead + Send + Unpin>, Box::new(stderr)] {
            let tx = lines_tx.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let _ = tx.send(line);
                }
            });
        }
        drop(lines_tx);
        tokio::spawn(async move {
            let mut exit = Some("the VPN engine stopped unexpectedly".to_owned());
            while let Some(line) = lines.recv().await {
                match parse(&line) {
                    Some(EngineEvent::Exit(reason)) => exit = reason,
                    Some(event) => events(event),
                    None => {}
                }
            }
            events(EngineEvent::Exit(exit));
        });

        let mut engine = Self { child, stdin };
        let mut config = profile.render();
        if !profile.has_inline("cert") && !profile.has_inline("key") {
            // Otherwise the core expects an external certificate store.
            config += "setenv CLIENT_CERT 0\n";
        }
        engine
            .send(&serde_json::json!({
                "cmd": "start",
                "config": config,
                "dev": dev,
                "username": credentials.username,
                "password": credentials.password,
                "key_passphrase": credentials.key_passphrase,
                "allow_legacy_ciphers": profile.needs_legacy_ciphers(),
            }))
            .await?;
        Ok(engine)
    }

    async fn send(&mut self, message: &serde_json::Value) -> Result<()> {
        let mut line = serde_json::to_vec(message)?;
        line.push(b'\n');
        let result = self.stdin.write_all(&line).await;
        line.zeroize();
        result?;
        Ok(self.stdin.flush().await?)
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    pub async fn ack(&mut self, id: u64, ok: bool) -> Result<()> {
        self.send(&serde_json::json!({"cmd": "ack", "id": id, "ok": ok})).await
    }

    /// Drop the server connection and establish a new one.
    pub async fn reconnect(&mut self) -> Result<()> {
        self.send(&serde_json::json!({"cmd": "reconnect"})).await
    }

    pub async fn stop(&mut self) -> Result<()> {
        self.send(&serde_json::json!({"cmd": "stop"})).await
    }

    pub fn kill(&mut self) {
        let _ = self.child.start_kill();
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

fn tunnel_config(dev: String, c: Capture) -> TunnelConfig {
    let nets = |routes: &[CapturedRoute]| {
        routes.iter().filter_map(|r| ipnet::IpNet::new(r.address, r.prefix_length).ok()).collect::<Vec<_>>()
    };
    let mut servers: Vec<(i64, CapturedServer)> =
        c.dns_options.servers.into_iter().map(|(p, s)| (p.parse().unwrap_or(i64::MAX), s)).collect();
    servers.sort_by_key(|(priority, _)| *priority);
    let mut dns = DnsConfig {
        search: c.dns_options.search_domains.into_iter().filter(|d| valid_domain(d)).collect(),
        ..DnsConfig::default()
    };
    for (_, server) in servers {
        dns.servers.extend(server.addresses.iter().map(|a| a.address));
        dns.split_domains.extend(server.domains.into_iter().filter(|d| valid_domain(d)));
    }
    TunnelConfig {
        dev,
        addresses: nets(&c.tunnel_addresses),
        gateways: c.tunnel_addresses.iter().filter_map(|a| a.gateway.parse().ok()).collect(),
        mtu: (c.mtu > 0).then_some(c.mtu),
        routes: nets(&c.add_routes),
        excluded: nets(&c.exclude_routes),
        full_ipv4: c.reroute_gw.ipv4,
        full_ipv6: c.reroute_gw.ipv6,
        dns,
    }
}

fn parse(line: &str) -> Option<EngineEvent> {
    Some(match serde_json::from_str(line) {
        Ok(Wire::Log { text }) => EngineEvent::Log(text),
        Ok(Wire::Event { name, info, fatal }) => EngineEvent::Progress { name, info, fatal },
        Ok(Wire::Protect { id, ip }) => EngineEvent::Protect { id, ip },
        Ok(Wire::Tun { id, dev, config }) => EngineEvent::Tunnel { id, config: Box::new(tunnel_config(dev, *config)) },
        Ok(Wire::Connected { endpoint, proto }) => EngineEvent::Connected { endpoint, transport: proto },
        Ok(Wire::Stats { rx, tx }) => EngineEvent::Stats { rx, tx },
        Ok(Wire::Exit { error, message }) => EngineEvent::Exit(error.then_some(message)),
        Err(_) if line.trim().is_empty() => return None,
        Err(_) => EngineEvent::Log(line.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn understands_the_captured_tunnel_configuration() {
        let line = r#"{"t":"tun","id":2,"dev":"ovpnp0","config":{"mtu":1500,"layer":3,
            "tunnel_addresses":[{"address":"10.8.0.2","prefix_length":24,"gateway":"10.8.0.1","metric":-1,"ipv6":false,"net30":false}],
            "reroute_gw":{"ipv4":true,"ipv6":false,"flags":3},
            "add_routes":[{"address":"172.16.0.0","prefix_length":12,"gateway":"","metric":-1,"ipv6":false,"net30":false}],
            "exclude_routes":[],
            "dns_options":{"servers":{"10":{"addresses":[{"address":"10.8.0.3"}]},"2":{"addresses":[{"address":"10.8.0.1"}]}},
            "search_domains":["corp.example","x\nnameserver 6.6.6.6","-evil"]}}}"#
            .replace('\n', " ");
        let Some(EngineEvent::Tunnel { id: 2, config }) = parse(&line) else { panic!() };
        assert_eq!(config.addresses, ["10.8.0.2/24".parse().unwrap()]);
        assert!(config.full_ipv4 && config.blocks_ipv6());
        let want: Vec<IpAddr> = vec!["10.8.0.1".parse().unwrap(), "10.8.0.3".parse().unwrap()];
        assert_eq!(config.dns.servers, want);
        assert_eq!(config.dns.search, ["corp.example"]);
    }

    #[test]
    fn unstructured_output_becomes_a_log_line() {
        assert!(matches!(parse("terminate called"), Some(EngineEvent::Log(l)) if l == "terminate called"));
        assert!(parse("").is_none());
    }
}
