//! The daemon's state machine.
//!
//! One task owns the session, the network manager and the logs. Commands and
//! engine events arrive on one channel, so nothing here needs a lock and no two
//! network changes can overlap.

use crate::engine::{Engine, EngineEvent};
use crate::logs::{Logs, classify};
use crate::store::Store;
use crate::telemetry::{self, Telemetry};
use anyhow::{Context, Result, bail};
use ovpn_core_net::{NetManager, NetworkChange, ProcessRef, SystemBackend, TunnelConfig};
use ovpn_protocol::{
    Command, Credentials, DnsEgress, Egress, Event, Ipv6Mode, LeakReport, MAX_PAUSE_SECS, PROTOCOL_VERSION,
    ProfileInfo, Reply, SessionDetails, Severity, State, Status,
};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const NETWORK_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const ROLLBACK_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const LOG_FLUSH_DELAY: Duration = Duration::from_millis(100);

/// Public resolvers, used only to ask the kernel which way it would route.
const PROBE_V4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
const PROBE_V6: IpAddr = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

pub enum Msg {
    Command { command: Command, reply: oneshot::Sender<Reply> },
    Engine { session: u64, event: EngineEvent },
    Shutdown,
}

struct Pause {
    /// In [`boot_clock`] time, so it also passes while the computer sleeps.
    until: Option<Duration>,
}

struct Session {
    id: u64,
    profile: ProfileInfo,
    engine: Engine,
    started: Instant,
    /// When the session first came up.
    connected: Option<Instant>,
    /// Whether the server connection is up right now.
    up: bool,
    detail: String,
    pause: Option<Pause>,
    tunnel: Option<TunnelConfig>,
    details: SessionDetails,
    error: Option<String>,
    auth_failed: bool,
    stopping: Option<Instant>,
    next_network_check: Instant,
}

pub struct Controller {
    net: NetManager<SystemBackend>,
    store: Store,
    engine_program: PathBuf,
    dev: String,
    tx: mpsc::UnboundedSender<Msg>,
    events: broadcast::Sender<Event>,
    session: Option<Session>,
    sessions_started: u64,
    last_error: Option<String>,
    auth_failed: bool,
    logs: Logs,
    log_flush: Option<Instant>,
    telemetry: Telemetry,
    published: Status,
    next_tick: Instant,
    shutting_down: bool,
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// Time since boot, including time spent asleep, unaffected by clock changes.
fn boot_clock() -> Duration {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `t` is a valid timespec to write to.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut t) };
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// Text after `marker` up to the next comma or line end.
fn field<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let rest = text.split_once(marker)?.1;
    let value = rest.split([',', '\n']).next()?.trim();
    (!value.is_empty()).then_some(value)
}

impl Controller {
    pub fn new(
        net: NetManager<SystemBackend>,
        store: Store,
        engine_program: PathBuf,
        dev: String,
        tx: mpsc::UnboundedSender<Msg>,
        events: broadcast::Sender<Event>,
    ) -> Self {
        Self {
            net,
            store,
            engine_program,
            dev,
            tx,
            events,
            session: None,
            sessions_started: 0,
            last_error: None,
            auth_failed: false,
            logs: Logs::default(),
            log_flush: None,
            telemetry: Telemetry::default(),
            published: Status { protocol: PROTOCOL_VERSION, ..Status::default() },
            next_tick: Instant::now(),
            shutting_down: false,
        }
    }

    pub fn log(&mut self, severity: Severity, text: &str) {
        self.logs.push(unix_ms(), severity, text);
        self.log_flush.get_or_insert_with(|| Instant::now() + LOG_FLUSH_DELAY);
    }

    /// Undo what a crashed predecessor left behind. Runs before serving clients.
    pub fn recover(&mut self) {
        match self.net.recover() {
            Ok(false) => {}
            Ok(true) => self.log(Severity::Warning, "Recovered from an unclean exit: routes and DNS restored"),
            Err(e) => self.log(Severity::Error, &format!("Recovery incomplete, will retry: {e:#}")),
        }
    }

    pub async fn run(mut self, mut rx: mpsc::UnboundedReceiver<Msg>) {
        loop {
            let mut wake = self.next_tick;
            if let Some(flush) = self.log_flush {
                wake = wake.min(flush);
            }
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(Msg::Command { command, reply }) => {
                        let answer = self.command(command).await.unwrap_or_else(|e| Reply::Error(format!("{e:#}")));
                        self.publish();
                        let _ = reply.send(answer);
                    }
                    Some(Msg::Engine { session, event }) if self.session.as_ref().is_some_and(|s| s.id == session) => {
                        self.engine_event(event).await;
                    }
                    Some(Msg::Engine { .. }) => {}
                    Some(Msg::Shutdown) | None => {
                        self.shutting_down = true;
                        self.stop().await;
                    }
                },
                () = tokio::time::sleep_until(wake.into()) => {}
            }
            self.tick().await;
            self.publish();
            if self.shutting_down && self.session.is_none() {
                return;
            }
        }
    }

    async fn tick(&mut self) {
        let now = Instant::now();
        if self.log_flush.is_some_and(|at| at <= now) {
            self.log_flush = None;
            if self.logs.has_unsent() {
                let _ = self.events.send(Event::Logs(self.logs.take_unsent()));
            }
        }
        if self.next_tick > now {
            return;
        }
        let Some(s) = &mut self.session else {
            self.next_tick = now + ROLLBACK_RETRY_INTERVAL;
            if self.net.needs_recovery() {
                match self.net.recover() {
                    Ok(_) => self.log(Severity::Info, "Network settings restored"),
                    Err(e) => self.log(Severity::Error, &format!("Cannot restore network settings: {e:#}")),
                }
            }
            return;
        };
        self.next_tick = now + telemetry::INTERVAL;

        if s.stopping.is_some_and(|since| now - since > STOP_TIMEOUT) {
            s.engine.kill();
            return;
        }
        if s.connected.is_none() && s.stopping.is_none() && now - s.started > CONNECT_TIMEOUT {
            s.error.get_or_insert_with(|| "The server did not respond in time".into());
            self.stop().await;
            return;
        }
        if s.connected.is_some() {
            let sample = self.telemetry.sample(now, unix_ms());
            let _ = self.events.send(Event::Telemetry(sample));
        }
        if s.pause.as_ref().and_then(|p| p.until).is_some_and(|until| boot_clock() >= until) {
            self.log(Severity::Info, "Pause is over");
            if let Err(e) = self.resume() {
                self.fail(&format!("Cannot resume: {e:#}")).await;
            }
        }
        self.check_network(now).await;
    }

    async fn check_network(&mut self, now: Instant) {
        let Some(s) = &mut self.session else { return };
        if s.connected.is_none() || s.stopping.is_some() || s.next_network_check > now {
            return;
        }
        s.next_network_check = now + NETWORK_CHECK_INTERVAL;
        match self.net.check_network() {
            Ok(NetworkChange::None) => {}
            Ok(NetworkChange::Moved) => {
                let _ = s.engine.reconnect().await;
                self.log(Severity::Info, "Network changed, reconnecting");
            }
            Err(e) => self.log(Severity::Warning, &format!("Network check failed: {e:#}")),
        }
    }

    async fn command(&mut self, command: Command) -> Result<Reply> {
        Ok(match command {
            Command::Status | Command::Subscribe => Reply::Status(Box::new(self.status())),
            Command::ListProfiles => Reply::Profiles(self.store.list()),
            Command::ImportProfile { name, config } => {
                let (profile, warnings) = self.store.import(&name, &config)?;
                self.log(Severity::Info, &format!("Imported profile \"{}\"", profile.name));
                self.profiles_changed();
                Reply::Imported { profile, warnings }
            }
            Command::RemoveProfile { profile_id } => {
                if self.session.as_ref().is_some_and(|s| s.profile.id == profile_id) {
                    bail!("this profile is in use; disconnect first");
                }
                self.store.remove(&profile_id)?;
                self.profiles_changed();
                Reply::Ok
            }
            Command::Connect { profile_id, credentials } => {
                self.connect(&profile_id, credentials).await?;
                Reply::Ok
            }
            Command::Disconnect => {
                self.stop().await;
                Reply::Ok
            }
            Command::Pause { duration_secs } => {
                self.pause(duration_secs)?;
                Reply::Ok
            }
            Command::Resume => {
                if self.session.as_ref().is_none_or(|s| s.pause.is_none()) {
                    bail!("the VPN is not paused");
                }
                self.resume()?;
                Reply::Ok
            }
            Command::Logs { after_seq } => Reply::Logs(self.logs.after(after_seq)),
            Command::TelemetryHistory => Reply::Telemetry(self.telemetry.history()),
            Command::LeakCheck => Reply::LeakCheck(self.leak_check()?),
        })
    }

    fn profiles_changed(&self) {
        let _ = self.events.send(Event::Profiles(self.store.list()));
    }

    async fn connect(&mut self, profile_id: &str, credentials: Credentials) -> Result<()> {
        if self.session.is_some() {
            bail!("a session is already active; disconnect first");
        }
        let (info, profile) = self.store.load(profile_id)?;
        if info.needs_credentials && credentials.username.is_empty() {
            bail!("this profile needs a username and password");
        }
        self.net.recover().context("cannot clean up after the previous session")?;

        self.last_error = None;
        self.auth_failed = false;
        self.telemetry = Telemetry::default();
        self.sessions_started += 1;
        let id = self.sessions_started;
        self.log(Severity::Info, &format!("Connecting to \"{}\" ({})", info.name, info.server));

        let tx = self.tx.clone();
        let forward = move |event| drop(tx.send(Msg::Engine { session: id, event }));
        let engine = Engine::start(&self.engine_program, &self.dev, &profile, &credentials, forward).await?;
        let process = engine.pid().and_then(ProcessRef::of);
        self.net.set_engine(process)?;
        let now = Instant::now();
        self.next_tick = now;
        self.session = Some(Session {
            id,
            profile: info,
            engine,
            started: now,
            connected: None,
            up: false,
            detail: "Starting".into(),
            pause: None,
            tunnel: None,
            details: SessionDetails { interface: self.dev.clone(), ..Default::default() },
            error: None,
            auth_failed: false,
            stopping: None,
            next_network_check: now,
        });
        Ok(())
    }

    async fn stop(&mut self) {
        let Some(s) = &mut self.session else { return };
        if s.stopping.is_none() {
            s.stopping = Some(Instant::now());
            if s.engine.stop().await.is_err() {
                s.engine.kill();
            }
        }
    }

    async fn fail(&mut self, message: &str) {
        self.log(Severity::Error, message);
        if let Some(s) = &mut self.session {
            s.error.get_or_insert_with(|| message.to_owned());
        }
        self.stop().await;
    }

    fn pause(&mut self, duration_secs: Option<u64>) -> Result<()> {
        let Some(s) = self.session.as_mut().filter(|s| s.connected.is_some() && s.stopping.is_none()) else {
            bail!("the VPN is not connected");
        };
        if duration_secs.is_some_and(|d| d == 0 || d > MAX_PAUSE_SECS) {
            bail!("the pause must be between 1 second and {} hours", MAX_PAUSE_SECS / 3600);
        }
        self.net.deactivate().context("cannot restore the normal network")?;
        s.pause = Some(Pause { until: duration_secs.map(|d| boot_clock() + Duration::from_secs(d)) });
        self.log(
            Severity::Info,
            &match duration_secs {
                Some(d) => format!("Paused for {d} s: traffic bypasses the VPN, the session stays up"),
                None => "Paused: traffic bypasses the VPN, the session stays up".into(),
            },
        );
        Ok(())
    }

    fn resume(&mut self) -> Result<()> {
        let Some(s) = &mut self.session else { return Ok(()) };
        if let Some(tunnel) = &s.tunnel {
            self.net.activate(tunnel)?;
        }
        s.pause = None;
        self.log(Severity::Info, "Resumed: traffic uses the VPN");
        Ok(())
    }

    async fn engine_event(&mut self, event: EngineEvent) {
        let Some(s) = &mut self.session else { return };
        match event {
            EngineEvent::Log(text) => {
                if let Some(cipher) = field(&text, "data channel: cipher ") {
                    s.details.data_cipher = Some(cipher.to_owned());
                }
                if text.contains("SSL Handshake: ") {
                    // "cipher: TLS_AES_256_GCM_SHA384   TLSv1.3 Kx=any ..."
                    let words = field(&text, "cipher: ").map(|c| c.split_whitespace().take(2).collect::<Vec<_>>());
                    s.details.control_cipher = words.map(|w| w.join(" "));
                }
                self.log(classify(&text), &text);
            }
            EngineEvent::Protect { id, ip } => {
                let result = self.net.protect(ip);
                let _ = s.engine.ack(id, result.is_ok()).await;
                if let Err(e) = result {
                    self.log(Severity::Warning, &format!("{e:#}"));
                }
            }
            EngineEvent::Tunnel { id, config } => {
                let paused = s.pause.is_some();
                let result = if paused { self.net.configure_interface(&config) } else { self.net.activate(&config) };
                describe(&mut s.details, &config);
                s.tunnel = Some(*config);
                let _ = s.engine.ack(id, result.is_ok()).await;
                if let Err(e) = result {
                    self.fail(&format!("Cannot set up the tunnel: {e:#}")).await;
                }
            }
            EngineEvent::Connected { endpoint, transport } => {
                s.up = true;
                s.connected.get_or_insert_with(Instant::now);
                s.detail.clear();
                s.details.endpoint = Some(endpoint.clone());
                s.details.transport = Some(transport);
                self.log(Severity::Info, &format!("Connected to {endpoint}"));
            }
            EngineEvent::Progress { name, info, fatal } => self.progress(&name, &info, fatal).await,
            EngineEvent::Stats { rx, tx } => self.telemetry.update(rx, tx),
            EngineEvent::Exit(reason) => self.finished(reason),
        }
    }

    async fn progress(&mut self, name: &str, info: &str, fatal: bool) {
        let Some(s) = &mut self.session else { return };
        let detail = match name {
            "RESOLVE" => "Looking up the server",
            "WAIT" => "Contacting the server",
            "CONNECTING" => "Securing the connection",
            "GET_CONFIG" => "Authenticating",
            "ASSIGN_IP" | "ADD_ROUTES" => "Setting up the tunnel",
            "RECONNECTING" => "Connection lost, retrying",
            _ => "",
        };
        if !detail.is_empty() {
            s.up = false;
            s.detail = detail.to_owned();
        }
        if fatal {
            let message = match name {
                "AUTH_FAILED" => {
                    s.auth_failed = true;
                    "The server rejected the username or password".to_owned()
                }
                // Only happens with `auth-nocache`, set by the profile or the server.
                "NEED_CREDS" => {
                    s.auth_failed = true;
                    "The connection was lost, and this VPN does not allow keeping the password. Sign in again."
                        .to_owned()
                }
                "DYNAMIC_CHALLENGE" => "This server asks for a one-time code, which is not supported yet".to_owned(),
                _ if info.is_empty() => name.replace('_', " ").to_lowercase(),
                _ => format!("{}: {info}", name.replace('_', " ").to_lowercase()),
            };
            s.error.get_or_insert(message);
        }
        let unsupported_login = name == "INFO" && (info.starts_with("OPEN_URL") || info.starts_with("WEB_AUTH"));
        let severity = if fatal { Severity::Error } else { Severity::Info };
        self.log(severity, &if info.is_empty() { name.to_owned() } else { format!("{name}: {info}") });
        if unsupported_login {
            self.fail("This server requires signing in with a browser, which is not supported yet").await;
        }
    }

    fn finished(&mut self, reason: Option<String>) {
        let Some(s) = self.session.take() else { return };
        self.last_error = s.error.or(if s.stopping.is_some() { None } else { reason });
        self.auth_failed = s.auth_failed;
        if let Some(e) = self.last_error.clone() {
            self.log(Severity::Error, &format!("Session ended: {e}"));
        }
        match self.net.teardown() {
            Ok(()) => self.log(Severity::Info, "Disconnected"),
            Err(e) => self.log(Severity::Error, &format!("Cannot restore all network settings, will retry: {e:#}")),
        }
    }

    fn status(&self) -> Status {
        let mut status = Status {
            protocol: PROTOCOL_VERSION,
            last_error: self.last_error.clone(),
            auth_failed: self.auth_failed,
            ..Status::default()
        };
        let Some(s) = &self.session else { return status };
        status.state = match (s.stopping, s.connected, &s.pause) {
            (Some(_), ..) => State::Disconnecting,
            (_, None, _) => State::Connecting,
            (.., Some(_)) => State::Paused,
            _ if s.up => State::Connected,
            _ => State::Reconnecting,
        };
        status.detail = s.detail.clone();
        status.profile_id = Some(s.profile.id.clone());
        status.profile_name = Some(s.profile.name.clone());
        status.connected_secs = s.connected.map(|c| c.elapsed().as_secs());
        status.pause_remaining_secs = s
            .pause
            .as_ref()
            .and_then(|p| p.until)
            .map(|until| until.saturating_sub(boot_clock()).as_millis().div_ceil(1000) as u64);
        status.session = s.tunnel.is_some().then(|| s.details.clone());
        status
    }

    /// Tell subscribers when something other than a running clock changed.
    fn publish(&mut self) {
        let status = self.status();
        let mut comparable = status.clone();
        comparable.connected_secs = None;
        comparable.pause_remaining_secs = status.pause_remaining_secs.map(|_| {
            // Changes when a new pause begins, not as it counts down.
            let until = self.session.as_ref().and_then(|s| s.pause.as_ref()?.until);
            until.unwrap_or_default().as_millis() as u64
        });
        if comparable != self.published {
            self.published = comparable;
            let _ = self.events.send(Event::Status(Box::new(status)));
        }
    }

    fn leak_check(&self) -> Result<LeakReport> {
        let convert = |e: Option<ovpn_core_net::Egress>| match e {
            None => Egress::Tunnel,
            Some(ovpn_core_net::Egress::Dev(dev)) => Egress::Direct(dev),
            Some(ovpn_core_net::Egress::Unreachable) => Egress::Unreachable,
        };
        let ipv4 = convert(self.net.egress(PROBE_V4)?);
        let ipv6 = convert(self.net.egress(PROBE_V6)?);
        let servers = self.net.dns_egress()?.into_iter();
        let dns: Vec<_> =
            servers.map(|(server, way)| DnsEgress { server: server.to_string(), egress: convert(way) }).collect();

        let mut problems = Vec::new();
        let full = self.session.as_ref().and_then(|s| s.tunnel.as_ref()).is_some_and(|t| t.full_ipv4);
        if self.net.is_active() && full {
            if let Egress::Direct(dev) = &ipv4 {
                problems.push(format!("IPv4 traffic leaves through {dev} instead of the tunnel"));
            }
            if let Egress::Direct(dev) = &ipv6 {
                problems.push(format!("IPv6 traffic leaves through {dev} instead of the tunnel"));
            }
            for d in &dns {
                if let Egress::Direct(dev) = &d.egress {
                    problems.push(format!("DNS queries to {} leave through {dev} instead of the tunnel", d.server));
                }
            }
        } else if !self.net.is_active() {
            if ipv4 == Egress::Tunnel || ipv6 == Egress::Tunnel {
                problems.push("traffic still enters the tunnel although the VPN is paused or off".into());
            }
            if self.net.needs_recovery() && self.session.is_none() {
                problems.push("some network settings have not been restored yet".into());
            }
        }
        Ok(LeakReport { ipv4, ipv6, dns, problems })
    }
}

fn describe(details: &mut SessionDetails, config: &TunnelConfig) {
    let address = |v6: bool| config.addresses.iter().find(|a| a.addr().is_ipv6() == v6).map(ToString::to_string);
    let mut routes: Vec<String> = config.routes.iter().map(ToString::to_string).collect();
    if config.full_ipv6 {
        routes.insert(0, "::/0".into());
    }
    if config.full_ipv4 {
        routes.insert(0, "0.0.0.0/0".into());
    }
    *details = SessionDetails {
        interface: config.dev.clone(),
        ipv4: address(false),
        ipv6: address(true),
        gateway: config.gateways.first().map(ToString::to_string),
        dns: config.dns.servers.iter().map(ToString::to_string).collect(),
        search_domains: config.dns.search.iter().chain(&config.dns.split_domains).cloned().collect(),
        mtu: config.mtu,
        full_tunnel: config.full_ipv4,
        ipv6_mode: match config {
            c if c.full_ipv6 => Ipv6Mode::Tunneled,
            c if c.blocks_ipv6() => Ipv6Mode::Blocked,
            _ => Ipv6Mode::Untouched,
        },
        routes,
        ..std::mem::take(details)
    };
}
