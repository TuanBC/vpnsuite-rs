//! The daemon's state machine.
//!
//! One task owns the session, the network manager and the logs. Commands and
//! engine events arrive on one channel, so nothing here needs a lock and no two
//! network changes can overlap.

use crate::logs::{Logs, classify};
use crate::platform::boot_clock;
use crate::question::{ANSWER_TIME, Question};
use crate::store::{Profile, Store};
use crate::telemetry::{self, Telemetry};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot};
use vpnsuite_backend::{BackendEvent, EventSink, Progress, TunnelSession};
use vpnsuite_backend_openvpn::{OpenVpn, Options as OpenVpnOptions};
use vpnsuite_backend_wireguard::{Options as WireGuardOptions, WireGuard};
use vpnsuite_core_net::{Backend, Helper, Intrusion, IpNet, NetManager, NetworkChange, TunnelConfig, is_local};
use vpnsuite_protocol::{
    Command, Credentials, DnsEgress, Egress, Event, Ipv6Mode, LeakReport, MAX_LOG_DETAIL_SECS, MAX_PAUSE_SECS,
    PROTOCOL_VERSION, ProfileInfo, ProfileOptions, Reply, SessionDetails, Severity, State, Status, VERSION, printable,
    web_host,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a sign-in on a web page may take, unless the server says otherwise,
/// and at most.
const PENDING_TIME: Duration = Duration::from_secs(5 * 60);
const MAX_PENDING_TIME: Duration = Duration::from_secs(10 * 60);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const NETWORK_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const ROLLBACK_RETRY_INTERVAL: Duration = Duration::from_secs(5);
/// How long to wait before the first new attempt of a connect that is to be
/// retried; each further wait is twice as long, up to the longest.
const FIRST_RETRY: Duration = Duration::from_secs(2);
const LONGEST_RETRY: Duration = Duration::from_secs(60);
/// After waking, what the network needs before a new attempt is worth it.
const WAKE_SETTLE: Duration = Duration::from_secs(3);
/// What may wait to be processed, so that an engine gone wild cannot fill the
/// memory: log lines and other events separately, so that a flood of lines does
/// not push out the events a connection needs.
const MAX_WAITING_LOGS: usize = 5000;
const MAX_WAITING_EVENTS: usize = 1000;
const MAX_WAITING_BYTES: usize = 4 * 1024 * 1024;
/// After the system tells of a change, wait this long for the rest of it, such
/// as the new routes of an address, and never look more often than this.
const CHANGE_SETTLE: Duration = Duration::from_millis(200);
const CHANGE_GAP: Duration = Duration::from_millis(500);
const LOG_FLUSH_DELAY: Duration = Duration::from_millis(100);

/// Public resolvers, used only to ask the kernel which way it would route.
const PROBE_V4: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
const PROBE_V6: IpAddr = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

pub enum Msg {
    Command {
        command: Command,
        reply: oneshot::Sender<Reply>,
    },
    Backend {
        session: u64,
        event: BackendEvent,
    },
    /// The system says that the network changed.
    NetworkChanged,
    /// The computer woke from sleep.
    Woke,
    Shutdown,
}

struct Pause {
    /// In [`boot_clock`] time, so it also passes while the computer sleeps.
    until: Option<Duration>,
    dormant: bool,
}

struct Session {
    id: u64,
    profile: ProfileInfo,
    backend: Box<dyn TunnelSession>,
    /// When the connect timeout counts from; a sign-in moves it.
    started: Instant,
    /// When the attempt really began.
    begun: Instant,
    /// When the session first came up.
    connected: Option<Instant>,
    /// Whether the server connection is up right now.
    up: bool,
    detail: String,
    /// The sign-in page the server sent, and when to stop offering it.
    sign_in: Option<(String, Instant)>,
    pause: Option<Pause>,
    tunnel: Option<TunnelConfig>,
    details: SessionDetails,
    error: Option<String>,
    auth_failed: bool,
    stopping: Option<Instant>,
    /// The user wants it to end, so unprotected traffic is fine afterwards.
    wanted: bool,
    /// Started while traffic was blocked, so however it ends, traffic stays
    /// blocked unless the user asks otherwise.
    held: bool,
    /// The computer slept while this was paused: contact the server at resume.
    stale: bool,
    /// Signing in needed a person, so nobody may try again without one.
    asked_user: bool,
    /// Server addresses that the profile states itself.
    literals: Vec<IpAddr>,
    /// Routes past the tunnel that have been reported.
    intrusions: Vec<Intrusion>,
    next_network_check: Instant,
}

/// A connection to make once the current session has ended.
struct Next {
    profile: ProfileInfo,
    credentials: Credentials,
    retry: bool,
}

/// A connect that is to be tried again until it comes up.
struct Retry {
    profile: ProfileInfo,
    credentials: Credentials,
    wait: Duration,
    /// When to, while no session runs.
    due: Option<Instant>,
}

/// Helpers the backends start.
pub struct Programs {
    pub openvpn: OpenVpnOptions,
    pub wireguard: WireGuardOptions,
}

/// Starts sessions. Tests replace it.
pub trait Tunnels: Send {
    fn start(&self, profile: Profile, credentials: &Credentials, events: EventSink) -> Result<Box<dyn TunnelSession>>;
    /// What tells the programs that speak to the servers apart from others.
    fn helper(&self, profile: &Profile) -> Helper;
}

impl Tunnels for Programs {
    #[cfg(unix)]
    fn helper(&self, profile: &Profile) -> Helper {
        let uid = match profile {
            Profile::OpenVpn(_) => self.openvpn.uid,
            Profile::WireGuard(_) => self.wireguard.account.uid,
        };
        Helper { uid: Some(uid), program: None }
    }

    #[cfg(windows)]
    fn helper(&self, profile: &Profile) -> Helper {
        // WireGuard's packets are sent by its driver, not by a program.
        let program = matches!(profile, Profile::OpenVpn(_)).then(|| self.openvpn.program.clone());
        Helper { uid: None, program }
    }

    fn start(&self, profile: Profile, credentials: &Credentials, events: EventSink) -> Result<Box<dyn TunnelSession>> {
        Ok(match profile {
            Profile::OpenVpn(profile) => Box::new(OpenVpn::start(&self.openvpn, &profile, credentials, events)?),
            Profile::WireGuard(config) => Box::new(WireGuard::start(config, self.wireguard.clone(), events)?),
        })
    }
}

/// Count and size of what waits in the channel.
#[derive(Default)]
struct Queue {
    count: AtomicUsize,
    bytes: AtomicUsize,
}

impl Queue {
    /// Whether there is room. If so, `size` is taken.
    fn take(&self, size: usize, max_count: usize) -> bool {
        if self.count.load(Ordering::Relaxed) >= max_count
            || self.bytes.load(Ordering::Relaxed) + size > MAX_WAITING_BYTES
        {
            return false;
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(size, Ordering::Relaxed);
        true
    }

    fn release(&self, size: usize) {
        self.count.fetch_sub(1, Ordering::Relaxed);
        self.bytes.fetch_sub(size, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Waiting {
    logs: Queue,
    events: Queue,
}

impl Waiting {
    fn queue(&self, event: &BackendEvent) -> (&Queue, usize, usize) {
        match event {
            BackendEvent::Log(_) | BackendEvent::Note(..) => (&self.logs, size_of_event(event), MAX_WAITING_LOGS),
            _ => (&self.events, size_of_event(event), MAX_WAITING_EVENTS),
        }
    }

    /// The last event of a session is never refused.
    fn admit(&self, event: &BackendEvent) -> bool {
        let (queue, size, max) = self.queue(event);
        let exit = matches!(event, BackendEvent::Exit(_));
        exit || queue.take(size, max)
    }

    fn done(&self, event: &BackendEvent) {
        if !matches!(event, BackendEvent::Exit(_)) {
            let (queue, size, _) = self.queue(event);
            queue.release(size);
        }
    }
}

/// Roughly the memory an event holds, from what a server can make long.
fn size_of_event(event: &BackendEvent) -> usize {
    let held = match event {
        BackendEvent::Log(text) | BackendEvent::Note(_, text) => text.len(),
        BackendEvent::Fatal(failure) => failure.message.len(),
        BackendEvent::Challenge { question, cookie } => question.text.len() + cookie.as_ref().map_or(0, |c| c.0.len()),
        BackendEvent::Connected { endpoint, transport, servers } => {
            endpoint.len() + transport.len() + servers.len() * size_of::<IpAddr>()
        }
        BackendEvent::Tunnel { config, .. } | BackendEvent::BringUp { config, .. } => {
            (config.routes.len() + config.excluded.len()) * size_of::<IpNet>()
        }
        BackendEvent::Resolve { host, .. } => host.len(),
        BackendEvent::OpenUrl { url } => url.0.len(),
        _ => 0,
    };
    held + size_of::<BackendEvent>()
}

pub struct Controller<B: Backend> {
    net: NetManager<B>,
    store: Store,
    tunnels: Box<dyn Tunnels>,
    dev: String,
    tx: mpsc::UnboundedSender<Msg>,
    events: broadcast::Sender<Event>,
    session: Option<Session>,
    next: Option<Next>,
    retry: Option<Retry>,
    /// The profile of a session that ended by itself. Its traffic is refused.
    blocked: Option<ProfileInfo>,
    question: Option<Question>,
    /// Events from sessions that are waiting to be processed.
    waiting: Arc<Waiting>,
    sessions_started: u64,
    last_error: Option<String>,
    auth_failed: bool,
    logs: Logs,
    /// Until when details are logged, in [`boot_clock`] time.
    detail_until: Option<Duration>,
    log_flush: Option<Instant>,
    /// Set while a [`Msg::NetworkChanged`] is on its way or not yet acted on, so
    /// that there is only ever one.
    change_pending: Arc<AtomicBool>,
    /// When to look because of it, and when that was last done.
    change_due: Option<Instant>,
    change_seen: Option<Instant>,
    telemetry: Telemetry,
    published: Status,
    next_tick: Instant,
    shutting_down: bool,
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

impl<B: Backend> Controller<B> {
    pub fn new(
        net: NetManager<B>,
        store: Store,
        tunnels: Box<dyn Tunnels>,
        dev: String,
        tx: mpsc::UnboundedSender<Msg>,
        events: broadcast::Sender<Event>,
    ) -> Self {
        Self {
            net,
            store,
            tunnels,
            dev,
            tx,
            events,
            session: None,
            next: None,
            retry: None,
            blocked: None,
            question: None,
            waiting: Arc::default(),
            sessions_started: 0,
            last_error: None,
            auth_failed: false,
            logs: Logs::default(),
            detail_until: None,
            log_flush: None,
            change_pending: Arc::default(),
            change_due: None,
            change_seen: None,
            telemetry: Telemetry::default(),
            published: Status::default(), // so that the first one is sent
            next_tick: Instant::now(),
            shutting_down: false,
        }
    }

    /// Details are only kept while the user asks for them.
    pub fn log(&mut self, severity: Severity, text: &str) {
        if severity == Severity::Debug && self.detail_until.is_none() {
            return;
        }
        self.logs.push(unix_ms(), severity, text);
        self.log_flush.get_or_insert_with(|| Instant::now() + LOG_FLUSH_DELAY);
    }

    /// Keep a copy of the log in `path`.
    pub fn persist_logs(&mut self, path: &std::path::Path) {
        if let Err(e) = self.logs.persist_to(path) {
            self.log(Severity::Warning, &format!("Cannot write a log file: {e}"));
        }
    }

    /// What to call, from any thread, when the network changes.
    pub fn network_changed(&self) -> impl Fn() + Send + Sync + 'static {
        let (tx, pending) = (self.tx.clone(), self.change_pending.clone());
        move || {
            if !pending.swap(true, Ordering::Relaxed) {
                let _ = tx.send(Msg::NetworkChanged);
            }
        }
    }

    /// What to call, from any thread, when the computer has woken from sleep.
    pub fn waker(&self) -> impl Fn() + Send + Sync + 'static {
        let tx = self.tx.clone();
        move || {
            let _ = tx.send(Msg::Woke);
        }
    }

    /// Connections rarely outlast sleep, and finding that out takes a while:
    /// contact the server again at once. Routes and the filter stay throughout.
    fn woke(&mut self) {
        self.log(Severity::Info, "The computer woke up");
        let now = Instant::now();
        if let Some(retry) = &mut self.retry
            && retry.due.is_some()
        {
            retry.wait = FIRST_RETRY;
            retry.due = Some(now + WAKE_SETTLE);
        }
        if let Some(s) = &mut self.session
            && s.stopping.is_none()
        {
            match (s.connected, &s.pause) {
                // Still signing in: its time to do so starts over.
                (None, _) => s.started = s.started.max(now),
                // A pause never causes a sign-in: that waits for its end.
                (Some(_), Some(_)) => s.stale = true,
                (Some(_), None) => s.backend.reconnect(),
            }
            s.next_network_check = now;
        }
        self.next_tick = now;
        if self.holding() {
            self.check_blocked();
        }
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
            if let Some(due) = self.retry.as_ref().and_then(|r| r.due) {
                wake = wake.min(due);
            }
            if let Some(flush) = self.log_flush {
                wake = wake.min(flush);
            }
            if let Some(due) = self.change_due {
                wake = wake.min(due);
            }
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(Msg::Command { command, reply }) => {
                        let answer = self.command(command).unwrap_or_else(|e| Reply::Error(format!("{e:#}")));
                        self.publish();
                        let _ = reply.send(answer);
                    }
                    Some(Msg::Backend { session, event }) => self.receive(session, event),
                    Some(Msg::NetworkChanged) => self.note_network_change(),
                    Some(Msg::Woke) => self.woke(),
                    Some(Msg::Shutdown) | None => {
                        self.shutting_down = true;
                        if let Err(e) = self.disconnect() {
                            self.log(Severity::Error, &format!("{e:#}"));
                        }
                    }
                },
                () = tokio::time::sleep_until(wake.into()) => {}
            }
            self.tick();
            self.publish();
            if self.shutting_down && self.session.is_none() {
                return;
            }
        }
    }

    fn tick(&mut self) {
        let now = Instant::now();
        if self.detail_until.is_some_and(|until| boot_clock() >= until) {
            self.detail_until = None;
            self.log(Severity::Info, "Detailed logging is over");
        }
        if self.log_flush.is_some_and(|at| at <= now) {
            self.log_flush = None;
            if self.logs.has_unsent() {
                let _ = self.events.send(Event::Logs(self.logs.take_unsent()));
                if self.logs.has_unsent() {
                    self.log_flush = Some(now); // the rest did not fit
                }
            }
        }
        if self.change_due.is_some_and(|due| due <= now) {
            self.follow_network_change(now);
        }
        if self.retry.as_ref().and_then(|r| r.due).is_some_and(|due| due <= now) {
            self.try_again();
        }
        if self.next_tick > now {
            return;
        }
        let Some(s) = &mut self.session else {
            self.next_tick = now + ROLLBACK_RETRY_INTERVAL;
            if self.blocked.is_some() {
                self.check_blocked();
            } else if self.net.needs_recovery() {
                match self.net.recover() {
                    Ok(_) => self.log(Severity::Info, "Network settings restored"),
                    Err(e) => self.log(Severity::Error, &format!("Cannot restore network settings: {e:#}")),
                }
            }
            return;
        };
        self.next_tick = now + telemetry::INTERVAL;
        s.sign_in.take_if(|(_, until)| *until <= now);

        if s.stopping.is_some_and(|since| now - since > STOP_TIMEOUT) {
            s.backend.kill();
            return;
        }
        let too_long = !s.profile.options.keep_trying && now.saturating_duration_since(s.started) > CONNECT_TIMEOUT;
        if s.connected.is_none() && s.stopping.is_none() && too_long {
            s.error.get_or_insert_with(|| "The server did not respond in time".into());
            self.stop();
            return;
        }
        if s.connected.is_some() {
            let sample = self.telemetry.sample(now, unix_ms());
            let _ = self.events.send(Event::Telemetry(sample));
        }
        let expired = s.pause.as_ref().and_then(|p| p.until).is_some_and(|until| boot_clock() >= until);
        if expired && s.stopping.is_none() {
            self.log(Severity::Info, "Pause is over");
            let _ = self.resume(); // it says why, and blocks if it cannot
        }
        self.check_network(now);
    }

    fn note_network_change(&mut self) {
        let soon = Instant::now() + CHANGE_SETTLE;
        self.change_due = Some(self.change_seen.map_or(soon, |seen| soon.max(seen + CHANGE_GAP)));
    }

    /// Look now instead of at the next regular time, which stays as the fallback
    /// for what the system does not tell.
    fn follow_network_change(&mut self, now: Instant) {
        self.change_due = None;
        self.change_seen = Some(now);
        // From here on a further change is news again.
        self.change_pending.store(false, Ordering::Relaxed);
        self.log(Severity::Debug, "The system reports a network change");
        match &mut self.session {
            Some(s) => {
                s.next_network_check = now;
                self.check_network(now);
            }
            None if self.blocked.is_some() => self.check_blocked(),
            None => {}
        }
    }

    fn check_network(&mut self, now: Instant) {
        if self.session.is_some() && self.holding() {
            self.check_blocked();
        }
        let Some(s) = &mut self.session else { return };
        if s.connected.is_none() || s.stopping.is_some() || s.next_network_check > now {
            return;
        }
        s.next_network_check = now + NETWORK_CHECK_INTERVAL;
        match self.net.check_network() {
            Ok(NetworkChange::None) => {}
            Ok(NetworkChange::Moved) => {
                s.backend.reconnect();
                self.log(Severity::Info, "Network changed, reconnecting");
            }
            Err(e) => self.log(Severity::Warning, &format!("Network check failed: {e:#}")),
        }
        self.check_intrusions();
    }

    /// Say once, in the log and the status, what tries to get past the tunnel.
    fn check_intrusions(&mut self) {
        let Ok(found) = self.net.intrusions() else { return };
        let Some(s) = &mut self.session else { return };
        if found == s.intrusions {
            return;
        }
        let new: Vec<String> = found.iter().filter(|i| !s.intrusions.contains(i)).map(intrusion).collect();
        s.details
            .warnings
            .retain(|w| w == NO_NAME_SERVER || w == ALL_LOOKUPS || w == LOCAL_LOOKUPS || w.starts_with(ROUTING));
        s.details.warnings.extend(found.iter().map(intrusion));
        s.intrusions = found;
        for message in new {
            self.log(Severity::Warning, &message);
        }
    }

    fn command(&mut self, command: Command) -> Result<Reply> {
        if let Some(name) = command_name(&command) {
            self.log(Severity::Debug, &format!("Command: {name}"));
        }
        Ok(match command {
            Command::Status | Command::Subscribe => Reply::Status(Box::new(self.status())),
            Command::ListProfiles => Reply::Profiles(self.store.list()),
            Command::ImportProfile { name, config } => {
                let (profile, warnings) = self.store.import(&name, &config)?;
                self.log(Severity::Info, &format!("Imported profile \"{}\"", profile.name));
                self.profiles_changed();
                Reply::Imported { profile: Box::new(profile), warnings }
            }
            Command::ReplaceProfile { profile_id, config } => {
                if self.session.as_ref().is_some_and(|s| s.profile.id == profile_id)
                    || self.next.as_ref().is_some_and(|n| n.profile.id == profile_id)
                {
                    bail!("this profile is in use; disconnect first");
                }
                let (profile, warnings) = self.store.replace(&profile_id, &config)?;
                self.log(Severity::Info, &format!("Replaced the file of profile \"{}\"", profile.name));
                // Both were about the configuration that is gone.
                self.retry.take_if(|r| r.profile.id == profile_id);
                self.question.take_if(|q| q.profile_id() == profile_id);
                self.profiles_changed();
                Reply::Imported { profile: Box::new(profile), warnings }
            }
            Command::RemoveProfile { profile_id } => {
                if self.session.as_ref().is_some_and(|s| s.profile.id == profile_id) {
                    bail!("this profile is in use; disconnect first");
                }
                if self.next.as_ref().is_some_and(|n| n.profile.id == profile_id) {
                    bail!("this profile is about to be connected; disconnect first");
                }
                self.store.remove(&profile_id)?;
                self.retry.take_if(|r| r.profile.id == profile_id);
                self.question.take_if(|q| q.profile_id() == profile_id);
                self.profiles_changed();
                Reply::Ok
            }
            Command::SetProfileOptions { profile_id, options } => {
                self.store.set_options(&profile_id, options)?;
                if let Some(info) = self.store.info(&profile_id) {
                    self.log(Severity::Info, &format!("Changed the settings of \"{}\"", info.name));
                }
                self.profiles_changed();
                Reply::Ok
            }
            Command::RenameProfile { profile_id, name } => {
                self.store.rename(&profile_id, &name)?;
                if let Some(s) = self.session.as_mut().filter(|s| s.profile.id == profile_id)
                    && let Some(info) = self.store.info(&profile_id)
                {
                    s.profile.name.clone_from(&info.name);
                }
                self.profiles_changed();
                Reply::Ok
            }
            Command::Connect { profile_id, credentials, retry } => {
                self.connect(&profile_id, credentials, retry)?;
                Reply::Ok
            }
            Command::Disconnect => {
                self.disconnect()?;
                Reply::Ok
            }
            Command::Cancel => {
                self.cancel()?;
                Reply::Ok
            }
            Command::Respond { response } => {
                let Some(s) = self.session.as_mut().filter(|s| s.stopping.is_none()) else { bail!("not connecting") };
                if self.question.take_if(|q| q.is_live()).is_none() {
                    bail!("the server is not asking anything");
                }
                s.backend.respond(&response);
                s.started = Instant::now();
                Reply::Ok
            }
            Command::Pause { duration_secs, dormant } => {
                self.pause(duration_secs, dormant)?;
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
            Command::SetLogDetail { duration_secs } => {
                self.set_log_detail(duration_secs)?;
                Reply::Ok
            }
        })
    }

    fn set_log_detail(&mut self, duration_secs: u64) -> Result<()> {
        if duration_secs > MAX_LOG_DETAIL_SECS {
            bail!("detailed logging lasts at most {} hours", MAX_LOG_DETAIL_SECS / 3600);
        }
        let was_on = self.detail_until.is_some();
        self.detail_until = (duration_secs > 0).then(|| boot_clock() + Duration::from_secs(duration_secs));
        match self.detail_until {
            Some(_) => self.log(Severity::Info, &format!("Detailed logging is on for {duration_secs} s")),
            None if was_on => self.log(Severity::Info, "Detailed logging is off"),
            None => {}
        }
        Ok(())
    }

    fn profiles_changed(&self) {
        let _ = self.events.send(Event::Profiles(self.store.list()));
    }

    fn connect(&mut self, profile_id: &str, credentials: Credentials, retry: bool) -> Result<()> {
        // Else a switch would start a session while the last one is waited for.
        if self.shutting_down {
            bail!("the service is stopping");
        }
        // Before anything else: settings that no longer suit must change nothing.
        let (info, profile) = self.prepare(profile_id, &credentials)?;
        if self.session.is_some() {
            return self.switch(Next { profile: info, credentials, retry });
        }
        self.start_and_retry(info, profile, credentials, retry)
    }

    /// Start what was asked for, which ends what was being retried.
    fn start_and_retry(
        &mut self,
        info: ProfileInfo,
        profile: Profile,
        credentials: Credentials,
        retry: bool,
    ) -> Result<()> {
        // A one-time code is good once.
        let again = retry && credentials.response.is_none() && info.static_challenge.is_none();
        let again = again.then(|| Retry {
            profile: info.clone(),
            credentials: credentials.clone(),
            wait: FIRST_RETRY,
            due: None,
        });
        if retry && again.is_none() {
            self.log(Severity::Info, "A sign-in with a one-time code is not tried again by itself");
        }
        self.start(info, profile, credentials)?;
        self.retry = again;
        Ok(())
    }

    /// The next attempt of a connect that is retried.
    fn try_again(&mut self) {
        let Some(mut retry) = self.retry.take() else { return };
        if let Err(e) = self.same_proxy(&retry.profile) {
            let message = format!("Cannot connect to \"{}\": {e:#}", retry.profile.name);
            self.log(Severity::Error, &message);
            self.last_error = Some(message);
            return;
        }
        let error = self.last_error.take();
        let loaded = self.prepare(&retry.profile.id, &retry.credentials);
        let credentials = retry.credentials.clone();
        match loaded.and_then(|(info, profile)| self.start(info, profile, credentials)) {
            Ok(()) => {
                retry.due = None;
                // Still the news until this attempt says otherwise.
                self.last_error = error;
            }
            Err(e) => {
                let message = format!("Cannot connect to \"{}\": {e:#}", retry.profile.name);
                self.log(Severity::Error, &message);
                self.last_error = Some(message);
                if self.store.info(&retry.profile.id).is_none() {
                    return;
                }
                self.wait_for(&mut retry);
            }
        }
        self.retry = Some(retry);
    }

    fn wait_for(&mut self, retry: &mut Retry) {
        self.log(Severity::Info, &format!("Trying again in {} s", retry.wait.as_secs()));
        retry.due = Some(Instant::now() + retry.wait);
        retry.wait = (retry.wait * 2).min(LONGEST_RETRY);
    }

    /// The profile as it would be connected, or why it cannot be.
    fn prepare(&self, profile_id: &str, credentials: &Credentials) -> Result<(ProfileInfo, Profile)> {
        let (info, mut profile) = self.store.load(profile_id)?;
        if let Profile::OpenVpn(openvpn) = &mut profile {
            openvpn.apply(&info.options)?;
        }
        if info.needs_credentials && credentials.username.is_empty() {
            bail!("this profile needs a username and password");
        }
        if info.sign_in_proxy.is_some() && credentials.proxy_username.is_empty() {
            bail!("this profile needs a username and password for its HTTP proxy");
        }
        if info.static_challenge.is_some() && credentials.response.is_none() {
            bail!("this profile needs a one-time code");
        }
        Ok((info, profile))
    }

    /// A password that is kept for a later attempt was given for the proxy
    /// that `asked` named, and is not for another one. (A replaced file, which
    /// changes the servers, ends such attempts by itself.)
    fn same_proxy(&self, asked: &ProfileInfo) -> Result<()> {
        let now = self.store.info(&asked.id).and_then(|info| info.sign_in_proxy.as_ref());
        if now.is_some() && now != asked.sign_in_proxy.as_ref() {
            bail!("the HTTP proxy has changed; sign in again");
        }
        Ok(())
    }

    /// End the session and then connect `next`. Whatever was protected stays
    /// so: traffic is held from here on, and if the new connection does not
    /// come up, the state is Blocked.
    fn switch(&mut self, next: Next) -> Result<()> {
        let Some(s) = &mut self.session else { return Ok(()) };
        if s.profile.id == next.profile.id && s.stopping.is_none() {
            bail!("a session of this profile is already active; disconnect first");
        }
        // One that the user is ending already ends as they asked.
        // The tunnel can carry traffic before the session says it is connected.
        let hold = !s.wanted && (s.connected.is_some() || s.held || self.net.is_protecting());
        let mut blocked = Ok(());
        if hold {
            s.held = true;
            // A pause ends here, and with it direct access, before the old
            // session does.
            if s.pause.take().is_some() {
                blocked = match &s.tunnel {
                    Some(tunnel) => self.net.block(tunnel).map(drop),
                    None => self.net.block_all(),
                };
            }
        }
        self.retry = None;
        let Some(s) = &mut self.session else { return Ok(()) };
        s.detail = format!("Switching to \"{}\"", next.profile.name);
        if let Err(e) = blocked {
            self.log(Severity::Error, &format!("Traffic is blocked, with errors: {e:#}"));
        }
        self.log(Severity::Info, &format!("Switching to \"{}\"", next.profile.name));
        self.question.take_if(|q| q.is_live());
        self.next = Some(next);
        self.stop();
        Ok(())
    }

    /// The connection that waited for the previous session to end.
    fn connect_next(&mut self, next: Next) {
        let Next { profile, credentials, retry } = next;
        let loaded = self.same_proxy(&profile).and_then(|()| self.prepare(&profile.id, &credentials));
        let started = loaded.and_then(|(info, loaded)| self.start_and_retry(info, loaded, credentials, retry));
        if let Err(e) = started {
            let message = format!("Cannot connect to \"{}\": {e:#}", profile.name);
            self.log(Severity::Error, &message);
            self.last_error = Some(message);
            // "Connect again" then means what was asked for last.
            if self.blocked.is_some() {
                self.blocked = Some(profile);
            }
        }
    }

    fn start(&mut self, info: ProfileInfo, mut profile: Profile, mut credentials: Credentials) -> Result<()> {
        let profile_id = &info.id;
        if let Some(question) = self.question.take() {
            question.answer_with(profile_id, &mut credentials);
        }
        // Only Pause and Disconnect open direct access, so a new attempt from
        // Blocked keeps traffic held until its tunnel carries it.
        let held = self.blocked.take();
        let ready = match held {
            Some(_) => self.net.release_previous(),
            None => self.net.recover().map(drop),
        };
        if let Err(e) = ready {
            self.blocked = held;
            return Err(e.context("cannot clean up after the previous session"));
        }

        self.last_error = None;
        self.auth_failed = false;
        self.telemetry = Telemetry::default();
        self.sessions_started += 1;
        let id = self.sessions_started;
        self.log(Severity::Info, &format!("Connecting to \"{}\" ({})", info.name, info.server));

        let tx = self.tx.clone();
        let waiting = self.waiting.clone();
        let events: EventSink = Arc::new(move |event| {
            // Else a flood. The log keeps only so much anyway, and an engine
            // that waits for an answer to a dropped event gives up by itself.
            if waiting.admit(&event) {
                let _ = tx.send(Msg::Backend { session: id, event });
            }
        });
        let servers = servers(&profile);
        if held.is_some()
            && let Profile::OpenVpn(openvpn) = &mut profile
        {
            // The engine asks the system, whose lookups lead nowhere now.
            openvpn.use_addresses(&self.look_up(&servers));
        }
        let ports = servers.iter().map(|(_, port, tcp)| (*port, *tcp)).collect();
        let before = self.net.access();
        self.net.set_server_access(self.tunnels.helper(&profile), ports);
        // Held traffic: the new tunnel may open the local network, not the
        // attempt to set one up. Until then the stricter setting holds.
        let local = !info.options.block_local_network && (held.is_none() || before.allows_local());
        self.net.set_local_access(local);
        let literals = servers.iter().filter_map(|(host, ..)| host.parse().ok()).collect();
        let backend = match self.tunnels.start(profile, &credentials, events) {
            Ok(backend) => backend,
            Err(e) => {
                self.net.restore_access(before);
                self.blocked = held;
                return Err(e);
            }
        };
        if held.is_some() {
            self.log(Severity::Info, "Traffic stays blocked until the new connection is up");
        }
        let now = Instant::now();
        self.next_tick = now;
        self.session = Some(Session {
            id,
            profile: info,
            backend,
            started: now,
            begun: now,
            connected: None,
            up: false,
            detail: "Starting".into(),
            sign_in: None,
            pause: None,
            tunnel: None,
            details: SessionDetails { interface: self.dev.clone(), ..Default::default() },
            error: None,
            auth_failed: false,
            stopping: None,
            wanted: false,
            asked_user: false,
            stale: false,
            held: held.is_some(),
            literals,
            intrusions: Vec::new(),
            next_network_check: now,
        });
        Ok(())
    }

    /// End the session, or the blocking after it, and allow normal traffic.
    /// Look up the names among `servers` while traffic is held.
    fn look_up(&mut self, servers: &[(String, u16, bool)]) -> HashMap<String, Vec<IpAddr>> {
        /// A lookup stops every other work for up to a few seconds.
        const MOST: usize = 4;
        let names = servers.iter().map(|(host, ..)| host).filter(|host| host.parse::<IpAddr>().is_err());
        let names: BTreeSet<String> = names.cloned().collect();
        let mut found = HashMap::new();
        for name in names.into_iter().take(MOST) {
            match self.net.lookup(&name) {
                Ok(addresses) => {
                    found.insert(name, addresses);
                }
                Err(e) => self.log(
                    Severity::Warning,
                    &printable(&format!("{e:#}. If this does not connect, disconnect and connect again")),
                ),
            }
        }
        found
    }

    fn disconnect(&mut self) -> Result<()> {
        self.question = None;
        self.next = None;
        let waiting = self.retry.take().is_some_and(|r| r.due.is_some());
        if let Some(s) = &mut self.session {
            s.wanted = true;
            self.stop();
        } else if self.blocked.take().is_some() {
            self.last_error = None;
            self.net.teardown().context("cannot restore all network settings, will retry")?;
            self.log(Severity::Info, "Disconnected");
        } else if waiting {
            self.stopped_trying();
        }
        Ok(())
    }

    /// End an attempt that has not come up. Only Pause and Disconnect open
    /// direct access, so one that holds traffic ends Blocked.
    fn cancel(&mut self) -> Result<()> {
        // Between two attempts there is no session, only the next one to give up.
        if self.session.is_none() && self.retry.take().is_some() {
            if self.blocked.is_none() {
                self.stopped_trying();
            }
            return Ok(());
        }
        let Some(s) = self.session.as_mut().filter(|s| s.connected.is_none() && s.stopping.is_none()) else {
            bail!("not connecting");
        };
        if !s.held {
            return self.disconnect(); // nothing was protected before it
        }
        s.error.get_or_insert_with(|| "The sign-in was cancelled".into());
        self.question = None;
        self.retry = None;
        self.stop();
        Ok(())
    }

    fn stopped_trying(&mut self) {
        self.last_error = None;
        self.log(Severity::Info, "Stopped trying to connect");
    }

    fn stop(&mut self) {
        let Some(s) = &mut self.session else { return };
        if s.stopping.is_none() {
            s.stopping = Some(Instant::now());
            s.backend.stop();
        }
    }

    fn fail(&mut self, message: &str) {
        self.log(Severity::Error, message);
        if let Some(s) = &mut self.session {
            s.error.get_or_insert_with(|| message.to_owned());
        }
        self.stop();
    }

    fn pause(&mut self, duration_secs: Option<u64>, dormant: bool) -> Result<()> {
        let Some(s) = self.session.as_mut().filter(|s| s.connected.is_some() && s.stopping.is_none()) else {
            bail!("the VPN is not connected");
        };
        if duration_secs.is_some_and(|d| d == 0 || d > MAX_PAUSE_SECS) {
            bail!("the pause must be between 1 second and {} hours", MAX_PAUSE_SECS / 3600);
        }
        if dormant && !s.backend.supports_dormant() {
            bail!("only WireGuard connections can stop all traffic while paused");
        }
        if let Err(e) = self.net.deactivate() {
            // Half paused is neither: put the tunnel back.
            if s.pause.is_none()
                && let Some(tunnel) = &s.tunnel
                && let Err(e) = self.net.reactivate(tunnel)
            {
                s.held = true;
                self.fail(&format!("Cannot restore the tunnel: {e:#}"));
            }
            return Err(e.context("cannot restore the normal network"));
        }
        if dormant != s.pause.as_ref().is_some_and(|p| p.dormant) {
            s.backend.set_dormant(dormant);
        }
        s.pause = Some(Pause { until: duration_secs.map(|d| boot_clock() + Duration::from_secs(d)), dormant });
        self.log(
            Severity::Info,
            &match duration_secs {
                Some(d) => format!("Paused for {d} s: traffic bypasses the VPN, the session stays up"),
                None => "Paused: traffic bypasses the VPN, the session stays up".into(),
            },
        );
        Ok(())
    }

    /// Protect traffic again. If that does not work, the session ends and
    /// traffic stays blocked.
    fn resume(&mut self) -> Result<()> {
        let Some(s) = &mut self.session else { return Ok(()) };
        let Some(pause) = s.pause.take() else { return Ok(()) };
        s.held = true; // whatever happens now
        if let Some(tunnel) = &s.tunnel
            && let Err(e) = self.net.reactivate(tunnel)
        {
            self.fail(&format!("Cannot resume, traffic is blocked: {e:#}"));
            return Err(e.context("cannot resume, traffic is blocked"));
        }
        if pause.dormant {
            s.backend.set_dormant(false);
        }
        if std::mem::take(&mut s.stale) {
            s.backend.reconnect();
        }
        // A tunnel that came up during the pause has set no name servers yet.
        let warn =
            takes_all_lookups(&self.net, s.tunnel.as_ref()) && !s.details.warnings.iter().any(|w| w == ALL_LOOKUPS);
        if warn {
            s.details.warnings.push(ALL_LOOKUPS.into());
            self.log(Severity::Warning, ALL_LOOKUPS);
        }
        self.log(Severity::Info, "Resumed: traffic uses the VPN");
        Ok(())
    }

    fn receive(&mut self, session: u64, event: BackendEvent) {
        self.waiting.done(&event);
        // Else it is from a session that has already ended.
        if self.session.as_ref().is_some_and(|s| s.id == session) {
            self.backend_event(event);
        }
    }

    fn backend_event(&mut self, event: BackendEvent) {
        if self.detail_until.is_some()
            && let Some(detail) = detail(&event)
        {
            self.log(Severity::Debug, &detail);
        }
        let Some(s) = &mut self.session else { return };
        match event {
            BackendEvent::Log(text) => {
                self.log(classify(&text), &text);
            }
            BackendEvent::Note(severity, text) => self.log(severity, &text),
            BackendEvent::Process(process) => {
                if let Err(e) = self.net.set_engine(Some(process)) {
                    self.fail(&format!("{e:#}"));
                }
            }
            BackendEvent::Protect { id, ip } => {
                let result = self.net.protect(ip);
                s.backend.ack(id, result.is_ok());
                // Whoever answers name lookups chooses where the VPN connects to.
                let surprising = is_local(&ip.into()) && !s.literals.contains(&ip);
                if let Err(e) = result {
                    self.log(Severity::Warning, &format!("{e:#}"));
                } else if surprising {
                    self.log(
                        Severity::Warning,
                        &format!("The server's name leads to the private address {ip}: check that this is expected"),
                    );
                }
            }
            BackendEvent::Resolve { id, host } => {
                // While nothing is protected, the system can look it up.
                let answer = self.net.is_protecting().then(|| self.net.lookup(&host));
                let answer = answer.map(|found| match found {
                    Ok(addresses) => addresses,
                    Err(e) => {
                        self.log(Severity::Warning, &printable(&format!("{e:#}")));
                        Vec::new()
                    }
                });
                if let Some(s) = &mut self.session {
                    s.backend.resolved(id, answer);
                }
            }
            BackendEvent::CreateInterface { id } => {
                let result = self.net.create_wireguard();
                s.backend.ack(id, result.is_ok());
                if let Err(e) = result {
                    self.log(Severity::Info, &format!("No WireGuard in this kernel: {e:#}"));
                }
            }
            BackendEvent::BringUp { id, mut config } => {
                if config.dev != self.dev {
                    let result = self.net.accept(&config);
                    self.answer(id, result);
                    return;
                }
                let result =
                    adjust(&mut config, &s.profile.options).and_then(|()| self.net.configure_interface(&config));
                self.answer(id, result);
            }
            BackendEvent::Tunnel { id, mut config } => {
                // Not even kept: nothing may ever act on another interface.
                if config.dev != self.dev {
                    let result = self.net.accept(&config);
                    self.answer(id, result);
                    return;
                }
                let routing = routing_warnings(&config, &s.profile.options);
                if let Err(e) = adjust(&mut config, &s.profile.options) {
                    self.answer(id, Err(e));
                    return;
                }
                // The tunnel is here: from now on, its profile's setting.
                let before = self.net.access();
                self.net.set_local_access(!s.profile.options.block_local_network);
                let result = match s.pause {
                    Some(_) => self.net.configure_interface(&config),
                    None => self.net.activate(&config),
                };
                if result.is_err() && s.held && !before.allows_local() {
                    self.net.restore_access(before);
                    // What was refused before the tunnel is refused again.
                    // If this fails, the end of the session tries again and says so.
                    if s.pause.is_none() {
                        let _ = self.net.hold();
                    }
                }
                let warned = !s.details.warnings.is_empty();
                // One that is too long is not shown either; it is kept, so
                // that a resume fails and blocks.
                let acceptable = self.net.accept(&config).is_ok();
                if acceptable {
                    describe(&mut s.details, &config);
                }
                s.intrusions.clear(); // to be reported for the new configuration
                s.tunnel = Some(*config);
                // During a pause the session is not ended here: a resume has to
                // find it, and block.
                if !acceptable
                    && s.pause.is_some()
                    && let Err(e) = result
                {
                    let message = format!("Cannot set up the tunnel: {e:#}");
                    s.error.get_or_insert_with(|| message.clone());
                    s.backend.ack(id, false);
                    self.log(Severity::Error, &message);
                    return;
                }
                let split = s.tunnel.as_ref().is_some_and(|t| !t.full_ipv4);
                let refused = s.profile.options.block_local_network && split;
                for warning in routing {
                    if !s.details.warnings.contains(&warning) {
                        s.details.warnings.push(warning);
                    }
                }
                if refused && !s.details.warnings.iter().any(|w| w == LOCAL_LOOKUPS) {
                    s.details.warnings.push(LOCAL_LOOKUPS.into());
                }
                if result.is_ok() && takes_all_lookups(&self.net, s.tunnel.as_ref()) {
                    s.details.warnings.push(ALL_LOOKUPS.into());
                }
                let warnings = if warned { Vec::new() } else { s.details.warnings.clone() };
                for warning in warnings {
                    self.log(Severity::Warning, &warning);
                }
                self.answer(id, result);
            }
            BackendEvent::Connected { endpoint, transport, servers } => {
                if let Err(e) = self.net.keep_protected(&servers) {
                    self.log(Severity::Warning, &format!("{e:#}"));
                }
                let Some(s) = &mut self.session else { return };
                s.up = true;
                s.sign_in = None;
                self.question = None;
                s.connected.get_or_insert_with(Instant::now);
                self.retry = None;
                self.last_error = None;
                s.detail.clear();
                s.details.endpoint = Some(printable(&endpoint));
                s.details.transport = Some(printable(&transport));
                self.log(Severity::Info, &format!("Connected to {}", printable(&endpoint)));
            }
            BackendEvent::Cipher { data, control } => {
                s.details.data_cipher = data.or(s.details.data_cipher.take());
                s.details.control_cipher = control.or(s.details.control_cipher.take());
            }
            BackendEvent::Progress(step) => {
                s.up = false;
                if step == Progress::Retrying {
                    s.sign_in = None;
                    self.question.take_if(|q| q.is_live());
                }
                s.detail = match step {
                    Progress::Resolving => "Looking up the server",
                    Progress::Contacting => "Contacting the server",
                    Progress::Securing => "Securing the connection",
                    Progress::Authenticating => "Authenticating",
                    Progress::SettingUp => "Setting up the tunnel",
                    Progress::Retrying => "Connection lost, retrying",
                }
                .into();
            }
            BackendEvent::Fatal(failure) => {
                s.auth_failed |= failure.credentials;
                self.fail(&failure.message);
            }
            BackendEvent::Challenge { question, cookie } => {
                s.asked_user = true;
                if cookie.is_none() {
                    s.started = Instant::now() + ANSWER_TIME;
                }
                self.question = Some(Question::new(&s.profile.id, question, cookie));
                self.log(Severity::Info, "The server asks for more to sign you in");
            }
            BackendEvent::OpenUrl { url } => self.browser_sign_in(url.0.clone()),
            BackendEvent::AuthPending { timeout_secs } => {
                s.asked_user = true;
                let wait = timeout_secs.map_or(PENDING_TIME, Duration::from_secs).min(MAX_PENDING_TIME);
                if s.connected.is_none() {
                    s.allow_sign_in(wait);
                    s.detail = "Waiting for the sign-in to be approved".into();
                }
            }
            BackendEvent::Stats(stats) => self.telemetry.update(stats),
            BackendEvent::Exit(reason) => self.finished(reason),
        }
    }

    /// Offer the server's sign-in page to the user. The daemon never opens it.
    fn browser_sign_in(&mut self, url: String) {
        let Some(s) = &mut self.session else { return };
        s.asked_user = true;
        let Some(host) = web_host(&url) else {
            self.fail("The server asks for a sign-in on a page whose address is not a plain web address");
            return;
        };
        // Held traffic cannot reach the page, and opening it up for that is the
        // user's decision.
        if !s.up && s.pause.is_none() && self.net.is_protecting() {
            self.fail(
                "The server asks for a sign-in with a browser, which cannot work while traffic is blocked. \
                 Disconnect, then connect again",
            );
            return;
        }
        let message = format!("The server asks you to sign in with your browser at {host}");
        let now = Instant::now();
        if s.connected.is_none() {
            s.allow_sign_in(PENDING_TIME);
        }
        s.sign_in = Some((url, now + PENDING_TIME.max(s.started.saturating_duration_since(now) + CONNECT_TIMEOUT)));
        self.log(Severity::Info, &message);
    }

    fn answer(&mut self, id: u64, result: Result<()>) {
        if let Some(s) = &mut self.session {
            s.backend.ack(id, result.is_ok());
        }
        if let Err(e) = result {
            self.fail(&format!("Cannot set up the tunnel: {e:#}"));
        }
    }

    fn finished(&mut self, reason: Option<String>) {
        let Some(s) = self.session.take() else { return };
        let next = self.next.take();
        self.question.take_if(|q| q.is_live() || s.wanted);
        let give_up = s.wanted || s.connected.is_some() || s.auth_failed || s.asked_user;
        self.retry.take_if(|_| give_up);
        self.last_error = s.error.or(if s.stopping.is_some() { None } else { reason });
        self.auth_failed = s.auth_failed;
        // One that ends unasked is news, also where the engine gives no reason.
        if !s.wanted && next.is_none() {
            self.last_error.get_or_insert_with(|| "The VPN connection ended".into());
        }
        // Not for held traffic: then nothing gets through, portal or not.
        let unreached = s.connected.is_none() && !s.wanted && !s.held && !s.auth_failed;
        if unreached
            && let Some(error) = &mut self.last_error
            && self.net.captive_portal()
        {
            *error = format!("{error}. {PORTAL}");
        }
        if let Some(e) = self.last_error.clone() {
            self.log(Severity::Error, &format!("Session ended: {e}"));
        }
        // Anyone on the way to the server can end a session, for example with a
        // wrong certificate. That must not turn protected traffic into open traffic.
        let keep_blocked = !s.wanted
            && match &s.pause {
                // The user opened traffic until further notice.
                Some(Pause { until: None, .. }) => false,
                // A timed pause ends in protection, which this session can no longer give.
                Some(_) => true,
                None => s.held || s.connected.is_some() && self.net.is_protecting(),
            };
        if keep_blocked {
            if s.pause.is_some() {
                self.log(Severity::Error, "The VPN ended during a timed pause: traffic is blocked from now on");
            }
            self.blocked = Some(s.profile);
            let blocked = match &s.tunnel {
                _ if self.net.is_protecting() => self.net.hold().map(|()| None),
                Some(tunnel) => self.net.block(tunnel),
                None => self.net.block_all().map(|()| None),
            };
            // The server's exception closes too; nothing needs it any more.
            let closed = self.net.keep_protected(&[]);
            match blocked.and_then(|instead| closed.map(|()| instead)) {
                Ok(instead) => {
                    if let Some(reason) = instead {
                        let reason = format!("All traffic is blocked, not only the VPN's networks: {reason:#}");
                        self.log(Severity::Warning, &printable(&reason));
                    }
                    self.log(Severity::Warning, "Traffic is blocked until you connect again or disconnect");
                }
                Err(e) => self.log(Severity::Error, &format!("Traffic is blocked, with errors: {e:#}")),
            }
        } else {
            match self.net.teardown() {
                Ok(()) => self.log(Severity::Info, "Disconnected"),
                Err(e) => {
                    self.log(Severity::Error, &format!("Cannot restore all network settings, will retry: {e:#}"));
                }
            }
        }
        if let Some(next) = next {
            self.connect_next(next);
        } else if let Some(mut retry) = self.retry.take() {
            self.wait_for(&mut retry);
            self.retry = Some(retry);
        }
    }

    fn status(&self) -> Status {
        let mut status = Status {
            protocol: PROTOCOL_VERSION,
            version: VERSION.into(),
            detailed_log_secs: self
                .detail_until
                .map(|until| until.saturating_sub(boot_clock()).as_millis().div_ceil(1000) as u64),
            last_error: self.last_error.as_deref().map(printable),
            auth_failed: self.auth_failed,
            held: self.holding(),
            // A question that ends the session is asked once it has ended.
            challenge: self
                .question
                .as_ref()
                .filter(|q| q.is_live() || self.session.is_none())
                .map(|q| q.challenge.clone()),
            ..Status::default()
        };
        let Some(s) = &self.session else {
            // A question that outlived its session says whom to connect again.
            let asked = self.question.as_ref().and_then(|q| self.store.info(q.profile_id()));
            if self.blocked.is_some() {
                status.state = State::Blocked;
            }
            let mut profile = self.blocked.as_ref().or(asked);
            if let Some(retry) = self.retry.as_ref().filter(|r| r.due.is_some()) {
                status.state = State::Connecting;
                status.detail = "Waiting to try again".into();
                profile = Some(&retry.profile);
            }
            if let Some(profile) = profile {
                status.profile_id = Some(profile.id.clone());
                status.profile_name = Some(profile.name.clone());
            }
            return status;
        };
        status.state = match (s.stopping, s.connected, &s.pause) {
            (Some(_), ..) => State::Disconnecting,
            (_, None, _) => State::Connecting,
            (.., Some(_)) => State::Paused,
            _ if s.up => State::Connected,
            _ => State::Reconnecting,
        };
        status.detail = s.detail.clone();
        status.sign_in_url = s.sign_in.as_ref().filter(|_| s.stopping.is_none()).map(|(url, _)| url.clone());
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
        comparable.detailed_log_secs =
            status.detailed_log_secs.map(|_| self.detail_until.unwrap_or_default().as_millis() as u64);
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

    /// Whether traffic is meant to be refused right now, with no tunnel to carry it.
    fn holding(&self) -> bool {
        self.blocked.is_some()
            || self.session.as_ref().is_some_and(|s| s.held && s.pause.is_none() && !self.net.is_active())
    }

    /// The refusing routes and the filter must outlast whatever else changes
    /// the network settings.
    fn check_blocked(&mut self) {
        // With no session, no server needs its way out. One that did not close
        // when the session ended is tried again.
        if self.session.is_none()
            && self.net.has_pins()
            && let Err(e) = self.net.keep_protected(&[])
        {
            self.log(Severity::Error, &format!("Cannot close the server's exception: {e:#}"));
        }
        if let Err(e) = self.net.check_blocked() {
            self.log(Severity::Error, &format!("Cannot keep traffic blocked: {e:#}"));
        }
    }

    fn leak_check(&self) -> Result<LeakReport> {
        let convert = |e: Option<vpnsuite_core_net::Egress>| match e {
            None => Egress::Tunnel,
            Some(vpnsuite_core_net::Egress::Dev(dev)) => Egress::Direct(dev),
            Some(vpnsuite_core_net::Egress::Unreachable) => Egress::Unreachable,
        };
        let ipv4 = convert(self.net.egress(PROBE_V4)?);
        let ipv6 = convert(self.net.egress(PROBE_V6)?);
        let servers = self.net.dns_egress()?.into_iter();
        let dns: Vec<_> =
            servers.map(|(server, way)| DnsEgress { server: server.to_string(), egress: convert(way) }).collect();

        let mut problems: Vec<String> = self.net.intrusions()?.iter().map(intrusion).collect();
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
                    let server = &d.server;
                    problems.push(format!(
                        "DNS queries to {server} would leave through {dev} instead of the tunnel; the firewall \
                         refuses them"
                    ));
                }
            }
        } else if self.holding() {
            if let Egress::Direct(dev) = &ipv4 {
                problems.push(format!("traffic should be blocked, but leaves through {dev}"));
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

impl Session {
    /// Give the attempt `wait` from now for a sign-in. The server asks for this
    /// as often as it likes, so it is counted from when the attempt began.
    fn allow_sign_in(&mut self, wait: Duration) {
        let asked = Instant::now() + wait.saturating_sub(CONNECT_TIMEOUT);
        self.started = self.started.max(asked.min(self.begun + (MAX_PENDING_TIME - CONNECT_TIMEOUT)));
    }
}

/// Give the tunnel the name servers, networks and MTU that the user chose for it.
fn adjust(config: &mut TunnelConfig, options: &ProfileOptions) -> Result<()> {
    if let Some(mtu) = options.mtu {
        config.mtu = Some(mtu.into());
    }
    for &server in &options.dns {
        let carried = |v6: bool| config.addresses.iter().any(|a| a.addr().is_ipv6() == v6);
        if !carried(server.is_ipv6()) {
            bail!("the chosen name server {server} cannot be reached: this VPN carries no such addresses");
        }
    }
    if !options.dns.is_empty() {
        config.dns.servers.clone_from(&options.dns);
    }

    let listed = |nets: &[IpNet], net: &IpNet| nets.iter().any(|n| n.contains(net));
    if !options.only_inside.is_empty() {
        // What the server routes or excludes does not count then.
        (config.full_ipv4, config.full_ipv6) = (false, false);
        config.routes.clone_from(&options.only_inside);
        config.excluded.clear();
    }
    if !options.outside_vpn.is_empty() {
        // A route of the server for a part of one would be more specific, and win.
        config.routes.retain(|net| !listed(&options.outside_vpn, net));
        config.excluded.extend_from_slice(&options.outside_vpn);
    }
    // Into the tunnel: the name servers that the user chose, and those of the
    // VPN where the user's networks would send them elsewhere. Also in a full
    // tunnel, where a local or excluded network with this address would
    // otherwise be more specific.
    for &server in &config.dns.servers {
        let host = IpNet::from(server);
        let moved = !options.only_inside.is_empty() || listed(&options.outside_vpn, &host);
        if options.dns.is_empty() && !moved {
            continue;
        }
        if !config.routes.contains(&host) {
            config.routes.push(host);
        }
        config.excluded.retain(|net| net.prefix_len() < host.prefix_len() || !net.contains(&server));
    }
    Ok(())
}

/// What the user should know about the networks they listed. `offered` is what
/// the VPN itself asked for, before [`adjust`].
fn routing_warnings(offered: &TunnelConfig, options: &ProfileOptions) -> Vec<String> {
    let list = |nets: &[IpNet]| shown(nets).join(", ");
    let mut warnings = Vec::new();
    if !options.outside_vpn.is_empty() {
        warnings.push(format!(
            "{ROUTING}: {} stay outside the VPN. Traffic there is not protected.",
            list(&options.outside_vpn)
        ));
    }
    if options.only_inside.is_empty() {
        return warnings;
    }
    warnings.push(format!(
        "{ROUTING}: only {} go through the VPN. Everything else goes outside it, not protected; the local network \
         stays direct unless you block it.",
        list(&options.only_inside)
    ));
    let unreachable: Vec<IpNet> = options
        .only_inside
        .iter()
        .filter(|net| {
            let v6 = net.addr().is_ipv6();
            let full = if v6 { offered.full_ipv6 } else { offered.full_ipv4 };
            let carried = offered.addresses.iter().any(|a| a.addr().is_ipv6() == v6);
            !carried || !full && !offered.routes.iter().any(|route| route.contains(*net))
        })
        .copied()
        .collect();
    if !unreachable.is_empty() {
        warnings.push(format!(
            "{ROUTING}: the VPN itself offers no way to {}, which may therefore not be reachable.",
            list(&unreachable)
        ));
    }
    warnings
}

/// Whether a split tunnel's name servers answer for the whole system.
fn takes_all_lookups<B: Backend>(net: &NetManager<B>, tunnel: Option<&TunnelConfig>) -> bool {
    tunnel.is_some_and(|t| !t.full_ipv4 && !t.dns.servers.is_empty()) && net.dns_cannot_split()
}

/// Enough to read, and small enough to send with every status.
fn shown(nets: &[IpNet]) -> Vec<String> {
    const MOST: usize = 64;
    let mut list: Vec<String> = nets.iter().take(MOST).map(ToString::to_string).collect();
    if nets.len() > MOST {
        list.push(format!("and {} more", nets.len() - MOST));
    }
    list
}

fn intrusion(found: &Intrusion) -> String {
    let Intrusion { net, dev, claimed } = found;
    let dev = printable(dev);
    // Public addresses are what most IPv6 networks use: nothing to suspect there.
    if *claimed && net.addr().is_ipv6() {
        format!(
            "The network on {dev} uses the public IPv6 addresses {net}, as many networks do. Only private addresses \
             count as local, so these are not reached directly while connected"
        )
    } else if *claimed {
        format!("The network on {dev} claims the public addresses {net} as its own; they are not treated as local")
    } else {
        format!("A route to {net} through {dev} goes past the tunnel; the firewall refuses that traffic")
    }
}

/// The servers of a profile as (host, port, TCP).
fn servers(profile: &Profile) -> Vec<(String, u16, bool)> {
    match profile {
        // Behind a proxy, this computer talks to the proxy only.
        Profile::OpenVpn(profile) if let Some((host, port)) = profile.proxy() => vec![(host, port, true)],
        Profile::OpenVpn(profile) => profile
            .remotes()
            .into_iter()
            .filter_map(|r| Some((r.host, r.port.parse().ok()?, r.proto.starts_with("tcp"))))
            .collect(),
        Profile::WireGuard(config) => {
            let endpoints = config.peers.iter().filter_map(|p| p.endpoint.as_ref());
            endpoints.map(|e| (e.host.clone(), e.port, false)).collect()
        }
    }
}

/// Split tunnel on a system whose resolver knows one set of name servers only.
const ALL_LOOKUPS: &str = "This system has no systemd-resolved, so all name lookups go to the VPN's name servers, \
    although only some traffic uses the VPN. Their owner can see which names you look up.";

/// The network wants a sign-in first; only a hint, as the system says so.
const PORTAL: &str = "This network seems to want a sign-in on a web page first: open any page in your browser, sign \
    in, then connect again";

/// A split tunnel that refuses the local network, where name servers often are.
const LOCAL_LOOKUPS: &str = "The local network is blocked, as this profile's settings ask. A name server on it \
    cannot be reached, so names that the VPN does not answer may not resolve.";

/// How the warnings about the networks that the user listed begin.
const ROUTING: &str = "By this profile's settings";

/// A full tunnel refuses name lookups outside itself, so it needs a server inside.
const NO_NAME_SERVER: &str = "The VPN sent no name server. Name servers on the local network are refused while \
    connected, so names may not resolve. To choose one, set Name servers in the profile's settings (or run \
    \"vpnctl options NAME --dns ADDRESS\"), then connect again.";

/// What a detailed log calls a command; `None` for those that clients repeat.
/// Never formatted from the command itself: even a part of that would first copy
/// all of it, private keys of an imported profile included, into memory that
/// nothing wipes.
fn command_name(command: &Command) -> Option<&'static str> {
    Some(match command {
        Command::Status
        | Command::Subscribe
        | Command::Logs { .. }
        | Command::ListProfiles
        | Command::TelemetryHistory => return None,
        Command::ImportProfile { .. } => "ImportProfile",
        Command::RemoveProfile { .. } => "RemoveProfile",
        Command::ReplaceProfile { .. } => "ReplaceProfile",
        Command::RenameProfile { .. } => "RenameProfile",
        Command::Connect { .. } => "Connect",
        Command::Disconnect => "Disconnect",
        Command::Cancel => "Cancel",
        Command::Respond { .. } => "Respond",
        Command::Pause { .. } => "Pause",
        Command::Resume => "Resume",
        Command::LeakCheck => "LeakCheck",
        Command::SetLogDetail { .. } => "SetLogDetail",
        Command::SetProfileOptions { .. } => "SetProfileOptions",
    })
}

/// What a backend's event adds to a detailed log, if anything. Never the words
/// of a question or anything of a sign-in.
fn detail(event: &BackendEvent) -> Option<String> {
    Some(match event {
        BackendEvent::Progress(step) => format!("Session step: {step:?}"),
        BackendEvent::Protect { ip, .. } => format!("Keeping {ip} outside the tunnel"),
        BackendEvent::Resolve { host, .. } => format!("Asked to look up {host}"),
        BackendEvent::CreateInterface { .. } => "Asked for a kernel WireGuard interface".into(),
        BackendEvent::BringUp { config, .. } => format!("Bringing up the interface: {config:?}"),
        BackendEvent::Tunnel { config, .. } => format!("Tunnel settings: {config:?}"),
        BackendEvent::Process(process) => format!("Started a helper: {process:?}"),
        BackendEvent::Connected { servers, .. } => format!("Servers in use: {servers:?}"),
        BackendEvent::Fatal(failure) => format!("Fatal: credentials can help: {}", failure.credentials),
        BackendEvent::Exit(reason) => format!("Session process ended: {reason:?}"),
        _ => return None,
    })
}

fn describe(details: &mut SessionDetails, config: &TunnelConfig) {
    let address = |v6: bool| config.addresses.iter().find(|a| a.addr().is_ipv6() == v6).map(ToString::to_string);
    let mut routes = shown(&config.routes);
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
        excluded: shown(&config.excluded),
        warnings: (config.full_ipv4 && config.dns.servers.is_empty())
            .then(|| NO_NAME_SERVER.into())
            .into_iter()
            .collect(),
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

#[cfg(test)]
#[path = "controller_tests.rs"]
mod tests;
