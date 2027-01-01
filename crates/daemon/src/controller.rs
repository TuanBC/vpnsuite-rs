//! The daemon's state machine.
//!
//! One task owns the session, the network manager and the logs. Commands and
//! engine events arrive on one channel, so nothing here needs a lock and no two
//! network changes can overlap.

mod commands;
mod connect;
mod ending;
mod events;
mod network;
mod pause;
mod queue;
mod settings;
mod status;
mod tunnels;

pub use tunnels::{Programs, Tunnels};

#[cfg(test)]
use network::intrusion;
use queue::Waiting;
#[cfg(test)]
use queue::{MAX_WAITING_BYTES, MAX_WAITING_EVENTS, MAX_WAITING_LOGS};
use settings::*;
#[cfg(test)]
use vpnsuite_core_net::Helper;

use crate::logs::{Logs, classify};
use crate::platform::boot_clock;
use crate::question::{ANSWER_TIME, Question};
use crate::store::{Profile, Store};
use crate::telemetry::{self, Telemetry};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot};
use vpnsuite_backend::{BackendEvent, EventSink, Progress, TunnelSession};
use vpnsuite_core_net::{Backend, Intrusion, IpNet, NetManager, NetworkChange, TunnelConfig, is_local};
use vpnsuite_protocol::{
    Command, Credentials, DnsEgress, Egress, Event, Ipv6Mode, LeakReport, MAX_LOG_DETAIL_SECS, MAX_PAUSE_SECS,
    PROTOCOL_VERSION, ProfileInfo, ProfileOptions, Reply, Security, SessionDetails, Severity, State, Status, VERSION,
    printable, sign_in_host,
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
/// After the system tells of a change, wait this long for the rest of it, such
/// as the new routes of an address, and never look more often than this.
const CHANGE_SETTLE: Duration = Duration::from_millis(200);
const CHANGE_GAP: Duration = Duration::from_millis(500);
const LOG_FLUSH_DELAY: Duration = Duration::from_millis(100);
/// Shown after a start that found traffic protected.
const RESTARTED: &str = "The VPN service was restarted while it protected your traffic, so it is blocked until you connect again or \
     disconnect";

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
    /// The name of the profile's servers, if they all have the same one: the
    /// addresses that it connects to are that name's.
    server_name: Option<String>,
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

    /// Deal with what an earlier run left behind, also before a reboot: hold
    /// traffic again if it was protected, else restore the network. Runs before
    /// serving clients.
    pub fn recover(&mut self) {
        if let Some((profile, restored)) = self.net.restore_protection() {
            let gone = || ProfileInfo { name: "unknown profile".into(), ..Default::default() };
            self.blocked = Some(self.store.info(&profile).cloned().unwrap_or_else(gone));
            self.last_error = Some(RESTARTED.into());
            self.log_notes();
            self.log(Severity::Warning, RESTARTED);
            if let Err(e) = restored {
                self.log(Severity::Error, &format!("Traffic is blocked, with errors: {e:#}"));
            }
            return;
        }
        let recovered = self.net.recover();
        self.log_notes();
        match recovered {
            Ok(false) => {}
            Ok(true) => self.log(Severity::Warning, "Recovered from an unclean exit: routes and DNS restored"),
            Err(e) => self.log(Severity::Error, &format!("Recovery incomplete, will retry: {e:#}")),
        }
    }

    fn log_notes(&mut self) {
        for note in self.net.take_notes() {
            self.log(Severity::Warning, &note);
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
                    Some(Msg::Shutdown) | None => self.shut_down(),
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
                self.log_notes();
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
}

#[cfg(test)]
#[path = "controller_tests.rs"]
mod tests;
