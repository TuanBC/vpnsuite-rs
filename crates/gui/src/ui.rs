//! What is on the screen: the state of the window and the tray icon.

use crate::keychain::Destination;
use crate::link::{self, Kind, ToLink, ToUi, moved_notice};
use crate::notify::{self, Action, Answer};
use crate::settings::{PAUSE_CHOICES, Settings};
use crate::{AppState, AppTray, AppWindow, DetailRow, LogRow, Phase, ProfileRow, TrayProfile};
use crate::{autostart, browser, format, graph};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Instant;
use vpnsuite_fetch::Downloaded;
use vpnsuite_protocol::options::{IpNet, parse_network};
use vpnsuite_protocol::redact::Redactor;
use vpnsuite_protocol::time::{iso8601, time_of_day};
use vpnsuite_protocol::{
    Challenge, Command, Credentials, Egress, Event, Ipv6Mode, LeakReport, LogLine, MAX_PAUSE_SECS, ProfileInfo,
    ProfileOptions, Sample, Secret, Security, State, Status, Transport, sign_in_host,
};

const MAX_LOGS: usize = 5000;
const MAX_SAMPLES: usize = 1200;

/// What the open sign-in dialog is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asking {
    /// Before connecting.
    SignIn,
    /// The server asked and ended the session: connect again with the answer.
    Again,
    /// The server waits for an answer.
    Waiting,
}

/// UI thread state. Slint models and handles must stay on this thread.
pub struct Ui {
    pub window: AppWindow,
    pub tray: Option<AppTray>,
    /// Whether the desktop shows tray icons right now.
    tray_host: bool,
    settings: Settings,
    /// `None` keeps the settings in memory only.
    settings_path: Option<PathBuf>,
    autostart: bool,
    watcher: notify::Watcher,
    /// What the watcher's times are measured from.
    epoch: Instant,
    /// The first answer of the service has been dealt with.
    launched: bool,
    link: link::Sender,
    status: Status,
    /// When `status` arrived, to run its clocks forward locally.
    status_at: Instant,
    /// The error the user has dismissed.
    dismissed: Option<String>,
    asking: Asking,
    /// What was downloaded from a link and is being looked at.
    fetched: Option<Box<Downloaded>>,
    /// Of the download that is wanted.
    fetch_number: u32,
    /// Where the sign-in that the dialog asks for would go.
    asked_to: Destination,
    profiles: Vec<ProfileInfo>,
    samples: VecDeque<Sample>,
    logs: VecDeque<LogLine>,
    log_rows: Rc<VecModel<LogRow>>,
    /// Lines that arrived while the view was frozen.
    held_back: Vec<LogLine>,
}

thread_local! {
    pub static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

/// Run `f` on the UI state. Must not be nested: `f` may not run the event loop.
pub fn with_ui<R>(f: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    UI.with(|ui| ui.try_borrow_mut().ok()?.as_mut().map(f))
}

fn act(f: impl FnOnce(&mut Ui)) {
    with_ui(f);
}

pub fn deliver(update: ToUi) {
    let _ = slint::invoke_from_event_loop(move || {
        with_ui(|ui| ui.update(update));
    });
}

fn row(p: &ProfileInfo) -> ProfileRow {
    ProfileRow {
        id: p.id.as_str().into(),
        name: p.name.as_str().into(),
        kind: p.kind.label().into(),
        proxy: p.sign_in_proxy.as_deref().unwrap_or_default().into(),
        public_key: p.public_key.as_deref().unwrap_or_default().into(),
        server: match &p.unreadable {
            Some(why) => format!("Cannot be used: {why}").into(),
            None => format!("{} · {}", p.server, p.transport).into(),
        },
        needs_credentials: p.needs_credentials,
        needs_passphrase: p.needs_key_passphrase,
        weakness: caution(p).into(),
    }
}

/// Why the profile protects less than usual, by itself or by its settings.
fn caution(p: &ProfileInfo) -> String {
    let routing = if !p.options.only_inside.is_empty() {
        Some("Only the networks listed in its settings use this VPN; the rest is not protected.")
    } else if !p.options.outside_vpn.is_empty() {
        Some("Some networks stay outside this VPN, unprotected, as its settings say.")
    } else {
        None
    };
    link::weak_security(p).into_iter().chain(routing.map(String::from)).collect::<Vec<_>>().join("\n")
}

fn log_row(l: &LogLine) -> LogRow {
    LogRow { time: time_of_day(l.unix_ms).into(), severity: l.severity as i32, message: l.message.as_str().into() }
}

impl Ui {
    pub fn new(window: AppWindow, link: link::Sender, settings: Settings, settings_path: Option<PathBuf>) -> Self {
        let log_rows = Rc::new(VecModel::default());
        window.global::<AppState>().set_logs(log_rows.clone().into());
        let mut ui = Self {
            window,
            tray: None,
            tray_host: false,
            autostart: settings_path.is_some() && autostart::is_enabled(),
            settings,
            settings_path,
            watcher: notify::Watcher::default(),
            epoch: Instant::now(),
            launched: false,
            link,
            status: Status::default(),
            status_at: Instant::now(),
            dismissed: None,
            asking: Asking::SignIn,
            fetched: None,
            fetch_number: 0,
            asked_to: Destination::default(),
            profiles: vec![],
            samples: VecDeque::new(),
            logs: VecDeque::new(),
            log_rows,
            held_back: vec![],
        };
        ui.apply_settings();
        ui
    }

    /// Show the saved preferences.
    fn apply_settings(&mut self) {
        let settings = &self.settings;
        let state = self.window.global::<AppState>();
        self.window.set_view(settings.view);
        state.set_window_secs(settings.graph_secs);
        state.set_log_level(settings.log_level);
        state.set_dormant(settings.dormant);
        state.set_remember(settings.remember);
        state.set_theme(settings.theme);
        state.set_pause_choice(settings.pause_choice);
        state.set_notifications(settings.notifications);
        state.set_close_to_tray(settings.close_to_tray);
        state.set_connect_on_launch(settings.connect_on_launch);
        state.set_start_at_login(self.autostart);
        state.set_autostart_available(autostart::available());
        self.show_pause_default();
    }

    fn show_pause_default(&self) {
        let secs = self.settings.pause_secs();
        let label = match secs {
            0 => "Pause".to_owned(),
            s => format!("Pause for {}", vpnsuite_protocol::time::human_duration(s as u64)),
        };
        self.state().set_pause_default(secs);
        self.state().set_pause_label(label.into());
    }

    /// Take over what the user changed, and keep it.
    fn keep_settings(&mut self) {
        let before = self.settings.clone();
        let window = self.window.clone_strong();
        let state = window.global::<AppState>();
        self.settings.view = window.get_view();
        self.settings.graph_secs = state.get_window_secs();
        self.settings.log_level = state.get_log_level();
        self.settings.dormant = state.get_dormant();
        self.settings.theme = state.get_theme();
        self.settings.pause_choice = state.get_pause_choice().clamp(0, PAUSE_CHOICES.len() as i32 - 1);
        self.settings.notifications = state.get_notifications();
        self.settings.close_to_tray = state.get_close_to_tray();
        self.settings.connect_on_launch = state.get_connect_on_launch();
        self.show_pause_default();
        let wanted = state.get_start_at_login();
        if wanted != self.autostart {
            match autostart::set(wanted) {
                Ok(()) => self.autostart = wanted,
                Err(e) => {
                    state.set_start_at_login(self.autostart);
                    self.message(Kind::Error, &format!("Cannot change what starts when you sign in: {e}"));
                }
            }
        }
        if self.settings != before {
            self.save_settings();
        }
    }

    fn save_settings(&mut self) {
        let Some(path) = &self.settings_path else { return };
        if let Err(e) = self.settings.save(path) {
            let message = format!("Cannot save the settings: {e}");
            self.message(Kind::Error, &message);
        }
    }

    /// Whether closing the window leaves the program in the tray. Without a
    /// tray it would be out of reach for good.
    pub fn stays_on_close(&self) -> bool {
        self.settings.close_to_tray && self.tray_host && self.tray.is_some()
    }

    fn message(&mut self, kind: Kind, text: &str) {
        // OpenSSL's words for a wrong passphrase help nobody; the log has them.
        let text = match kind {
            Kind::Error if text.to_lowercase().contains("bad decrypt") => "The private key passphrase is wrong.",
            _ => text,
        };
        let advice = advice(text).filter(|_| kind == Kind::Error);
        let text = match advice {
            Some(advice) => format!("{}. {advice}", text.trim_end_matches('.')),
            None => text.to_owned(),
        };
        self.state().set_error_kind(match kind {
            Kind::Error => 0,
            Kind::Warning => 1,
            Kind::Info => 2,
        });
        self.state().set_error(text.into());
        self.dismissed = None;
    }

    fn raise(&self) {
        let _ = self.window.show();
        self.window.window().set_minimized(false);
    }

    fn reconnect(&self) {
        if let Some(profile) = self.profiles.iter().find(|p| Some(&p.id) == self.status.profile_id.as_ref()) {
            self.request(ToLink::Connect(profile.clone(), false));
        }
    }

    fn connect(&self, id: &str) {
        if let Some(profile) = self.profiles.iter().find(|p| p.id == id) {
            self.request(ToLink::Connect(profile.clone(), false));
        }
    }

    /// Nobody may be watching, and the network may not be there yet.
    fn connect_on_launch(&self, id: &str) {
        if let Some(profile) = self.profiles.iter().find(|p| p.id == id) {
            self.request(ToLink::Connect(profile.clone(), true));
        }
    }

    fn pause(&mut self, secs: i32) {
        let state = self.state();
        let dormant = state.get_can_be_dormant() && state.get_dormant();
        self.send(pause_command(secs, dormant));
        self.keep_settings();
    }

    /// Make a timed pause `extra` seconds longer.
    fn extend_pause(&mut self, extra: i32) {
        let Some(left) = self.status.pause_remaining_secs else { return };
        let left = left.saturating_sub(self.status_at.elapsed().as_secs());
        let secs = (left + extra.max(0) as u64).min(MAX_PAUSE_SECS);
        self.pause(secs as i32);
    }

    fn pause_custom(&mut self, text: &str) {
        match format::pause_length(text) {
            Some(secs) => {
                self.state().set_custom_pause_error(SharedString::new());
                self.pause(secs as i32);
            }
            None => {
                let message = "Enter minutes, or hours such as 2h or 1h30, up to 24 hours.";
                self.state().set_custom_pause_error(message.into());
            }
        }
    }

    fn notify(&self, note: notify::Note) {
        let window = self.window.window();
        let seen = window.is_visible() && !window.is_minimized();
        if self.settings.notifications && !(note.only_unseen && seen) {
            self.request(ToLink::Notify(note));
        }
    }

    fn state(&self) -> AppState<'_> {
        self.window.global::<AppState>()
    }

    fn request(&self, request: ToLink) {
        let _ = self.link.send(request); // fails only while shutting down
    }

    fn send(&self, command: Command) {
        self.request(ToLink::Command(command));
    }

    pub fn update(&mut self, update: ToUi) {
        match update {
            ToUi::Snapshot { status, profiles, logs, telemetry } => {
                self.state().set_service_available(true);
                self.samples = telemetry.into();
                self.logs = logs.into();
                self.held_back.clear();
                self.rebuild_logs();
                self.set_profiles(profiles);
                self.window.set_service_version(status.version.as_str().into());
                let mismatch = status.mismatch();
                self.set_status(*status);
                if let Some(message) = mismatch {
                    self.message(Kind::Error, &message);
                }
                self.show_speed();
                // Blocked is how a restart finds what was protected. Only the
                // same profile then: another might protect less.
                if !std::mem::replace(&mut self.launched, true)
                    && self.settings.connect_on_launch
                    && let Some(id) = &self.settings.last_profile
                    && (self.status.state == State::Disconnected
                        || self.status.state == State::Blocked
                            && !self.status.auth_failed
                            && self.status.profile_id.as_ref() == Some(id))
                {
                    self.connect_on_launch(id);
                }
            }
            ToUi::Unavailable { title, message } => {
                self.state().set_editing(false);
                self.state().set_service_available(false);
                self.state().set_service_title(title.into());
                self.state().set_service_message(message.into());
                self.state().set_leak_running(false); // its answer will not come
                self.set_profiles(vec![]);
                self.set_status(Status::default());
            }
            ToUi::Event(Event::Status(status)) => self.set_status(*status),
            ToUi::Event(Event::Telemetry(sample)) => {
                self.samples.push_back(sample);
                if self.samples.len() > MAX_SAMPLES {
                    self.samples.pop_front();
                }
                if self.window.window().is_visible() {
                    self.show_speed();
                    self.show_details();
                }
            }
            ToUi::Event(Event::Logs(lines)) => {
                // Those that came with the snapshot may be sent again.
                let last = self.held_back.last().or(self.logs.back()).map_or(0, |l| l.seq);
                self.add_logs(lines.into_iter().filter(|l| l.seq > last).collect());
            }
            ToUi::Event(Event::Profiles(profiles)) => self.set_profiles(profiles),
            ToUi::Message(kind, message) => self.message(kind, &message),
            ToUi::Notice(message) => self.state().set_notice(message.into()),
            ToUi::AskCredentials { profile, known, question: Some(question), notice, .. } => {
                // With a password held back, it has to be asked for again.
                let asking = if notice.is_some() { Asking::SignIn } else { Asking::Again };
                self.ask(&profile, *known, notice.as_deref().unwrap_or_default(), asking, Some(question));
            }
            ToUi::AskCredentials { profile, known, question: None, saved, notice } => {
                let question = profile.static_challenge.clone();
                self.ask(&profile, *known, notice.as_deref().unwrap_or_default(), Asking::SignIn, question);
                // Connecting with the box clear removes what is remembered.
                if saved {
                    self.state().set_remember(true);
                }
            }
            ToUi::Open(files) => {
                self.raise();
                if !files.is_empty() {
                    self.request(ToLink::Import(files));
                }
            }
            ToUi::Leak(result) => {
                let state = self.state();
                state.set_leak_running(false);
                let (summary, report, bad) = match result {
                    Ok(report) => leak_text(&report, self.status.state),
                    Err(e) => (format!("The test did not run: {e}"), String::new(), true),
                };
                state.set_leak_summary(summary.into());
                state.set_leak_report(report.into());
                state.set_leak_bad(bad);
            }
            ToUi::Downloaded(number, result) => self.downloaded(number, result),
            ToUi::OptionsSaved(result) => {
                let state = self.state();
                state.set_option_saving(false);
                match result {
                    Ok(()) => state.set_editing(false),
                    Err(e) => state.set_option_error(e.into()),
                }
            }
            ToUi::TrayHost(found) => {
                self.tray_host = found;
                if found && self.tray.is_none() {
                    self.tray = tray();
                    self.show_tray();
                }
                self.state().set_tray_available(found && self.tray.is_some());
            }
            ToUi::Answered(Answer::Act(Action::ConnectAgain)) if self.status.state == State::Blocked => {
                self.reconnect();
            }
            ToUi::Answered(Answer::Act(Action::Resume)) if self.status.state == State::Paused => {
                self.send(Command::Resume);
            }
            ToUi::Answered(_) => self.raise(),
        }
    }

    /// Open the page for importing from a link, or close it. A download that
    /// is still running is then no longer wanted.
    fn show_link(&mut self, open: bool) {
        self.forget_download();
        let state = self.state();
        state.set_link_url(SharedString::new());
        state.set_linking(open);
    }

    fn forget_download(&mut self) {
        self.fetched = None;
        self.fetch_number = self.fetch_number.wrapping_add(1);
        let state = self.state();
        state.set_link_busy(false);
        state.set_link_found(SharedString::new());
        state.set_link_error(SharedString::new());
    }

    fn download_link(&mut self) {
        let url = self.state().get_link_url().trim().to_owned();
        if url.is_empty() || self.state().get_link_busy() {
            return;
        }
        self.forget_download();
        self.state().set_link_busy(true);
        self.request(ToLink::Download { number: self.fetch_number, url });
    }

    fn downloaded(&mut self, number: u32, result: Result<Box<Downloaded>, String>) {
        if number != self.fetch_number || !self.state().get_linking() {
            return;
        }
        let state = self.window.global::<AppState>();
        state.set_link_busy(false);
        match result {
            Ok(found) => {
                let mut text = format!(
                    "Downloaded from: {}\nVPN server: {}\nName: {}",
                    found.from,
                    found.servers.join(", "),
                    found.name
                );
                for (label, value) in &found.details {
                    text += &format!("\n{label}: {value}");
                }
                if !found.weaknesses.is_empty() {
                    text += &format!("\nWeak security: this profile {}", found.weaknesses.join("; it "));
                }
                state.set_link_found(text.into());
                self.fetched = Some(found);
            }
            Err(e) => state.set_link_error(e.into()),
        }
    }

    /// Save what was downloaded, which the user has seen.
    fn import_link(&mut self) {
        let Some(mut found) = self.fetched.take() else { return };
        let (name, config) = (std::mem::take(&mut found.name), std::mem::take(&mut found.config.0));
        self.send(Command::ImportProfile { name, config });
        self.show_link(false);
    }

    fn ask(
        &mut self,
        profile: &ProfileInfo,
        known: Credentials,
        error: &str,
        asking: Asking,
        question: Option<Challenge>,
    ) {
        self.asking = asking;
        self.asked_to = Destination::of(profile);
        let state = self.window.global::<AppState>();
        // An open dialog is built anew, so that the right field has the focus.
        state.set_asking(false);
        state.set_asking_for(row(profile));
        // A question alone leaves the name that was typed before.
        if !known.username.is_empty() || asking == Asking::SignIn {
            state.set_username(known.username.as_str().into());
        }
        if !known.proxy_username.is_empty() || asking == Asking::SignIn {
            state.set_proxy_username(known.proxy_username.as_str().into());
        }
        let secrets = [&known.password, &known.key_passphrase, &known.proxy_password];
        if asking == Asking::SignIn && secrets.iter().any(|s| !s.0.is_empty()) {
            state.set_remember(true); // it came from the keychain
        }
        state.set_password(known.password.0.as_str().into());
        state.set_passphrase(known.key_passphrase.0.as_str().into());
        state.set_proxy_password(known.proxy_password.0.as_str().into());
        state.set_asking_error(error.into());
        state.set_asking_code(question.is_some());
        state.set_code(SharedString::new());
        state.set_code_echo(question.as_ref().is_some_and(|q| q.echo));
        state.set_code_question(question.map(|q| q.text).unwrap_or_default().into());
        state.set_code_only(asking == Asking::Waiting);
        state.set_ask_password(asking == Asking::SignIn);
        state.set_asking(true);
        let _ = self.window.show();
    }

    /// Ask the user what the server asks, or take the question back.
    fn follow_question(&mut self, status: &Status) {
        if status.challenge == self.status.challenge {
            return;
        }
        let over = matches!(status.state, State::Disconnected | State::Blocked);
        // Once the session has ended, its profile is only in the last status.
        let id = status.profile_id.as_ref().or(self.status.profile_id.as_ref());
        let profile = self.profiles.iter().find(|p| Some(&p.id) == id).cloned();
        match (status.challenge.clone(), profile) {
            (Some(question), Some(profile)) if over => self.request(ToLink::Ask { profile, question }),
            (Some(question), Some(profile)) => {
                self.ask(&profile, Credentials::default(), "", Asking::Waiting, Some(question));
            }
            (None, _) if self.asking == Asking::Waiting => {
                self.asking = Asking::SignIn;
                self.state().set_code(SharedString::new());
                self.state().set_asking(false);
            }
            _ => {}
        }
    }

    /// Open the page for a profile's settings; with no id, for the profile in use.
    fn edit_options(&mut self, id: &str) {
        let id = if id.is_empty() { self.status.profile_id.clone() } else { Some(id.to_owned()) };
        let Some(profile) = self.profiles.iter().find(|p| Some(&p.id) == id.as_ref()) else { return };
        let o = &profile.options;
        let state = self.state();
        state.set_editing_for(row(profile));
        let dns: Vec<_> = o.dns.iter().map(ToString::to_string).collect();
        state.set_option_dns(dns.join(", ").into());
        state.set_option_mtu(o.mtu.map(|m| m.to_string()).unwrap_or_default().into());
        state.set_option_protocol(match o.transport {
            None => 0,
            Some(Transport::Udp) => 1,
            Some(Transport::Tcp) => 2,
        });
        state.set_option_server(o.server.as_deref().unwrap_or_default().into());
        state.set_option_tls13(o.tls13);
        state.set_option_http_sign_in(o.http_sign_in);
        state.set_option_security(match o.security {
            Security::Standard => 0,
            Security::Strict => 1,
            Security::AllowWeak => 2,
        });
        state.set_option_proxy(o.proxy.as_deref().unwrap_or_default().into());
        state.set_option_proxy_sign_in(o.proxy_sign_in);
        state.set_option_keep_trying(o.keep_trying);
        state.set_option_block_local(o.block_local_network);
        let nets = |list: &[IpNet]| list.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
        state.set_option_outside(nets(&o.outside_vpn).into());
        state.set_option_only(nets(&o.only_inside).into());
        state.set_option_error(SharedString::new());
        state.set_option_saving(false);
        state.set_editing(true);
    }

    /// What the page says, or what is wrong with it.
    fn entered_options(&self) -> Result<ProfileOptions, String> {
        let state = self.state();
        let text = |t: SharedString| Some(t.trim().to_owned()).filter(|t| !t.is_empty());
        let dns = state.get_option_dns();
        let dns = dns.split([',', ' ', ';']).filter(|s| !s.is_empty());
        let dns = dns.map(|s| s.parse().map_err(|_| format!("\"{s}\" is not an IP address")));
        let mtu = text(state.get_option_mtu()).map(|m| m.parse().map_err(|_| "The MTU must be a number".to_owned()));
        let options = ProfileOptions {
            dns: dns.collect::<Result<_, _>>()?,
            mtu: mtu.transpose()?,
            transport: match state.get_option_protocol() {
                1 => Some(Transport::Udp),
                2 => Some(Transport::Tcp),
                _ => None,
            },
            server: text(state.get_option_server()),
            tls13: state.get_option_tls13(),
            http_sign_in: state.get_option_http_sign_in(),
            security: match state.get_option_security() {
                1 => Security::Strict,
                2 => Security::AllowWeak,
                _ => Security::Standard,
            },
            proxy: text(state.get_option_proxy()),
            proxy_sign_in: state.get_option_proxy_sign_in(),
            keep_trying: state.get_option_keep_trying(),
            block_local_network: state.get_option_block_local(),
            outside_vpn: entered_networks(&state.get_option_outside())?,
            only_inside: entered_networks(&state.get_option_only())?,
        };
        options.check().map_err(link::capitalize)?;
        Ok(options)
    }

    fn save_options(&mut self, options: Result<ProfileOptions, String>) {
        let profile_id = self.state().get_editing_for().id.to_string();
        match options {
            Ok(options) => {
                self.state().set_option_error(SharedString::new());
                self.state().set_option_saving(true);
                self.request(ToLink::SetOptions { profile_id, options });
            }
            Err(e) => self.state().set_option_error(e.into()),
        }
    }

    fn set_profiles(&mut self, profiles: Vec<ProfileInfo>) {
        self.state().set_profiles(ModelRc::new(VecModel::from_iter(profiles.iter().map(row))));
        self.profiles = profiles;
        self.show_tray();
    }

    fn set_status(&mut self, status: Status) {
        let window = self.window.clone_strong(); // so `self` stays free to change
        let state = window.global::<AppState>();
        state.set_phase(match status.state {
            State::Disconnected => Phase::Disconnected,
            State::Connecting => Phase::Connecting,
            State::Connected => Phase::Connected,
            State::Paused => Phase::Paused,
            State::Reconnecting => Phase::Reconnecting,
            State::Disconnecting => Phase::Disconnecting,
            State::Blocked => Phase::Blocked,
        });
        state.set_detail(status.detail.as_str().into());
        state.set_session_profile(session_profile(&status).unwrap_or_default().into());
        state.set_pause_timed(status.pause_remaining_secs.is_some());
        // Its dialog may have been closed; the session still waits.
        state.set_question_waiting(
            status.challenge.is_some() && !matches!(status.state, State::Disconnected | State::Blocked),
        );
        let url = status.sign_in_url.as_deref().unwrap_or_default();
        let host = sign_in_host(url);
        state.set_sign_in_url(if host.is_some() { url.into() } else { SharedString::new() });
        state.set_sign_in_host(host.unwrap_or_default().into());
        // Somebody has to see it; the program may sit in the tray. Only when a
        // sign-in appears: a server that changes the address cannot keep the
        // window coming back.
        if status.sign_in_url.is_some() && self.status.sign_in_url.is_none() {
            self.raise();
        }
        let profile = self.profiles.iter().find(|p| Some(&p.id) == status.profile_id.as_ref());
        state.set_profile_name(status.profile_name.as_deref().unwrap_or_default().into());
        state.set_profile_kind(profile.map(|p| p.kind.label()).unwrap_or_default().into());
        state.set_profile_server(profile.map(|p| row(p).server).unwrap_or_default());
        state.set_profile_weakness(profile.map(|p| row(p).weakness).unwrap_or_default());

        if self.status.state != State::Connecting && status.state == State::Connecting {
            state.set_error(SharedString::new());
            state.set_notice(SharedString::new());
            state.set_leak_summary(SharedString::new());
            state.set_leak_report(SharedString::new());
            self.samples.clear();
        }
        // A rejected password: ask again instead of only showing an error.
        if self.status.state == State::Blocked && status.state == State::Disconnected {
            state.set_error(SharedString::new()); // the user has dealt with it
        }
        let over = |s: State| matches!(s, State::Disconnected | State::Blocked);
        let ended = !over(self.status.state) && over(status.state);
        let retry = self.profiles.iter().find(|p| Some(&p.id) == self.status.profile_id.as_ref()).cloned();
        self.follow_question(&status);
        match (&status.last_error, retry) {
            // The question is shown instead of an error.
            _ if status.challenge.is_some() => {}
            (Some(error), Some(profile)) if ended && status.auth_failed => {
                // The names stay; only what is secret is typed again.
                let known = Credentials {
                    username: state.get_username().into(),
                    proxy_username: state.get_proxy_username().into(),
                    ..Default::default()
                };
                let question = profile.static_challenge.clone();
                self.ask(&profile, known, error, Asking::SignIn, question);
            }
            (Some(error), _) if self.dismissed.as_ref() != Some(error) => {
                self.message(Kind::Error, &link::capitalize(error));
            }
            (None, _) => self.dismissed = None,
            _ => {}
        }

        // Shown once, when it first applies; dismissing it then sticks.
        let warnings = |s: &Status| s.session.as_ref().map(|d| d.warnings.clone()).unwrap_or_default();
        let new = warnings(&status);
        if !new.is_empty() && new != warnings(&self.status) && status.last_error.is_none() {
            self.message(Kind::Warning, &new.join("\n"));
        }

        if status.state == State::Connected
            && let Some(id) = &status.profile_id
            && self.settings.last_profile.as_ref() != Some(id)
        {
            self.settings.last_profile = Some(id.clone());
            self.save_settings();
        }
        if let Some(note) = self.watcher.status(&status, self.epoch.elapsed()) {
            self.notify(note);
        }
        self.status = status;
        self.status_at = Instant::now();
        self.show_details();
        self.tick();
        self.show_speed();
        self.show_tray();
    }

    fn show_tray(&self) {
        let Some(tray) = &self.tray else { return };
        let menu = tray_menu(&self.status, &self.profiles, self.settings.last_profile.as_deref());
        tray.set_status(self.state().get_phase_name());
        tray.set_can_pause(menu.can_pause);
        tray.set_can_extend(menu.can_extend);
        tray.set_blocked(self.status.state == State::Blocked);
        tray.set_can_resume(self.status.state == State::Paused);
        tray.set_can_disconnect(menu.can_disconnect);
        tray.set_disconnect_label(menu.disconnect_label.into());
        tray.set_connect_label(menu.connect_label.into());
        tray.set_can_connect(menu.can_connect);
        let current = session_profile(&self.status);
        let profiles = self.profiles.iter().enumerate().filter(|(_, p)| Some(p.id.as_str()) != current);
        let profiles = profiles.map(|(i, p)| TrayProfile { index: i as i32, name: p.name.as_str().into() });
        tray.set_profiles(ModelRc::new(VecModel::from_iter(profiles)));
    }

    /// The default entry of the tray menu: connect again, or the last profile.
    fn connect_default(&self) {
        if self.status.state == State::Blocked {
            self.reconnect();
        } else if let Some(id) = &self.settings.last_profile {
            self.connect(id);
        }
    }

    fn show_details(&self) {
        let handshake = self.samples.back().and_then(|s| s.last_handshake_secs);
        let mut rows = details(&self.status, handshake);
        let key = self.profiles.iter().find(|p| Some(&p.id) == self.status.profile_id.as_ref());
        if let Some(key) = key.and_then(|p| p.public_key.as_deref()).filter(|_| !rows.is_empty()) {
            rows.push(DetailRow { label: "Public key".into(), value: key.into() });
        }
        let state = self.state();
        // Replacing the model would scroll the view back to the top.
        let shown = state.get_details();
        if shown.row_count() == rows.len() {
            for (i, row) in rows.into_iter().enumerate() {
                if shown.row_data(i).as_ref() != Some(&row) {
                    shown.set_row_data(i, row);
                }
            }
        } else {
            state.set_details(ModelRc::new(VecModel::from(rows)));
        }
    }

    /// What changes with time alone.
    pub fn every_tick(&mut self) {
        self.tick();
        if let Some(note) = self.watcher.tick(self.epoch.elapsed()) {
            self.notify(note);
        }
        if !self.held_back.is_empty() && !self.state().get_log_frozen() {
            let lines = std::mem::take(&mut self.held_back);
            self.add_logs(lines);
        }
    }

    /// Advance the clocks that the daemon does not send every second.
    fn tick(&self) {
        let passed = self.status_at.elapsed().as_secs();
        let state = self.state();
        let elapsed = self.status.connected_secs.map(|s| format::clock(s + passed));
        state.set_elapsed(elapsed.unwrap_or_default().into());
        let left = self.status.pause_remaining_secs.map(|s| format::clock(s.saturating_sub(passed)));
        state.set_pause_remaining(left.unwrap_or_default().into());
    }

    fn window_ms(&self) -> u64 {
        self.state().get_window_secs() as u64 * 1000
    }

    fn show_speed(&self) {
        let state = self.state();
        let last = self.samples.back().copied().unwrap_or_default();
        let live = matches!(self.status.state, State::Connected | State::Paused | State::Reconnecting);
        let now = if live { last } else { Sample { rx_bytes_per_sec: 0.0, tx_bytes_per_sec: 0.0, ..last } };
        state.set_download_rate(format::rate(now.rx_bytes_per_sec).into());
        state.set_upload_rate(format::rate(now.tx_bytes_per_sec).into());
        state.set_download_total(format::bytes(now.rx_total as f64).into());
        state.set_upload_total(format::bytes(now.tx_total as f64).into());
        let graph = graph::build(&self.samples, self.window_ms());
        state.set_download_path(graph.download.into());
        state.set_upload_path(graph.upload.into());
        state.set_scale_top(format::rate(graph.top).into());
        state.set_scale_middle(format::rate(graph.top / 2.0).into());
    }

    fn shown(&self, line: &LogLine) -> bool {
        let search = self.state().get_log_search().to_lowercase();
        line.severity as i32 >= self.state().get_log_level()
            && (search.is_empty() || line.message.to_lowercase().contains(&search))
    }

    fn add_logs(&mut self, lines: Vec<LogLine>) {
        if self.state().get_log_frozen() {
            self.held_back.extend(lines);
            let excess = self.held_back.len().saturating_sub(MAX_LOGS);
            self.held_back.drain(..excess);
            return;
        }
        let rows: Vec<_> = lines.iter().filter(|l| self.shown(l)).map(log_row).collect();
        self.log_rows.extend(rows);
        self.logs.extend(lines);
        let excess = self.logs.len().saturating_sub(MAX_LOGS);
        if excess > 0 {
            let gone = self.logs.drain(..excess).collect::<Vec<_>>();
            gone.iter().filter(|l| self.shown(l)).for_each(|_| drop(self.log_rows.remove(0)));
        }
    }

    fn rebuild_logs(&mut self) {
        self.log_rows.set_vec(self.logs.iter().filter(|l| self.shown(l)).map(log_row).collect::<Vec<_>>());
    }

    /// Log lines as they leave the program: without addresses and names.
    fn log_text<'a>(&self, lines: impl Iterator<Item = &'a LogLine>) -> String {
        let mut redactor = Redactor::for_this_computer();
        for p in &self.profiles {
            redactor.listed(p);
        }
        let text: String = lines
            .map(|l| format!("{} {:<7} {}\n", iso8601(l.unix_ms), format!("{:?}", l.severity), l.message))
            .collect();
        redactor.redact(&text)
    }
}

/// Networks as typed into a field: separated by commas or spaces.
fn entered_networks(text: &str) -> Result<Vec<IpNet>, String> {
    let words = text.split(|c: char| c == ',' || c.is_whitespace()).filter(|w| !w.is_empty());
    words.map(|w| parse_network(w).ok_or_else(|| format!("\"{w}\" is not a network such as 192.0.2.0/24"))).collect()
}

fn details(status: &Status, handshake_secs: Option<u64>) -> Vec<DetailRow> {
    let Some(d) = &status.session else { return vec![] };
    let ipv6 = match (&d.ipv6, d.ipv6_mode) {
        (Some(address), _) => address.clone(),
        (_, Ipv6Mode::Blocked) => "Blocked, because this VPN does not carry it".into(),
        _ => "Not used by this VPN".into(),
    };
    let rows = [
        ("Profile", status.profile_name.clone()),
        ("IPv4 address", d.ipv4.clone()),
        ("IPv6 address", Some(ipv6)),
        ("Gateway", d.gateway.clone()),
        ("DNS servers", Some(d.dns.join("\n"))),
        ("Search domains", Some(d.search_domains.join("\n"))),
        ("Server", d.endpoint.clone()),
        ("Protocol", d.transport.clone()),
        ("Last handshake", handshake_secs.map(|s| format!("{} ago", format::clock(s)))),
        ("Data cipher", d.data_cipher.clone()),
        ("Control cipher", d.control_cipher.clone()),
        ("MTU", d.mtu.map(|m| m.to_string())),
        ("Interface", Some(d.interface.clone())),
        ("Mode", Some(if d.full_tunnel { "All traffic" } else { "Only the routes below" }.into())),
        ("Routes", Some(d.routes.join("\n"))),
        ("Outside the VPN", Some(d.excluded.join("\n"))),
    ];
    rows.into_iter()
        .filter_map(|(label, value)| {
            let value = value.filter(|v| !v.is_empty())?;
            Some(DetailRow { label: label.into(), value: value.into() })
        })
        .collect()
}

pub fn wire(window: &AppWindow) {
    let state = window.global::<AppState>();
    state.on_connect(|p| {
        with_ui(|ui| {
            if let Some(profile) = ui.profiles.iter().find(|x| x.id == p.id.as_str()) {
                ui.request(ToLink::Connect(profile.clone(), false));
            }
        });
    });
    state.on_edit_options(|id| act(|ui| ui.edit_options(&id)));
    state.on_save_options(|| {
        act(|ui| {
            let options = ui.entered_options();
            ui.save_options(options);
        });
    });
    state.on_reset_options(|| act(|ui| ui.save_options(Ok(ProfileOptions::default()))));
    state.on_close_options(|| act(|ui| ui.state().set_editing(false)));
    state.on_submit_credentials(|| {
        with_ui(|ui| {
            let window = ui.window.clone_strong(); // so `ui` stays free to change
            let state = window.global::<AppState>();
            let wanted = state.get_asking_for().id;
            let code = state.get_asking_code().then(|| Secret(state.get_code().into()));
            if ui.asking == Asking::Waiting {
                ui.send(Command::Respond { response: code.unwrap_or_default() });
            } else if let Some(profile) = ui.profiles.iter().find(|x| x.id == wanted.as_str()) {
                // Changed while the dialog was open: what was typed or filled
                // in was meant for the place it named then.
                if Destination::of(profile) != ui.asked_to {
                    let profile = profile.clone();
                    let known = Credentials {
                        username: state.get_username().into(),
                        proxy_username: state.get_proxy_username().into(),
                        ..Default::default()
                    };
                    let question = profile.static_challenge.clone();
                    ui.ask(&profile, known, &moved_notice(&profile), Asking::SignIn, question);
                    return;
                }
                let credentials = Credentials {
                    username: state.get_username().into(),
                    password: Secret(state.get_password().into()),
                    key_passphrase: Secret(state.get_passphrase().into()),
                    proxy_username: state.get_proxy_username().into(),
                    proxy_password: Secret(state.get_proxy_password().into()),
                    response: code,
                    ..Default::default()
                };
                if ui.asking == Asking::Again {
                    // The password was not asked for, so the keychain stays as it is.
                    ui.send(Command::Connect { profile_id: profile.id.clone(), credentials, retry: false });
                } else {
                    let remember = state.get_remember();
                    ui.request(ToLink::SignIn { profile: profile.clone(), credentials, remember });
                }
            }
            ui.asking = Asking::SignIn;
            state.set_password(SharedString::new());
            state.set_passphrase(SharedString::new());
            state.set_proxy_password(SharedString::new());
            state.set_code(SharedString::new());
            state.set_asking(false);
            if ui.settings.remember != state.get_remember() {
                ui.settings.remember = state.get_remember();
                ui.save_settings();
            }
        });
    });
    state.on_cancel_credentials(|| {
        with_ui(|ui| {
            // Without the answer the sign-in cannot go on. Traffic that is held
            // while it does stays held.
            if ui.asking == Asking::Waiting && ui.status.state == State::Connecting {
                ui.send(Command::Cancel);
            }
            ui.request(ToLink::GiveUp);
            ui.asking = Asking::SignIn;
            let state = ui.state();
            state.set_password(SharedString::new());
            state.set_passphrase(SharedString::new());
            state.set_proxy_password(SharedString::new());
            state.set_code(SharedString::new());
            state.set_asking(false);
        });
    });
    state.on_answer_question(|| {
        act(|ui| {
            let status = &ui.status;
            let profile = ui.profiles.iter().find(|p| Some(&p.id) == status.profile_id.as_ref()).cloned();
            if let (Some(question), Some(profile)) = (status.challenge.clone(), profile) {
                ui.ask(&profile, Credentials::default(), "", Asking::Waiting, Some(question));
            }
        });
    });
    state.on_open_sign_in(|| {
        act(|ui| {
            if let Some(url) = &ui.status.sign_in_url
                && let Err(e) = browser::open(url)
            {
                ui.message(Kind::Error, &format!("Cannot open the browser: {e}"));
            }
        });
    });
    state.on_reconnect(|| act(|ui| ui.reconnect()));
    state.on_disconnect(|| act(|ui| ui.send(Command::Disconnect)));
    state.on_pause(|secs| act(|ui| ui.pause(secs)));
    state.on_extend_pause(|secs| act(|ui| ui.extend_pause(secs)));
    state.on_pause_custom(|text| act(|ui| ui.pause_custom(&text)));
    state.on_resume(|| act(|ui| ui.send(Command::Resume)));
    state.on_import(|| act(|ui| ui.request(ToLink::Import(vec![]))));
    state.on_open_link(|| act(|ui| ui.show_link(true)));
    state.on_link_edited(|| act(|ui| ui.forget_download()));
    state.on_download_link(|| act(|ui| ui.download_link()));
    state.on_import_link(|| act(|ui| ui.import_link()));
    state.on_close_link(|| act(|ui| ui.show_link(false)));
    state.on_replace(|p| act(|ui| ui.request(ToLink::Replace(p.id.to_string()))));
    // The saved sign-in goes once the service reports the profile gone.
    state.on_remove(|p| act(|ui| ui.send(Command::RemoveProfile { profile_id: p.id.to_string() })));
    state.on_rename(|p, name| {
        let name = name.trim().to_owned();
        if !name.is_empty() && p.name != name.as_str() {
            act(|ui| ui.send(Command::RenameProfile { profile_id: p.id.to_string(), name }));
        }
    });
    state.on_sign_in_as(|p| {
        act(|ui| {
            if let Some(profile) = ui.profiles.iter().find(|x| x.id == p.id.as_str()) {
                ui.request(ToLink::SignInAs(profile.clone()));
            }
        });
    });
    state.on_forget_sign_in(|p| act(|ui| ui.request(ToLink::Forget { id: p.id.to_string(), announce: true })));
    state.on_retry_service(|| act(|ui| ui.request(ToLink::Retry)));
    state.on_leak_check(|| {
        act(|ui| {
            ui.state().set_leak_running(true);
            ui.request(ToLink::LeakCheck);
        });
    });
    state.on_settings_changed(|| act(Ui::keep_settings));
    state.on_quit(|| drop(slint::quit_event_loop()));
    state.on_dismiss_error(|| {
        with_ui(|ui| {
            ui.dismissed = ui.status.last_error.clone();
            ui.state().set_error(SharedString::new());
        });
    });
    state.on_save_diagnostics(|| act(|ui| ui.request(ToLink::SaveDiagnostics)));
    state.on_log_level_changed(|| {
        act(|ui| {
            ui.rebuild_logs();
            ui.keep_settings();
        });
    });
    state.on_log_search_changed(|| act(Ui::rebuild_logs));
    state.on_export_logs(|| {
        act(|ui| ui.request(ToLink::ExportLogs(ui.log_text(ui.logs.iter().chain(&ui.held_back)))));
    });
    state.on_log_text(|| with_ui(|ui| ui.log_text(ui.logs.iter().filter(|l| ui.shown(l))).into()).unwrap_or_default());
    state.on_details_text(|| {
        with_ui(|ui| {
            let rows = ui.state().get_details();
            rows.iter().map(|r| format!("{}: {}\n", r.label, r.value)).collect::<String>().into()
        })
        .unwrap_or_default()
    });
    state.on_window_changed(|| {
        act(|ui| {
            ui.show_speed();
            ui.keep_settings();
        });
    });
    state.on_sample_at(|position, _| {
        let sample = with_ui(|ui| graph::sample_at(&ui.samples, ui.window_ms(), f64::from(position))).flatten();
        let values = sample.map_or(vec![], |s| {
            let ago = format::unix_ms().saturating_sub(s.unix_ms) / 1000;
            vec![
                format!("{ago} s ago").into(),
                format::rate(s.rx_bytes_per_sec).into(),
                format::rate(s.tx_bytes_per_sec).into(),
            ]
        });
        ModelRc::new(VecModel::<SharedString>::from(values))
    });
}

fn pause_command(secs: i32, dormant: bool) -> Command {
    Command::Pause { duration_secs: u64::try_from(secs).ok().filter(|s| *s > 0), dormant }
}

fn tray() -> Option<AppTray> {
    let tray = AppTray::new().ok()?;
    tray.on_open(|| deliver(ToUi::Open(vec![])));
    tray.on_pause(|secs| act(|ui| ui.pause(secs)));
    tray.on_extend(|secs| act(|ui| ui.extend_pause(secs)));
    tray.on_resume(|| act(|ui| ui.send(Command::Resume)));
    tray.on_disconnect(|| act(|ui| ui.send(Command::Disconnect)));
    tray.on_connect_default(|| act(|ui| ui.connect_default()));
    tray.on_connect(|index| {
        act(|ui| {
            if let Some(profile) = usize::try_from(index).ok().and_then(|i| ui.profiles.get(i)) {
                ui.request(ToLink::Connect(profile.clone(), false));
            }
        });
    });
    tray.on_quit(|| drop(slint::quit_event_loop()));
    tray.show().ok()?;
    Some(tray)
}

/// What the tray menu offers in a state.
#[derive(Debug, Default, PartialEq)]
struct TrayMenu {
    can_pause: bool,
    can_extend: bool,
    can_disconnect: bool,
    disconnect_label: &'static str,
    /// Empty if there is nothing to offer.
    connect_label: String,
    can_connect: bool,
}

fn tray_menu(status: &Status, profiles: &[ProfileInfo], last: Option<&str>) -> TrayMenu {
    let state = status.state;
    let last = last.and_then(|id| profiles.iter().find(|p| p.id == id));
    let connect_label = match (state, last) {
        (State::Blocked, _) => "Connect again".into(),
        (State::Disconnected, Some(p)) => format!("Connect to {}", p.name),
        _ => String::new(),
    };
    TrayMenu {
        can_pause: matches!(state, State::Connected | State::Reconnecting),
        can_extend: state == State::Paused && status.pause_remaining_secs.is_some(),
        can_disconnect: !matches!(state, State::Disconnected | State::Disconnecting),
        disconnect_label: if state == State::Blocked { "Stop blocking (unprotected)" } else { "Disconnect" },
        connect_label,
        // With a session, choosing another profile switches to it.
        can_connect: state != State::Disconnecting,
    }
}

/// The profile of the session that runs now. Choosing it again does nothing.
fn session_profile(status: &Status) -> Option<&str> {
    let running = !matches!(status.state, State::Disconnected | State::Blocked);
    status.profile_id.as_deref().filter(|_| running)
}

/// What someone can do about an error, where there is something to say.
fn advice(error: &str) -> Option<&'static str> {
    let error = error.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| error.contains(w));
    if has(&["cannot be found or reached", "timed out", "timeout"]) {
        Some("Check your internet connection, and the server address of the profile.")
    } else if has(&["certificate"]) {
        Some("Check that the profile is current, or ask your administrator for a new one.")
    } else {
        None
    }
}

/// The leak test in words: a headline, a line per finding, and whether
/// something is wrong.
fn leak_text(report: &LeakReport, state: State) -> (String, String, bool) {
    let way = |egress: &Egress| match egress {
        Egress::Tunnel => "into the VPN".to_owned(),
        Egress::Direct(device) => format!("outside the VPN, through {device}"),
        Egress::Unreachable => "nowhere (blocked or no route)".to_owned(),
    };
    let open = [&report.ipv4, &report.ipv6].iter().any(|e| matches!(e, Egress::Direct(_)));
    let summary = match (report.problems.len(), state) {
        (0, State::Connecting | State::Disconnecting) if open => {
            "The VPN is not up: your traffic is not protected.".into()
        }
        (0, State::Disconnected) => "The VPN is off: your traffic is not protected.".into(),
        (0, State::Paused) => "The VPN is paused: your traffic is not protected.".into(),
        (0, _) => "No leaks found.".into(),
        (1, _) => "1 problem found.".into(),
        (n, _) => format!("{n} problems found."),
    };
    let mut lines: Vec<String> = report.problems.iter().map(|p| format!("Problem: {}", link::capitalize(p))).collect();
    lines.push(format!("IPv4 traffic goes {}", way(&report.ipv4)));
    lines.push(format!("IPv6 traffic goes {}", way(&report.ipv6)));
    lines.extend(report.dns.iter().map(|d| format!("Name lookups to {} go {}", d.server, way(&d.egress))));
    (summary, lines.join("\n"), !report.problems.is_empty())
}

#[cfg(test)]
mod tests;
