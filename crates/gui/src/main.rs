//! Desktop front end. Everything privileged happens in vpn-daemon.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod browser;
mod format;
mod graph;
mod keychain;
mod link;

use link::{ToLink, ToUi};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};
use vpnsuite_protocol::redact::Redactor;
use vpnsuite_protocol::{
    Challenge, Command, Credentials, Event, Ipv6Mode, LogLine, ProfileInfo, Sample, Secret, State, Status, web_host,
};

slint::include_modules!();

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
struct Ui {
    window: AppWindow,
    tray: Option<AppTray>,
    link: link::Sender,
    status: Status,
    /// When `status` arrived, to run its clocks forward locally.
    status_at: Instant,
    /// The error the user has dismissed.
    dismissed: Option<String>,
    asking: Asking,
    profiles: Vec<ProfileInfo>,
    samples: VecDeque<Sample>,
    logs: VecDeque<LogLine>,
    log_rows: Rc<VecModel<LogRow>>,
    /// Lines that arrived while the view was frozen.
    held_back: Vec<LogLine>,
}

thread_local! {
    static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
}

/// Run `f` on the UI state. Must not be nested: `f` may not run the event loop.
fn with_ui<R>(f: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    UI.with(|ui| ui.try_borrow_mut().ok()?.as_mut().map(f))
}

fn act(f: impl FnOnce(&mut Ui)) {
    with_ui(f);
}

fn deliver(update: ToUi) {
    let _ = slint::invoke_from_event_loop(move || {
        with_ui(|ui| ui.update(update));
    });
}

fn row(p: &ProfileInfo) -> ProfileRow {
    ProfileRow {
        id: p.id.as_str().into(),
        name: p.name.as_str().into(),
        kind: p.kind.label().into(),
        server: format!("{} · {}", p.server, p.transport).into(),
        needs_credentials: p.needs_credentials,
        needs_passphrase: p.needs_key_passphrase,
        weakness: link::weak_security(p).unwrap_or_default().into(),
    }
}

fn log_row(l: &LogLine) -> LogRow {
    LogRow {
        time: format::time_of_day(l.unix_ms).into(),
        severity: l.severity as i32,
        message: l.message.as_str().into(),
    }
}

impl Ui {
    fn state(&self) -> AppState<'_> {
        self.window.global::<AppState>()
    }

    fn request(&self, request: ToLink) {
        let _ = self.link.send(request); // fails only while shutting down
    }

    fn send(&self, command: Command) {
        self.request(ToLink::Command(command));
    }

    fn update(&mut self, update: ToUi) {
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
                    self.state().set_error(message.into());
                }
                self.show_speed();
            }
            ToUi::Unavailable { title, message } => {
                self.state().set_service_available(false);
                self.state().set_service_title(title.into());
                self.state().set_service_message(message.into());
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
            ToUi::Error(message) => {
                self.state().set_error(message.into());
                self.dismissed = None;
            }
            ToUi::Notice(message) => self.state().set_notice(message.into()),
            ToUi::AskCredentials { profile, known, question: Some(question) } => {
                self.ask(&profile, *known, "", Asking::Again, Some(question));
            }
            ToUi::AskCredentials { profile, known, question: None } => {
                let question = profile.static_challenge.clone();
                self.ask(&profile, *known, "", Asking::SignIn, question);
            }
            ToUi::Raise => {
                let _ = self.window.show();
                self.window.window().set_minimized(false);
            }
        }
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
        let state = self.window.global::<AppState>();
        // An open dialog is built anew, so that the right field has the focus.
        state.set_asking(false);
        state.set_asking_for(row(profile));
        // A question alone leaves the name that was typed before.
        if !known.username.is_empty() || asking == Asking::SignIn {
            state.set_username(known.username.as_str().into());
        }
        if !known.password.0.is_empty() || !known.key_passphrase.0.is_empty() {
            state.set_remember(true); // it came from the keychain
        }
        state.set_password(known.password.0.as_str().into());
        state.set_passphrase(known.key_passphrase.0.as_str().into());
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

    fn set_profiles(&mut self, profiles: Vec<ProfileInfo>) {
        self.state().set_profiles(ModelRc::new(VecModel::from_iter(profiles.iter().map(row))));
        self.profiles = profiles;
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
        state.set_pause_timed(status.pause_remaining_secs.is_some());
        // Its dialog may have been closed; the session still waits.
        state.set_question_waiting(
            status.challenge.is_some() && !matches!(status.state, State::Disconnected | State::Blocked),
        );
        let url = status.sign_in_url.as_deref().unwrap_or_default();
        let host = web_host(url);
        state.set_sign_in_url(if host.is_some() { url.into() } else { SharedString::new() });
        state.set_sign_in_host(host.unwrap_or_default().into());
        // Somebody has to see it; the program may sit in the tray. Only when a
        // sign-in appears: a server that changes the address cannot keep the
        // window coming back.
        if status.sign_in_url.is_some() && self.status.sign_in_url.is_none() {
            let _ = window.show();
        }
        let profile = self.profiles.iter().find(|p| Some(&p.id) == status.profile_id.as_ref());
        state.set_profile_name(status.profile_name.as_deref().unwrap_or_default().into());
        state.set_profile_kind(profile.map(|p| p.kind.label()).unwrap_or_default().into());
        state.set_profile_server(profile.map(|p| row(p).server).unwrap_or_default());
        state.set_profile_weakness(profile.map(|p| row(p).weakness).unwrap_or_default());

        if self.status.state != State::Connecting && status.state == State::Connecting {
            state.set_error(SharedString::new());
            state.set_notice(SharedString::new());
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
                let known = Credentials { username: state.get_username().into(), ..Default::default() };
                let question = profile.static_challenge.clone();
                self.ask(&profile, known, error, Asking::SignIn, question);
            }
            (Some(error), _) if self.dismissed.as_ref() != Some(error) => {
                state.set_error(link::capitalize(error).into())
            }
            (None, _) => self.dismissed = None,
            _ => {}
        }

        // Shown once, when it first applies; dismissing it then sticks.
        let warnings = |s: &Status| s.session.as_ref().map(|d| d.warnings.clone()).unwrap_or_default();
        let new = warnings(&status);
        if !new.is_empty() && new != warnings(&self.status) && status.last_error.is_none() {
            state.set_error(new.join("\n").into());
        }

        if let Some(tray) = &self.tray {
            tray.set_status(state.get_phase_name());
            tray.set_can_pause(matches!(status.state, State::Connected | State::Reconnecting));
            tray.set_blocked(status.state == State::Blocked);
            tray.set_can_resume(status.state == State::Paused);
            tray.set_can_disconnect(!matches!(status.state, State::Disconnected | State::Disconnecting));
        }
        self.status = status;
        self.status_at = Instant::now();
        self.show_details();
        self.tick();
        self.show_speed();
    }

    fn show_details(&self) {
        let handshake = self.samples.back().and_then(|s| s.last_handshake_secs);
        let rows = details(&self.status, handshake);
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
        line.severity as i32 >= self.state().get_log_level()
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

    /// The log as it leaves the program: without addresses and names.
    fn log_text(&self) -> String {
        let mut redactor = Redactor::for_this_computer();
        for p in &self.profiles {
            redactor.profile(&p.name, &p.server);
        }
        let text: String = self
            .logs
            .iter()
            .chain(&self.held_back)
            .map(|l| format!("{} {:<7} {}\n", format::time_of_day(l.unix_ms), format!("{:?}", l.severity), l.message))
            .collect();
        redactor.redact(&text)
    }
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

fn wire(window: &AppWindow) {
    let state = window.global::<AppState>();
    state.on_connect(|p| {
        with_ui(|ui| {
            if let Some(profile) = ui.profiles.iter().find(|x| x.id == p.id.as_str()) {
                ui.request(ToLink::Connect(profile.clone()));
            }
        });
    });
    state.on_submit_credentials(|| {
        with_ui(|ui| {
            let window = ui.window.clone_strong(); // so `ui` stays free to change
            let state = window.global::<AppState>();
            let wanted = state.get_asking_for().id;
            let code = state.get_asking_code().then(|| Secret(state.get_code().into()));
            if ui.asking == Asking::Waiting {
                ui.send(Command::Respond { response: code.unwrap_or_default() });
            } else if let Some(profile) = ui.profiles.iter().find(|x| x.id == wanted.as_str()) {
                let credentials = Credentials {
                    username: state.get_username().into(),
                    password: Secret(state.get_password().into()),
                    key_passphrase: Secret(state.get_passphrase().into()),
                    response: code,
                    ..Default::default()
                };
                if ui.asking == Asking::Again {
                    // The password was not asked for, so the keychain stays as it is.
                    ui.send(Command::Connect { profile_id: profile.id.clone(), credentials });
                } else {
                    let remember = state.get_remember();
                    ui.request(ToLink::SignIn { profile: profile.clone(), credentials, remember });
                }
            }
            ui.asking = Asking::SignIn;
            state.set_password(SharedString::new());
            state.set_passphrase(SharedString::new());
            state.set_code(SharedString::new());
            state.set_asking(false);
        });
    });
    state.on_cancel_credentials(|| {
        with_ui(|ui| {
            // Without the answer the sign-in cannot go on. Traffic that is held
            // while it does stays held.
            if ui.asking == Asking::Waiting && ui.status.state == State::Connecting {
                ui.send(Command::Cancel);
            }
            ui.asking = Asking::SignIn;
            let state = ui.state();
            state.set_password(SharedString::new());
            state.set_passphrase(SharedString::new());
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
                ui.state().set_error(format!("Cannot open the browser: {e}").into());
            }
        });
    });
    state.on_reconnect(|| {
        act(|ui| {
            if let Some(profile) = ui.profiles.iter().find(|p| Some(&p.id) == ui.status.profile_id.as_ref()) {
                ui.request(ToLink::Connect(profile.clone()));
            }
        });
    });
    state.on_disconnect(|| act(|ui| ui.send(Command::Disconnect)));
    state.on_pause(|secs| {
        act(|ui| {
            let dormant = ui.state().get_can_be_dormant() && ui.state().get_dormant();
            ui.send(pause_command(secs, dormant));
        });
    });
    state.on_resume(|| act(|ui| ui.send(Command::Resume)));
    state.on_import(|| act(|ui| ui.request(ToLink::Import(None))));
    state.on_remove(|p| {
        with_ui(|ui| {
            ui.send(Command::RemoveProfile { profile_id: p.id.to_string() });
            ui.request(ToLink::Forget(p.id.to_string()));
        });
    });
    state.on_dismiss_error(|| {
        with_ui(|ui| {
            ui.dismissed = ui.status.last_error.clone();
            ui.state().set_error(SharedString::new());
        });
    });
    state.on_log_level_changed(|| act(Ui::rebuild_logs));
    state.on_save_diagnostics(|| act(|ui| ui.request(ToLink::SaveDiagnostics)));
    state.on_export_logs(|| act(|ui| ui.request(ToLink::ExportLogs(ui.log_text()))));
    state.on_window_changed(|| act(|ui| ui.show_speed()));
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
    tray.on_open(|| deliver(ToUi::Raise));
    tray.on_pause(|secs| act(|ui| ui.send(pause_command(secs, false))));
    tray.on_resume(|| act(|ui| ui.send(Command::Resume)));
    tray.on_disconnect(|| act(|ui| ui.send(Command::Disconnect)));
    tray.on_quit(|| drop(slint::quit_event_loop()));
    tray.show().ok()?;
    Some(tray)
}

fn main() -> anyhow::Result<()> {
    let records = vpnsuite_protocol::crash::user_dir();
    if let Some(dir) = &records {
        vpnsuite_protocol::crash::install("vpn-gui", dir.clone());
    }
    let mut hidden = false;
    let mut file = None;
    // Only options and a profile to open, all chosen by the user who runs this.
    for arg in std::env::args_os() /* nosemgrep: rust.lang.security.args-os.args-os */
        .skip(1)
    {
        match arg.to_str() {
            Some("--hidden") => hidden = true, // start in the tray, for autostart
            Some("--version") => {
                println!("vpn-gui {}", vpnsuite_protocol::VERSION);
                return Ok(());
            }
            _ => file = Some(std::path::PathBuf::from(arg)),
        }
    }
    if file.is_none() && !link::single_instance::acquire(deliver) {
        return Ok(());
    }

    let window = AppWindow::new()?;
    window.set_version(vpnsuite_protocol::VERSION.into());
    wire(&window);
    let log_rows = Rc::new(VecModel::default());
    window.global::<AppState>().set_logs(log_rows.clone().into());
    // Closing the window leaves the program in the tray; the VPN is unaffected.
    window.window().on_close_requested(|| slint::CloseRequestResponse::HideWindow);

    let link = link::spawn(deliver);
    if let Some(file) = file {
        let _ = link.send(ToLink::Import(Some(file)));
    }
    if !hidden {
        window.show()?;
    }
    UI.set(Some(Ui {
        window,
        tray: tray(),
        link,
        status: Status::default(),
        status_at: Instant::now(),
        dismissed: None,
        asking: Asking::SignIn,
        profiles: vec![],
        samples: VecDeque::new(),
        logs: VecDeque::new(),
        log_rows,
        held_back: vec![],
    }));

    // Not at every start: only after the program was not closed properly.
    if let Some((_, file)) = records.and_then(|dir| vpnsuite_protocol::crash::take_new(&dir, "vpn-gui")) {
        let message = format!("VPN Suite closed unexpectedly last time. What happened is in {}", file.display());
        deliver(ToUi::Error(message));
    }

    let clock = slint::Timer::default();
    clock.start(slint::TimerMode::Repeated, Duration::from_millis(500), || {
        with_ui(|ui| {
            ui.tick();
            if !ui.held_back.is_empty() && !ui.state().get_log_frozen() {
                let lines = std::mem::take(&mut ui.held_back);
                ui.add_logs(lines);
            }
        });
    });
    slint::run_event_loop_until_quit()?;
    UI.set(None);
    Ok(())
}
