//! Background thread: the daemon connection, file dialogs, the keychain and
//! notifications. None of these may ever block the UI.

use crate::keychain::{self, Destination, Saved};
use crate::notify::{self, Answer, Note};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use vpnsuite_fetch::Downloaded;
use vpnsuite_protocol::profile::inline_external_files;
use vpnsuite_protocol::transport::{self, Client};
use vpnsuite_protocol::{
    Challenge, Command, Credentials, Event, LeakReport, LogLine, ProfileInfo, ProfileKind, ProfileOptions, Reply,
    Sample, ServerMsg, State, Status,
};

const RETRY: Duration = Duration::from_secs(2);
const TRAY_CHECK: Duration = Duration::from_secs(3);
/// How many names are tried for a profile whose name is taken.
const NAMES: u32 = 9;

/// Requests from the UI.
pub enum ToLink {
    Command(Command),
    /// Connect with remembered credentials, or ask for them. With `true`, as
    /// on start, the service goes on trying if it cannot connect at once.
    Connect(ProfileInfo, bool),
    /// Ask for the credentials even if some are remembered.
    SignInAs(ProfileInfo),
    /// The server asked and the session ended: ask the user, with what is
    /// remembered filled in.
    Ask {
        profile: ProfileInfo,
        question: Challenge,
    },
    /// Connect; remember the credentials once the server has accepted them.
    SignIn {
        profile: ProfileInfo,
        credentials: Credentials,
        remember: bool,
    },
    /// The sign-in was given up: what was typed for it is not to be saved.
    GiveUp,
    /// Remove the remembered sign-in, and say so if `announce`.
    Forget {
        id: String,
        announce: bool,
    },
    /// Import files; with none, let the user choose.
    Import(Vec<PathBuf>),
    /// Download a profile from an `https` address, to be looked at.
    Download {
        /// Tells the answers apart: one that is no longer wanted is dropped.
        number: u32,
        url: String,
    },
    /// Ask for a file to take this profile's configuration from.
    Replace(String),
    Replacement {
        profile_id: String,
        config: String,
    },
    ExportLogs(String),
    SaveDiagnostics,
    LeakCheck,
    /// Store a profile's settings, and say whether that worked.
    SetOptions {
        profile_id: String,
        options: ProfileOptions,
    },
    /// Try to reach the service again now.
    Retry,
    Notify(Note),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Error,
    Warning,
    Info,
}

/// Updates for the UI.
pub enum ToUi {
    Snapshot {
        status: Box<Status>,
        profiles: Vec<ProfileInfo>,
        logs: Vec<LogLine>,
        telemetry: Vec<Sample>,
    },
    Unavailable {
        title: &'static str,
        message: &'static str,
    },
    Event(Event),
    Message(Kind, String),
    Notice(String),
    AskCredentials {
        profile: Box<ProfileInfo>,
        known: Box<Credentials>,
        question: Option<Challenge>,
        /// A sign-in is remembered, though it is not filled in.
        saved: bool,
        /// Why a remembered password was not used, and where it would go now.
        notice: Option<String>,
    },
    Leak(Result<LeakReport, String>),
    /// The answer to [`ToLink::Download`].
    Downloaded(u32, Result<Box<Downloaded>, String>),
    /// The answer to [`ToLink::SetOptions`].
    OptionsSaved(Result<(), String>),
    /// Whether the desktop shows tray icons.
    TrayHost(bool),
    Answered(Answer),
    /// Another copy of the program was started, perhaps to open these files.
    Open(Vec<PathBuf>),
}

pub type Sender = mpsc::UnboundedSender<ToLink>;

type Deliver = Arc<dyn Fn(ToUi) + Send + Sync>;

/// Start the thread. `deliver` is called for every update.
pub fn spawn(deliver: impl Fn(ToUi) + Send + Sync + 'static) -> Sender {
    let (tx, rx) = mpsc::unbounded_channel();
    let own = tx.clone();
    let deliver: Deliver = Arc::new(deliver);
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
        runtime.block_on(async {
            tokio::spawn(watch_tray_host(deliver.clone()));
            let answered = deliver.clone();
            let notifications = notify::Sender::start(move |answer| answered(ToUi::Answered(answer)));
            run(&transport::address(), rx, own, deliver, |note| notifications.show(note)).await;
        });
    });
    tx
}

async fn watch_tray_host(deliver: Deliver) {
    let mut last = None;
    loop {
        let found = crate::desktop::has_tray_host().await;
        if last != Some(found) {
            deliver(ToUi::TrayHost(found));
            last = Some(found);
        }
        tokio::time::sleep(TRAY_CHECK).await;
    }
}

/// What to say when the service cannot be reached: how to check and start it
/// depends on the system and on how the program was installed.
fn unavailable(denied: bool, windows: bool, portable: bool) -> (&'static str, &'static str) {
    const DENIED: &str = "No access to the VPN service";
    const STOPPED: &str = "The VPN service is not running";
    match (denied, windows, portable) {
        (true, _, true) => (
            DENIED,
            "The portable version needs administrator rights. Close this window and start it with \
             \"Start VPN Suite.cmd\".",
        ),
        (true, true, false) => (
            DENIED,
            "Your account may not control the VPN. An administrator can run\n\nnet localgroup vpnsuite NAME /add\n\n\
             Then sign out and in again.",
        ),
        (true, false, _) => (
            DENIED,
            "Your account may not control the VPN. An administrator can allow it with\n\n\
             sudo usermod -aG vpnsuite YOUR-NAME\n\nThen sign out and in again.",
        ),
        (false, _, true) => {
            (STOPPED, "Start the portable version with \"Start VPN Suite.cmd\", and keep the window it opens.")
        }
        (false, true, false) => (
            STOPPED,
            "It starts with the computer. To start it now, run as administrator\n\nnet start vpnsuite\n\nIf it fails, \
             the Windows event log says why.",
        ),
        (false, false, false) => (
            STOPPED,
            "It starts with the computer. To start it now, run\n\nsudo systemctl start vpnsuite\n\nTraffic that the \
             VPN protected stays blocked until then, and after that until you connect again or disconnect. If the \
             service does not start, see why with\n\njournalctl -u vpnsuite\n\nTo get the normal network back \
             without it, run\n\nsudo /usr/libexec/vpnsuite/vpn-daemon --recover",
        ),
    }
}

async fn run(
    address: &str,
    mut rx: mpsc::UnboundedReceiver<ToLink>,
    tx: Sender,
    deliver: Deliver,
    notify: impl Fn(Note),
) {
    // Files to import as soon as the service answers.
    let mut waiting: Vec<PathBuf> = Vec::new();
    loop {
        if !waiting.is_empty() {
            let _ = tx.send(ToLink::Import(std::mem::take(&mut waiting)));
        }
        let error = match session(address, &mut rx, &tx, &deliver, &notify).await {
            Ok(()) => return, // the UI is gone
            Err((error, unsent)) => {
                waiting = unsent;
                error
            }
        };
        let denied = error.kind() == std::io::ErrorKind::PermissionDenied;
        let (title, message) = unavailable(denied, cfg!(windows), crate::desktop::portable());
        deliver(ToUi::Unavailable { title, message });
        let retry = tokio::time::sleep(RETRY);
        tokio::pin!(retry);
        loop {
            tokio::select! {
                () = &mut retry => break,
                request = rx.recv() => match request {
                    None => return,
                    Some(ToLink::Retry) => break,
                    Some(ToLink::ExportLogs(text)) => export(text, deliver.clone()),
                    // Needs no service.
                    Some(ToLink::Download { number, url }) => download(number, url, deliver.clone()),
                    Some(ToLink::SaveDiagnostics) => diagnostics(deliver.clone()),
                    Some(ToLink::Notify(note)) => notify(note),
                    // Given on the command line, or to a second copy.
                    Some(ToLink::Import(files)) if !files.is_empty() => waiting.extend(files),
                    Some(ToLink::Forget { id, .. }) => drop(keychain::forget(&id).await),
                    Some(ToLink::GiveUp) => {}
                    Some(_) => deliver(ToUi::Message(Kind::Error, "The VPN service is not running".into())),
                },
            }
        }
    }
}

/// Credentials that were sent and are not yet known to be good.
struct Pending {
    profile_id: String,
    credentials: Credentials,
    /// What they were typed for.
    to: Destination,
    remember: bool,
    /// Of the command that sent them.
    request: u64,
    /// The session that uses them has been seen.
    started: bool,
}

/// An import that waits for the service's answer.
struct Importing {
    name: String,
    config: String,
    attempt: u32,
}

/// The name for another try at importing a profile: `name`, `name 2`, ...
fn numbered(name: &str, attempt: u32) -> String {
    if attempt == 1 {
        return name.into();
    }
    // The service keeps 100 characters, so the number must fit within them.
    let number = format!(" {attempt}");
    let base: String = name.chars().take(100 - number.len()).collect();
    base + &number
}

#[derive(Default)]
struct Session {
    pending: Option<Pending>,
    imports: HashMap<u64, Importing>,
    leak: Option<u64>,
    options: Option<u64>,
    replacing: Option<u64>,
    profiles: HashSet<String>,
}

impl Session {
    /// Save the credentials once the server has accepted them; drop them if the
    /// attempt is over without that.
    fn follow(&mut self, status: &Status, deliver: &Deliver) {
        let Some(pending) = &mut self.pending else { return };
        // Once a session is over, the service names its profile only if traffic
        // stays blocked or a question is open.
        let ours = status.profile_id.as_deref() == Some(&pending.profile_id);
        match status.state {
            State::Connecting if ours => pending.started = true,
            State::Connected | State::Paused if ours => {
                let pending = self.pending.take().expect("just seen");
                if pending.remember {
                    let deliver = deliver.clone();
                    tokio::spawn(async move {
                        if keychain::save(&pending.profile_id, &pending.credentials, &pending.to).await.is_err() {
                            let message = "The password could not be saved in the system keychain";
                            deliver(ToUi::Message(Kind::Error, message.into()));
                        }
                    });
                }
            }
            // With a question, the same attempt goes on once it is answered.
            State::Disconnected | State::Blocked
                if (pending.started && status.challenge.is_none()) || (ours && status.auth_failed) =>
            {
                self.pending = None;
            }
            // Another profile has the session, so this attempt is over.
            _ if !ours && pending.started && status.profile_id.is_some() => self.pending = None,
            _ => {}
        }
    }

    /// Forget the sign-ins of profiles that are gone, however they were removed.
    fn follow_profiles(&mut self, profiles: &[ProfileInfo]) {
        let now: HashSet<String> = profiles.iter().map(|p| p.id.clone()).collect();
        for id in self.profiles.difference(&now) {
            let id = id.clone();
            tokio::spawn(async move { keychain::forget(&id).await.is_ok() });
        }
        self.profiles = now;
    }

    /// What was remembered, or what is being tried right now, as far as it
    /// was entered for where `profile` leads; and whether that held back some.
    async fn known(&self, profile: &ProfileInfo) -> (Credentials, bool) {
        let known = match &self.pending {
            Some(p) if p.profile_id == profile.id => {
                let credentials = Credentials { response: None, ..p.credentials.clone() };
                Saved { credentials, to: p.to.clone() }
            }
            _ => keychain::load(&profile.id).await.ok().flatten().unwrap_or_default(),
        };
        known.for_profile(profile)
    }
}

/// The files that were not handed to the service, for the next connection.
type Lost = (std::io::Error, Vec<PathBuf>);

async fn session(
    address: &str,
    rx: &mut mpsc::UnboundedReceiver<ToLink>,
    tx: &Sender,
    deliver: &Deliver,
    notify: &impl Fn(Note),
) -> Result<(), Lost> {
    let lost = |e| (e, Vec::new());
    let mut client = Client::connect(address).await.map_err(lost)?;
    let unexpected = || (std::io::Error::other("unexpected reply"), Vec::new());
    let Reply::Status(status) = client.call(Command::Subscribe).await.map_err(lost)? else {
        return Err(unexpected());
    };
    let Reply::Profiles(profiles) = client.call(Command::ListProfiles).await.map_err(lost)? else {
        return Err(unexpected());
    };
    let mut logs: Vec<LogLine> = Vec::new();
    loop {
        let after_seq = logs.last().map_or(0, |l| l.seq);
        let Reply::Logs(page) = client.call(Command::Logs { after_seq }).await.map_err(lost)? else {
            return Err(unexpected());
        };
        if page.is_empty() {
            break;
        }
        logs.extend(page);
    }
    let Reply::Telemetry(telemetry) = client.call(Command::TelemetryHistory).await.map_err(lost)? else {
        return Err(unexpected());
    };
    let mut state = Session { profiles: profiles.iter().map(|p| p.id.clone()).collect(), ..Default::default() };
    deliver(ToUi::Snapshot { status, profiles, logs, telemetry });

    loop {
        tokio::select! {
            message = client.recv() => match message.map_err(lost)? {
                ServerMsg::Event { event } => {
                    match &event {
                        Event::Status(status) => state.follow(status, deliver),
                        Event::Profiles(profiles) => state.follow_profiles(profiles),
                        _ => {}
                    }
                    deliver(ToUi::Event(event));
                }
                ServerMsg::Reply { id, reply } => answered(&mut state, &mut client, id, reply, deliver).await.map_err(lost)?,
            },
            request = rx.recv() => {
                let Some(request) = request else { return Ok(()) };
                match request {
                    ToLink::Command(command) => {
                        if matches!(command, Command::Disconnect) {
                            state.pending = None;
                        }
                        // Kept, to try another name if this one is taken.
                        let importing = match &command {
                            Command::ImportProfile { name, config } => {
                                Some(Importing { name: name.clone(), config: config.clone(), attempt: 1 })
                            }
                            _ => None,
                        };
                        let id = client.send(command).await.map_err(lost)?;
                        if let Some(importing) = importing {
                            state.imports.insert(id, importing);
                        }
                    }
                    ToLink::Connect(profile, retry)
                        if !profile.needs_credentials
                            && !profile.needs_key_passphrase
                            && profile.sign_in_proxy.is_none() =>
                    {
                        state.pending = None; // of an attempt that was given up
                        let credentials = Credentials::default();
                        client.send(Command::Connect { profile_id: profile.id, credentials, retry }).await.map_err(lost)?;
                    }
                    ToLink::Connect(profile, retry) => {
                        state.pending = None;
                        let (tx, deliver) = (tx.clone(), deliver.clone());
                        tokio::spawn(async move {
                            let saved = keychain::load(&profile.id).await.ok().flatten();
                            let found = saved.is_some();
                            let (known, moved) = saved.unwrap_or_default().for_profile(&profile);
                            if found && !moved && enough(&profile, &known) {
                                let command = Command::Connect { profile_id: profile.id, credentials: known, retry };
                                let _ = tx.send(ToLink::Command(command));
                            } else {
                                let notice = moved.then(|| moved_notice(&profile));
                                let (known, profile) = (Box::new(known), Box::new(profile));
                                deliver(ToUi::AskCredentials { profile, known, question: None, saved: moved, notice });
                            }
                        });
                    }
                    ToLink::SignInAs(profile) => {
                        let saved = keychain::load(&profile.id).await.ok().flatten().is_some();
                        let (before, _) = state.known(&profile).await;
                        let (username, proxy_username) = (before.username.clone(), before.proxy_username.clone());
                        let known = Box::new(Credentials { username, proxy_username, ..Default::default() });
                        deliver(ToUi::AskCredentials { profile: Box::new(profile), known, question: None, saved, notice: None });
                    }
                    ToLink::Ask { profile, question } => {
                        let (known, moved) = state.known(&profile).await;
                        let notice = moved.then(|| moved_notice(&profile));
                        let (known, profile) = (Box::new(known), Box::new(profile));
                        deliver(ToUi::AskCredentials { profile, known, question: Some(question), saved: moved, notice });
                    }
                    ToLink::SignIn { profile, credentials, remember } => {
                        let command = Command::Connect {
                            profile_id: profile.id.clone(),
                            credentials: credentials.clone(),
                            retry: false,
                        };
                        let request = client.send(command).await.map_err(lost)?;
                        if !remember {
                            let id = profile.id.clone();
                            tokio::spawn(async move { keychain::forget(&id).await.is_ok() });
                        }
                        state.pending = Some(Pending {
                            to: Destination::of(&profile),
                            profile_id: profile.id,
                            credentials,
                            remember,
                            request,
                            started: false,
                        });
                    }
                    ToLink::GiveUp => state.pending = None,
                    ToLink::Forget { id, announce } => {
                        if state.pending.as_ref().is_some_and(|p| p.profile_id == id) {
                            state.pending = None;
                        }
                        let deliver = deliver.clone();
                        tokio::spawn(async move {
                            let done = keychain::forget(&id).await.is_ok();
                            if announce {
                                let (kind, text) = if done {
                                    (Kind::Info, "The saved sign-in was removed.")
                                } else {
                                    (Kind::Error, "The saved sign-in could not be removed from the system keychain.")
                                };
                                deliver(ToUi::Message(kind, text.into()));
                            }
                        });
                    }
                    ToLink::Import(files) => import(files, tx.clone(), deliver.clone()),
                    ToLink::Download { number, url } => download(number, url, deliver.clone()),
                    ToLink::Replace(profile_id) => replace(profile_id, tx.clone(), deliver.clone()),
                    ToLink::Replacement { profile_id, config } => {
                        let command = Command::ReplaceProfile { profile_id, config };
                        state.replacing = Some(client.send(command).await.map_err(lost)?);
                    }
                    ToLink::ExportLogs(text) => export(text, deliver.clone()),
                    ToLink::SaveDiagnostics => diagnostics(deliver.clone()),
                    ToLink::LeakCheck => state.leak = Some(client.send(Command::LeakCheck).await.map_err(lost)?),
                    ToLink::SetOptions { profile_id, options } => {
                        let command = Command::SetProfileOptions { profile_id, options };
                        state.options = Some(client.send(command).await.map_err(lost)?);
                    }
                    ToLink::Retry => {}
                    ToLink::Notify(note) => notify(note),
                }
            }
        }
    }
}

const OLDER_SERVICE: &str = "Not saved: the running VPN service is older than this program and does not know one of \
    these settings. Restart the service or the computer.";

async fn answered(
    state: &mut Session,
    client: &mut Client,
    id: u64,
    reply: Reply,
    deliver: &Deliver,
) -> std::io::Result<()> {
    let importing = state.imports.remove(&id);
    match reply {
        Reply::Error(e) => {
            if state.pending.as_ref().is_some_and(|p| p.request == id) {
                state.pending = None;
            }
            if state.replacing == Some(id) {
                state.replacing = None;
                deliver(ToUi::Message(Kind::Error, capitalize(&e)));
            } else if id == 0 && state.options.is_some() {
                // The service could not read the request, as an older one
                // cannot read a setting that it does not know.
                state.options = None;
                deliver(ToUi::OptionsSaved(Err(OLDER_SERVICE.into())));
            } else if state.options == Some(id) {
                state.options = None;
                deliver(ToUi::OptionsSaved(Err(capitalize(&e))));
            } else if state.leak == Some(id) {
                state.leak = None;
                deliver(ToUi::Leak(Err(capitalize(&e))));
            } else if let Some(mut importing) = importing {
                // A taken name is not a reason to fail: take the next one.
                if e.contains("already exists") && importing.attempt < NAMES {
                    importing.attempt += 1;
                    let name = numbered(&importing.name, importing.attempt);
                    let command = Command::ImportProfile { name, config: importing.config.clone() };
                    let id = client.send(command).await?;
                    state.imports.insert(id, importing);
                } else {
                    let message = format!("Cannot import {}: {e}", importing.name);
                    deliver(ToUi::Message(Kind::Error, message));
                }
            } else {
                deliver(ToUi::Message(Kind::Error, capitalize(&e)));
            }
        }
        Reply::Imported { profile, warnings } if state.replacing == Some(id) => {
            state.replacing = None;
            let (kind, text) = import_notes(&profile, &warnings, None);
            deliver(ToUi::Message(kind, text.replacen("was imported", "was replaced", 1)));
        }
        Reply::Imported { profile, warnings } => {
            let renamed = importing.filter(|i| i.attempt > 1).map(|i| i.name);
            let (kind, text) = import_notes(&profile, &warnings, renamed.as_deref());
            state.profiles.insert(profile.id);
            deliver(ToUi::Message(kind, text));
        }
        Reply::LeakCheck(report) => {
            state.leak = None;
            deliver(ToUi::Leak(Ok(report)));
        }
        Reply::Ok if state.options == Some(id) => {
            state.options = None;
            deliver(ToUi::OptionsSaved(Ok(())));
        }
        // Commands the UI sends without waiting.
        Reply::Ok | Reply::Status(_) => {}
        Reply::Profiles(_) | Reply::Logs(_) | Reply::Telemetry(_) => {}
    }
    Ok(())
}

fn import(files: Vec<PathBuf>, tx: Sender, deliver: Deliver) {
    tokio::spawn(async move {
        let files = if files.is_empty() {
            let dialog = rfd::AsyncFileDialog::new().set_title("Import VPN profiles");
            let dialog = dialog.add_filter("VPN profiles", &["ovpn", "conf"]).add_filter("All files", &["*"]);
            let Some(chosen) = dialog.pick_files().await else { return };
            chosen.iter().map(|f| f.path().to_owned()).collect()
        } else {
            files
        };
        for path in files {
            match read_profile(&path) {
                Ok(command) => drop(tx.send(ToLink::Command(command))),
                Err(e) => {
                    deliver(ToUi::Message(Kind::Error, format!("Cannot import {}: {e}", path.display())));
                }
            }
        }
    });
}

/// Whether a remembered sign-in can be sent without asking. The profile may ask
/// for more than when it was saved, after a change of its settings or file.
fn enough(profile: &ProfileInfo, saved: &Credentials) -> bool {
    // A one-time code has to be asked for every time.
    profile.static_challenge.is_none()
        && (!profile.needs_credentials || !saved.username.is_empty())
        && (profile.sign_in_proxy.is_none() || !saved.proxy_username.is_empty())
}

/// What to say when a password that is remembered, or was typed, is not for
/// where the profile leads now.
pub fn moved_notice(profile: &ProfileInfo) -> String {
    let mut text = "Type the password again: it was not entered for where this profile leads now.".to_owned();
    if let Some(to) = profile.sign_in_to.as_ref().filter(|_| profile.needs_credentials) {
        text.push_str(&format!(" Server: {}.", to.servers));
    }
    if let Some(proxy) = &profile.sign_in_proxy {
        text.push_str(&format!(" HTTP proxy: {proxy}."));
    }
    text.push_str(" Check this before you sign in.");
    text
}

fn download(number: u32, url: String, deliver: Deliver) {
    tokio::spawn(async move {
        let result = match tokio::task::spawn_blocking(move || vpnsuite_fetch::download(&url)).await {
            Ok(result) => result.map(Box::new).map_err(|e| capitalize(&e.to_string())),
            Err(_) => Err("The download failed".into()),
        };
        deliver(ToUi::Downloaded(number, result));
    });
}

fn replace(profile_id: String, tx: Sender, deliver: Deliver) {
    tokio::spawn(async move {
        let dialog = rfd::AsyncFileDialog::new().set_title("Replace the profile's file");
        let dialog = dialog.add_filter("VPN profiles", &["ovpn", "conf"]).add_filter("All files", &["*"]);
        let Some(chosen) = dialog.pick_file().await else { return };
        match read_profile(chosen.path()) {
            Ok(Command::ImportProfile { config, .. }) => {
                drop(tx.send(ToLink::Replacement { profile_id, config }));
            }
            Ok(_) => {}
            Err(e) => {
                let path = chosen.path().display();
                deliver(ToUi::Message(Kind::Error, format!("Cannot read {path}: {e}")));
            }
        }
    });
}

fn read_profile(path: &Path) -> Result<Command, Box<dyn std::error::Error>> {
    if std::fs::metadata(path)?.len() > vpnsuite_protocol::MAX_MESSAGE_BYTES as u64 / 2 {
        return Err("the file is too large to be a VPN profile".into());
    }
    let text = String::from_utf8(std::fs::read(path)?).map_err(|_| "this is not a text file")?;
    let config = match ProfileKind::detect(&text) {
        ProfileKind::OpenVpn => inline_external_files(&text, path.parent().unwrap_or(Path::new(".")))?,
        ProfileKind::WireGuard => text,
    };
    let name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    Ok(Command::ImportProfile { name, config })
}

/// `vpnctl`, which is installed beside this program, collects the report, also
/// when the service does not answer.
fn diagnostics(deliver: Deliver) {
    tokio::spawn(async move {
        let dialog = rfd::AsyncFileDialog::new().set_title("Save diagnostics");
        let Some(file) = dialog.set_file_name("vpnsuite-diagnostics.txt").save_file().await else { return };
        let path = file.path().to_owned();
        let result = tokio::task::spawn_blocking(move || run_diagnose(&path)).await;
        match result.map_err(std::io::Error::other).and_then(|r| r) {
            Ok(()) => deliver(ToUi::Notice(format!("Diagnostics saved to {}", file.path().display()))),
            Err(e) => deliver(ToUi::Message(Kind::Error, format!("Cannot save the diagnostics: {e}"))),
        }
    });
}

fn run_diagnose(path: &std::path::Path) -> std::io::Result<()> {
    // The app runs as the user, and starts the vpnctl installed beside it.
    // nosemgrep: rust.lang.security.current-exe.current-exe
    let program = std::env::current_exe()?.with_file_name(format!("vpnctl{}", std::env::consts::EXE_SUFFIX));
    // nosemgrep: semgrep.programs-start-only-where-reviewed
    let mut command = std::process::Command::new(program);
    command.args(["diagnose", "--output"]).arg(path);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000); // CREATE_NO_WINDOW
    let done = command.output()?;
    if !done.status.success() {
        return Err(std::io::Error::other(String::from_utf8_lossy(&done.stderr).trim().to_owned()));
    }
    Ok(())
}

fn export(text: String, deliver: Deliver) {
    tokio::spawn(async move {
        let dialog = rfd::AsyncFileDialog::new().set_title("Export logs").set_file_name("vpnsuite.log");
        if let Some(file) = dialog.save_file().await {
            deliver(match std::fs::write(file.path(), text) {
                Ok(()) => ToUi::Notice(format!("Saved {}", file.file_name())),
                Err(e) => ToUi::Message(Kind::Error, format!("Cannot save the logs: {e}")),
            });
        }
    });
}

pub fn weak_security(profile: &ProfileInfo) -> Option<String> {
    let reasons = &profile.weaknesses;
    (!reasons.is_empty()).then(|| format!("Weak security: this profile {}.", reasons.join("; it ")))
}

/// What to say after an import. `wanted` is the name that was taken, if so.
fn import_notes(profile: &ProfileInfo, warnings: &[String], wanted: Option<&str>) -> (Kind, String) {
    let ignored: Vec<_> = warnings.iter().filter_map(|w| w.strip_prefix("ignored: ")).collect();
    let mut notes: Vec<String> =
        warnings.iter().filter(|w| !w.starts_with("ignored: ")).map(|w| format!("{}.", capitalize(w))).collect();
    if !ignored.is_empty() {
        notes.push(format!("These settings are not supported and were left out: {}.", ignored.join(", ")));
    }
    notes.extend(weak_security(profile));
    let kind = if notes.is_empty() { Kind::Info } else { Kind::Warning };
    let mut text = format!("\"{}\" was imported.", profile.name);
    if let Some(wanted) = wanted {
        text.push_str(&format!(" A profile named \"{wanted}\" already existed; rename either if you like."));
    }
    for note in notes {
        text.push(' ');
        text.push_str(&note);
    }
    (kind, text)
}

pub fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

#[cfg(all(test, unix))]
mod tests;
