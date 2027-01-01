//! Background thread: the daemon connection, file dialogs and the keychain.
//! None of these may ever block the UI.

use crate::keychain;
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;
use vpnsuite_protocol::profile::inline_external_files;
use vpnsuite_protocol::transport::{self, Client};
use vpnsuite_protocol::{
    Challenge, Command, Credentials, Event, LogLine, ProfileInfo, ProfileKind, Reply, Sample, ServerMsg, Status,
};

const RETRY: Duration = Duration::from_secs(2);

/// Requests from the UI.
pub enum ToLink {
    Command(Command),
    /// Connect with remembered credentials, or ask for them.
    Connect(ProfileInfo),
    /// The server asked and the session ended: ask the user, with what is
    /// remembered filled in.
    Ask {
        profile: ProfileInfo,
        question: Challenge,
    },
    /// Remember or forget credentials, then connect.
    SignIn {
        profile: ProfileInfo,
        credentials: Credentials,
        remember: bool,
    },
    Forget(String),
    /// Import a file; `None` lets the user choose one.
    Import(Option<PathBuf>),
    ExportLogs(String),
    SaveDiagnostics,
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
        message: String,
    },
    Event(Event),
    Error(String),
    Notice(String),
    AskCredentials {
        profile: ProfileInfo,
        known: Box<Credentials>,
        question: Option<Challenge>,
    },
    /// Another copy of the program was started.
    Raise,
}

pub type Sender = mpsc::UnboundedSender<ToLink>;

/// Start the thread. `deliver` is called for every update.
pub fn spawn(deliver: impl Fn(ToUi) + Send + Sync + Clone + 'static) -> Sender {
    let (tx, rx) = mpsc::unbounded_channel();
    let own = tx.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
        runtime.block_on(run(rx, own, deliver));
    });
    tx
}

#[cfg(unix)]
const NO_ACCESS: &str = "Your account may not control the VPN. An administrator can allow it with\n\n\
                         sudo usermod -aG vpnsuite YOUR-NAME\n\nThen sign out and in again.";
#[cfg(windows)]
const NO_ACCESS: &str = "Your account may not control the VPN. Ask an administrator to add you to the \"vpnsuite\" \
                         group, then sign out and in again.";

async fn run(
    mut rx: mpsc::UnboundedReceiver<ToLink>,
    tx: Sender,
    deliver: impl Fn(ToUi) + Send + Sync + Clone + 'static,
) {
    loop {
        let error = match session(&mut rx, &tx, &deliver).await {
            Ok(()) => return, // the UI is gone
            Err(e) => e,
        };
        let (title, message) = match error.kind() {
            std::io::ErrorKind::PermissionDenied => ("No access to the VPN service", NO_ACCESS),
            _ => (
                "The VPN service is not running",
                "It starts with the computer. If it was just installed or updated, wait a moment.",
            ),
        };
        deliver(ToUi::Unavailable { title, message: message.into() });
        let retry = tokio::time::sleep(RETRY);
        tokio::pin!(retry);
        loop {
            tokio::select! {
                () = &mut retry => break,
                request = rx.recv() => match request {
                    None => return,
                    Some(ToLink::ExportLogs(text)) => export(text, deliver.clone()),
                    Some(ToLink::SaveDiagnostics) => diagnostics(deliver.clone()),
                    Some(ToLink::Import(Some(path))) => {
                        // Given on the command line: keep it for when the daemon answers.
                        retry.await;
                        let _ = tx.send(ToLink::Import(Some(path)));
                        break;
                    }
                    Some(_) => deliver(ToUi::Error("The VPN service is not running".into())),
                },
            }
        }
    }
}

async fn session(
    rx: &mut mpsc::UnboundedReceiver<ToLink>,
    tx: &Sender,
    deliver: &(impl Fn(ToUi) + Send + Sync + Clone + 'static),
) -> std::io::Result<()> {
    let mut client = Client::connect(&transport::address()).await?;
    let unexpected = || std::io::Error::other("unexpected reply");
    let Reply::Status(status) = client.call(Command::Subscribe).await? else { return Err(unexpected()) };
    let Reply::Profiles(profiles) = client.call(Command::ListProfiles).await? else { return Err(unexpected()) };
    let mut logs: Vec<LogLine> = Vec::new();
    loop {
        let after_seq = logs.last().map_or(0, |l| l.seq);
        let Reply::Logs(page) = client.call(Command::Logs { after_seq }).await? else { return Err(unexpected()) };
        if page.is_empty() {
            break;
        }
        logs.extend(page);
    }
    let Reply::Telemetry(telemetry) = client.call(Command::TelemetryHistory).await? else { return Err(unexpected()) };
    deliver(ToUi::Snapshot { status, profiles, logs, telemetry });

    loop {
        tokio::select! {
            message = client.recv() => match message? {
                ServerMsg::Event { event } => deliver(ToUi::Event(event)),
                ServerMsg::Reply { reply: Reply::Error(e), .. } => deliver(ToUi::Error(capitalize(&e))),
                ServerMsg::Reply { reply: Reply::Imported { profile, warnings }, .. } => {
                    if let Some(message) = import_notes(&profile, &warnings) {
                        deliver(ToUi::Error(message));
                    }
                }
                ServerMsg::Reply { .. } => {}
            },
            request = rx.recv() => {
                let Some(request) = request else { return Ok(()) };
                match request {
                    ToLink::Command(command) => drop(client.send(command).await?),
                    ToLink::Connect(profile) if !profile.needs_credentials && !profile.needs_key_passphrase => {
                        let credentials = Credentials::default();
                        client.send(Command::Connect { profile_id: profile.id, credentials }).await?;
                    }
                    ToLink::Connect(profile) => {
                        let (tx, deliver) = (tx.clone(), deliver.clone());
                        tokio::spawn(async move {
                            match keychain::load(&profile.id).await {
                                // A one-time code has to be asked for every time.
                                Ok(Some(credentials)) if profile.static_challenge.is_none() => {
                                    let command = Command::Connect { profile_id: profile.id, credentials };
                                    let _ = tx.send(ToLink::Command(command));
                                }
                                known => {
                                    let known = known.ok().flatten().unwrap_or_default();
                                    let known = Box::new(known);
                                    deliver(ToUi::AskCredentials { profile, known, question: None });
                                }
                            }
                        });
                    }
                    ToLink::Ask { profile, question } => {
                        let deliver = deliver.clone();
                        tokio::spawn(async move {
                            let known = keychain::load(&profile.id).await.ok().flatten().unwrap_or_default();
                            let known = Box::new(known);
                            deliver(ToUi::AskCredentials { profile, known, question: Some(question) });
                        });
                    }
                    ToLink::SignIn { profile, credentials, remember } => {
                        let command = Command::Connect { profile_id: profile.id.clone(), credentials: credentials.clone() };
                        client.send(command).await?;
                        let deliver = deliver.clone();
                        tokio::spawn(async move {
                            if !remember {
                                let _ = keychain::forget(&profile.id).await;
                            } else if keychain::save(&profile.id, &credentials).await.is_err() {
                                deliver(ToUi::Error("The password could not be saved in the system keychain".into()));
                            }
                        });
                    }
                    ToLink::Forget(id) => {
                        tokio::spawn(async move { keychain::forget(&id).await.is_ok() });
                    }
                    ToLink::Import(path) => import(path, tx.clone(), deliver.clone()),
                    ToLink::ExportLogs(text) => export(text, deliver.clone()),
                    ToLink::SaveDiagnostics => diagnostics(deliver.clone()),
                }
            }
        }
    }
}

fn import(path: Option<PathBuf>, tx: Sender, deliver: impl Fn(ToUi) + Send + 'static) {
    tokio::spawn(async move {
        let path = match path {
            Some(path) => path,
            None => {
                let dialog = rfd::AsyncFileDialog::new().set_title("Import a VPN profile");
                let dialog = dialog.add_filter("VPN profiles", &["ovpn", "conf"]).add_filter("All files", &["*"]);
                match dialog.pick_file().await {
                    Some(file) => file.path().to_owned(),
                    None => return,
                }
            }
        };
        match read_profile(&path) {
            Ok(command) => drop(tx.send(ToLink::Command(command))),
            Err(e) => deliver(ToUi::Error(format!("Cannot import {}: {e}", path.display()))),
        }
    });
}

fn read_profile(path: &std::path::Path) -> Result<Command, Box<dyn std::error::Error>> {
    if std::fs::metadata(path)?.len() > vpnsuite_protocol::MAX_MESSAGE_BYTES as u64 / 2 {
        return Err("the file is too large to be a VPN profile".into());
    }
    let text = String::from_utf8(std::fs::read(path)?).map_err(|_| "this is not a text file")?;
    let config = match ProfileKind::detect(&text) {
        ProfileKind::OpenVpn => inline_external_files(&text, path.parent().unwrap_or(std::path::Path::new(".")))?,
        ProfileKind::WireGuard => text,
    };
    let name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    Ok(Command::ImportProfile { name, config })
}

/// `vpnctl`, which is installed beside this program, collects the report, also
/// when the service does not answer.
fn diagnostics(deliver: impl Fn(ToUi) + Send + 'static) {
    tokio::spawn(async move {
        let dialog = rfd::AsyncFileDialog::new().set_title("Save diagnostics");
        let Some(file) = dialog.set_file_name("vpnsuite-diagnostics.txt").save_file().await else { return };
        let path = file.path().to_owned();
        let result = tokio::task::spawn_blocking(move || run_diagnose(&path)).await;
        if let Err(e) = result.map_err(std::io::Error::other).and_then(|r| r) {
            deliver(ToUi::Error(format!("Cannot save the diagnostics: {e}")));
        }
    });
}

fn run_diagnose(path: &std::path::Path) -> std::io::Result<()> {
    let program = std::env::current_exe()?.with_file_name(format!("vpnctl{}", std::env::consts::EXE_SUFFIX));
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

fn export(text: String, deliver: impl Fn(ToUi) + Send + 'static) {
    tokio::spawn(async move {
        let dialog = rfd::AsyncFileDialog::new().set_title("Export logs").set_file_name("vpnsuite.log");
        if let Some(file) = dialog.save_file().await {
            deliver(match std::fs::write(file.path(), text) {
                Ok(()) => ToUi::Notice(format!("Saved {}", file.file_name())),
                Err(e) => ToUi::Error(format!("Cannot save the logs: {e}")),
            });
        }
    });
}

pub fn weak_security(profile: &ProfileInfo) -> Option<String> {
    let reasons = &profile.weaknesses;
    (!reasons.is_empty()).then(|| format!("Weak security: this profile {}.", reasons.join("; it ")))
}

/// What to say after an import, if anything.
fn import_notes(profile: &ProfileInfo, warnings: &[String]) -> Option<String> {
    let ignored: Vec<_> = warnings.iter().filter_map(|w| w.strip_prefix("ignored: ")).collect();
    let mut notes: Vec<String> =
        warnings.iter().filter(|w| !w.starts_with("ignored: ")).map(|w| format!("{}.", capitalize(w))).collect();
    if !ignored.is_empty() {
        notes.push(format!("These settings are not supported and were left out: {}.", ignored.join(", ")));
    }
    notes.extend(weak_security(profile));
    (!notes.is_empty()).then(|| format!("\"{}\" was imported. {}", profile.name, notes.join(" ")))
}

pub fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

/// One window per user: a second start only raises the first.
pub mod single_instance {
    use super::ToUi;
    #[cfg(unix)]
    use std::os::unix::net::{UnixListener, UnixStream};

    /// Returns false if another copy is running and has been asked to appear.
    #[cfg(unix)]
    pub fn acquire(deliver: impl Fn(ToUi) + Send + 'static) -> bool {
        let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") else { return true };
        let path = std::path::Path::new(&dir).join("vpnsuite-gui.sock");
        if UnixStream::connect(&path).is_ok() {
            return false;
        }
        let _ = std::fs::remove_file(&path); // left by a crash
        if let Ok(listener) = UnixListener::bind(&path) {
            std::thread::spawn(move || listener.incoming().flatten().for_each(|_| deliver(ToUi::Raise)));
        }
        true
    }

    #[cfg(windows)]
    pub fn acquire(deliver: impl Fn(ToUi) + Send + 'static) -> bool {
        use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
        let name = format!(r"\\.\pipe\vpnsuite-gui-{}", std::env::var("USERNAME").unwrap_or_default());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
        {
            let _guard = runtime.enter();
            if ClientOptions::new().open(&name).is_ok() {
                return false;
            }
        }
        std::thread::spawn(move || {
            runtime.block_on(async {
                let mut first = true;
                while let Ok(server) = ServerOptions::new().first_pipe_instance(first).create(&name) {
                    first = false;
                    if server.connect().await.is_ok() {
                        deliver(ToUi::Raise);
                    }
                }
            });
        });
        true
    }
}
