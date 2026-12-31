//! Background thread: the daemon connection, file dialogs and the keychain.
//! None of these may ever block the UI.

use ovpn_protocol::profile::inline_external_files;
use ovpn_protocol::transport::{self, Client};
use ovpn_protocol::{Command, Credentials, Event, LogLine, ProfileInfo, Reply, Sample, ServerMsg, Status};
use std::path::PathBuf;
use std::time::Duration;
use tokio::sync::mpsc;

const RETRY: Duration = Duration::from_secs(2);
const KEYCHAIN_SERVICE: &str = "ovpn-pause";

/// Requests from the UI.
pub enum ToLink {
    Command(Command),
    /// Connect with remembered credentials, or ask for them.
    Connect(ProfileInfo),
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
}

/// Updates for the UI.
pub enum ToUi {
    Snapshot {
        status: Box<Status>,
        profiles: Vec<ProfileInfo>,
        logs: Vec<LogLine>,
        telemetry: Vec<Sample>,
    },
    Unavailable(String),
    Event(Event),
    Error(String),
    Notice(String),
    AskCredentials {
        profile: ProfileInfo,
        known: Credentials,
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
        deliver(ToUi::Unavailable(match error.kind() {
            std::io::ErrorKind::PermissionDenied => {
                "Your account may not control the VPN. Ask an administrator to add you to the \"ovpn-pause\" group, then \
                 sign out and in again."
                    .into()
            }
            _ => "It starts with the computer. If it was just installed or updated, wait a moment.".into(),
        }));
        let retry = tokio::time::sleep(RETRY);
        tokio::pin!(retry);
        loop {
            tokio::select! {
                () = &mut retry => break,
                request = rx.recv() => match request {
                    None => return,
                    Some(ToLink::ExportLogs(text)) => export(text, deliver.clone()),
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
    let Reply::Logs(logs) = client.call(Command::Logs { after_seq: 0 }).await? else { return Err(unexpected()) };
    let Reply::Telemetry(telemetry) = client.call(Command::TelemetryHistory).await? else { return Err(unexpected()) };
    deliver(ToUi::Snapshot { status, profiles, logs, telemetry });

    loop {
        tokio::select! {
            message = client.recv() => match message? {
                ServerMsg::Event { event } => deliver(ToUi::Event(event)),
                ServerMsg::Reply { reply: Reply::Error(e), .. } => deliver(ToUi::Error(capitalize(&e))),
                ServerMsg::Reply { reply: Reply::Imported { profile, warnings }, .. } if !warnings.is_empty() => {
                    let names: Vec<_> = warnings.iter().map(|w| w.trim_start_matches("ignored: ")).collect();
                    deliver(ToUi::Error(format!(
                        "\"{}\" was imported without these settings, which are not supported: {}",
                        profile.name,
                        names.join(", ")
                    )));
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
                        tokio::task::spawn_blocking(move || match keychain::load(&profile.id) {
                            Some(credentials) => {
                                let _ = tx.send(ToLink::Command(Command::Connect { profile_id: profile.id, credentials }));
                            }
                            None => deliver(ToUi::AskCredentials { profile, known: Credentials::default() }),
                        });
                    }
                    ToLink::SignIn { profile, credentials, remember } => {
                        let command = Command::Connect { profile_id: profile.id.clone(), credentials: credentials.clone() };
                        client.send(command).await?;
                        let deliver = deliver.clone();
                        tokio::task::spawn_blocking(move || {
                            if !remember {
                                keychain::forget(&profile.id);
                            } else if keychain::save(&profile.id, &credentials).is_err() {
                                deliver(ToUi::Error("The password could not be saved in the system keychain".into()));
                            }
                        });
                    }
                    ToLink::Forget(id) => drop(tokio::task::spawn_blocking(move || keychain::forget(&id))),
                    ToLink::Import(path) => import(path, tx.clone(), deliver.clone()),
                    ToLink::ExportLogs(text) => export(text, deliver.clone()),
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
                let dialog = dialog.add_filter("OpenVPN profiles", &["ovpn", "conf"]).add_filter("All files", &["*"]);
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
    if std::fs::metadata(path)?.len() > ovpn_protocol::MAX_MESSAGE_BYTES as u64 / 2 {
        return Err("the file is too large to be a VPN profile".into());
    }
    let text = String::from_utf8(std::fs::read(path)?).map_err(|_| "this is not a text file")?;
    let config = inline_external_files(&text, path.parent().unwrap_or(std::path::Path::new(".")))?;
    let name = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    Ok(Command::ImportProfile { name, config })
}

fn export(text: String, deliver: impl Fn(ToUi) + Send + 'static) {
    tokio::spawn(async move {
        let dialog = rfd::AsyncFileDialog::new().set_title("Export logs").set_file_name("ovpn-pause.log");
        if let Some(file) = dialog.save_file().await {
            deliver(match std::fs::write(file.path(), text) {
                Ok(()) => ToUi::Notice(format!("Saved {}", file.file_name())),
                Err(e) => ToUi::Error(format!("Cannot save the logs: {e}")),
            });
        }
    });
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

mod keychain {
    use super::{Credentials, KEYCHAIN_SERVICE};
    use zeroize::Zeroizing;

    pub fn load(profile_id: &str) -> Option<Credentials> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, profile_id).ok()?;
        serde_json::from_str(&Zeroizing::new(entry.get_password().ok()?)).ok()
    }

    pub fn save(profile_id: &str, credentials: &Credentials) -> Result<(), Box<dyn std::error::Error>> {
        let secret = Zeroizing::new(serde_json::to_string(credentials)?);
        Ok(keyring::Entry::new(KEYCHAIN_SERVICE, profile_id)?.set_password(&secret)?)
    }

    pub fn forget(profile_id: &str) {
        if let Ok(entry) = keyring::Entry::new(KEYCHAIN_SERVICE, profile_id) {
            let _ = entry.delete_credential();
        }
    }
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
        let path = std::path::Path::new(&dir).join("ovpn-pause-gui.sock");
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
        let name = format!(r"\\.\pipe\ovpn-pause-gui-{}", std::env::var("USERNAME").unwrap_or_default());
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
