//! `vpnctl` as a script runs it: without a terminal, against a stand-in for the
//! service that records what it was asked.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Output, Stdio};
use std::sync::{Arc, Mutex};
use vpnsuite_protocol::{
    Command, PROTOCOL_VERSION, ProfileInfo, ProfileKind, Reply, Request, ServerMsg, State, Status,
};

struct Service {
    dir: tempfile::TempDir,
    asked: Arc<Mutex<Vec<Command>>>,
}

fn profile(id: &str, name: &str, needs_credentials: bool, needs_key_passphrase: bool) -> ProfileInfo {
    ProfileInfo {
        id: id.into(),
        name: name.into(),
        kind: ProfileKind::OpenVpn,
        server: "192.0.2.1:1194".into(),
        transport: "UDP".into(),
        needs_credentials,
        needs_key_passphrase,
        static_challenge: None,
        weaknesses: Vec::new(),
        public_key: None,
        sign_in_proxy: None,
        unreadable: None,
        sign_in_to: None,
        options: Default::default(),
    }
}

/// Answers like a service in `state`, whose current profile is "keyed", and is
/// connected as soon as somebody subscribes after asking to connect.
fn service(state: State) -> Service {
    service_speaking(state, PROTOCOL_VERSION)
}

fn service_speaking(state: State, protocol: u32) -> Service {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let record = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = stream.unwrap();
            let mut writer = stream.try_clone().unwrap();
            for line in BufReader::new(stream).lines() {
                let Ok(line) = line else { break };
                let Request { id, command } = serde_json::from_str(&line).unwrap();
                let status = |state| {
                    Reply::Status(Box::new(Status {
                        protocol,
                        state,
                        profile_id: Some("0000000000000002".into()),
                        profile_name: Some("keyed".into()),
                        ..Status::default()
                    }))
                };
                let connected = record.lock().unwrap().iter().any(|c| matches!(c, Command::Connect { .. }));
                let reply = match &command {
                    Command::ListProfiles => Reply::Profiles(vec![
                        profile("0000000000000001", "office", true, true),
                        profile("0000000000000002", "keyed", false, true),
                    ]),
                    Command::Status => status(state),
                    Command::Subscribe => status(if connected { State::Connected } else { state }),
                    _ => Reply::Ok,
                };
                record.lock().unwrap().push(command);
                let message = serde_json::to_string(&ServerMsg::Reply { id, reply }).unwrap();
                if writeln!(writer, "{message}").is_err() {
                    break;
                }
            }
        }
    });
    Service { dir, asked }
}

fn vpnctl(socket: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Process::new(env!("CARGO_BIN_EXE_vpnctl"))
        .args(args)
        .env("VPNSUITE_SOCKET", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may end without reading.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

impl Service {
    fn socket(&self) -> PathBuf {
        self.dir.path().join("socket")
    }

    fn run(&self, args: &[&str], input: &str) -> Output {
        vpnctl(&self.socket(), args, input)
    }

    /// The user name, password and passphrase of every `Connect`, and the
    /// profile it was for.
    fn connects(&self) -> Vec<(String, String, String, String)> {
        let asked = self.asked.lock().unwrap();
        asked
            .iter()
            .filter_map(|c| match c {
                Command::Connect { profile_id, credentials: c, .. } => {
                    Some((profile_id.clone(), c.username.clone(), c.password.0.clone(), c.key_passphrase.0.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// Nothing that changes the connection was asked.
    fn left_alone(&self) -> bool {
        let asked = self.asked.lock().unwrap();
        !asked.iter().any(|c| matches!(c, Command::Connect { .. } | Command::Disconnect | Command::Cancel))
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn row(id: &str, user: &str, password: &str, passphrase: &str) -> (String, String, String, String) {
    (id.into(), user.into(), password.into(), passphrase.into())
}

#[test]
fn a_script_gives_password_and_passphrase_on_standard_input() {
    let service = service(State::Disconnected);
    let out = service.run(&["connect", "office", "-u", "alice", "--password-stdin"], "pa ss\nk3y\n");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(service.connects(), [row("0000000000000001", "alice", "pa ss", "k3y")]);
}

#[test]
fn a_passphrase_alone_needs_no_terminal() {
    let service = service(State::Disconnected);
    let out = service.run(&["connect", "keyed", "--password-stdin", "--no-wait"], "k3y\n");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(service.connects(), [row("0000000000000002", "", "", "k3y")]);
}

#[test]
fn without_a_terminal_it_says_what_is_missing_and_does_not_connect() {
    let service = service(State::Disconnected);
    let cases: [(&[&str], &str); 3] = [
        (&["connect", "office"], "--username"),
        (&["connect", "office", "-u", "alice"], "--password-stdin"),
        (&["connect", "keyed"], "--password-stdin"),
    ];
    for (args, wanted) in cases {
        let out = service.run(args, "secret\n");
        assert!(!out.status.success(), "{args:?}");
        assert!(text(&out.stderr).contains(wanted), "{args:?}: {}", text(&out.stderr));
        assert!(!text(&out.stderr).contains("secret"));
    }
    assert!(service.left_alone());
}

#[test]
fn errors_are_json_for_scripts_that_ask_for_it() {
    let service = service(State::Disconnected);
    let out = service.run(&["--json", "connect", "nowhere"], "");
    assert!(!out.status.success() && out.stdout.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert!(error["error"].as_str().unwrap().contains("no profile named \"nowhere\""), "{error}");

    let gone = vpnctl(&service.dir.path().join("none"), &["status", "--json"], "");
    let error: serde_json::Value = serde_json::from_slice(&gone.stderr).unwrap();
    assert!(!gone.status.success() && error["error"].is_string(), "{error}");
}

#[test]
fn a_service_that_does_not_fit_is_reported_in_json_too() {
    let service = service_speaking(State::Disconnected, PROTOCOL_VERSION + 1);
    let out = service.run(&["--json", "connect", "nowhere"], "");
    let lines: Vec<serde_json::Value> = text(&out.stderr).lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(lines[0]["warning"].as_str().unwrap().contains("do not fit together"), "{lines:?}");
    assert!(lines[1]["error"].is_string(), "{lines:?}");
}

#[test]
fn reconnect_takes_up_the_connection_that_ended_and_opens_nothing() {
    let service = service(State::Blocked);
    let out = service.run(&["reconnect", "--password-stdin"], "k3y\n");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(service.connects(), [row("0000000000000002", "", "", "k3y")]);
    let asked = service.asked.lock().unwrap();
    assert!(!asked.iter().any(|c| matches!(c, Command::Disconnect)));
}

#[test]
fn reconnect_leaves_a_live_connection_alone() {
    for state in [State::Connected, State::Paused, State::Reconnecting, State::Connecting] {
        let service = service(state);
        let out = service.run(&["reconnect", "--password-stdin"], "k3y\n");
        assert!(!out.status.success(), "{state:?}");
        assert!(text(&out.stderr).contains("still active"), "{}", text(&out.stderr));
        assert!(service.left_alone(), "{state:?}");
    }
}

#[test]
fn completions_and_manual_pages_need_no_service() {
    let nowhere = tempfile::tempdir().unwrap();
    let socket = nowhere.path().join("none");
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = vpnctl(&socket, &["completions", shell], "");
        assert!(out.status.success() && text(&out.stdout).contains("reconnect"), "{shell}: {}", text(&out.stderr));
    }
    let dir = nowhere.path().join("man");
    let out = vpnctl(&socket, &["man-pages", dir.to_str().unwrap()], "");
    assert!(out.status.success(), "{}", text(&out.stderr));
    let page = std::fs::read_to_string(dir.join("vpnctl-connect.1")).unwrap();
    assert!(page.starts_with(".ie") || page.contains(".TH"), "{page}");
    assert!(dir.join("vpnctl.1").exists() && dir.join("vpnctl-reconnect.1").exists());
}

#[test]
fn the_service_is_asked_to_keep_trying_only_when_told_to() {
    for (args, wanted) in [
        (&["connect", "keyed", "--password-stdin"][..], false),
        (&["connect", "keyed", "--retry", "--password-stdin"], true),
    ] {
        let service = service(State::Disconnected);
        let done = service.run(args, "\n");
        assert!(done.status.success(), "{}", text(&done.stderr));
        let asked = service.asked.lock().unwrap();
        assert!(asked.iter().any(|c| matches!(c, Command::Connect { retry, .. } if *retry == wanted)));
    }
}
