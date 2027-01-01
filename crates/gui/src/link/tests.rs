//! The connection against a stand-in for the service.

use super::*;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use vpnsuite_protocol::transport::{read_message, write_message};
use vpnsuite_protocol::{Request, Secret};

struct Service {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    buf: Vec<u8>,
}

fn profile(id: &str, name: &str) -> ProfileInfo {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": name, "server": "h:1", "transport": "UDP",
        "needs_credentials": true, "needs_key_passphrase": false,
    }))
    .unwrap()
}

impl Service {
    /// Serve the first client up to the snapshot.
    async fn accept(listener: &UnixListener, profiles: Vec<ProfileInfo>) -> Self {
        let (stream, _) = listener.accept().await.unwrap();
        let (r, writer) = stream.into_split();
        let mut service = Self { reader: BufReader::new(r), writer, buf: Vec::new() };
        for reply in
            [Reply::Status(Box::default()), Reply::Profiles(profiles), Reply::Logs(vec![]), Reply::Telemetry(vec![])]
        {
            let request = service.request().await;
            service.reply(request.id, reply).await;
        }
        service
    }

    async fn request(&mut self) -> Request {
        let line = tokio::time::timeout(Duration::from_secs(10), read_message(&mut self.reader, &mut self.buf))
            .await
            .expect("a request")
            .unwrap()
            .unwrap();
        serde_json::from_slice(&line).unwrap()
    }

    async fn reply(&mut self, id: u64, reply: Reply) {
        write_message(&mut self.writer, &ServerMsg::Reply { id, reply }).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn status(&mut self, state: State, profile_id: &str, auth_failed: bool) {
        let status = Status { state, profile_id: Some(profile_id.into()), auth_failed, ..Default::default() };
        let event = Event::Status(Box::new(status));
        write_message(&mut self.writer, &ServerMsg::Event { event }).await.unwrap();
    }
}

struct Link {
    tx: Sender,
    updates: mpsc::UnboundedReceiver<ToUi>,
    _dir: tempfile::TempDir,
}

impl Link {
    fn start() -> (Self, UnixListener) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let (seen, updates) = mpsc::unbounded_channel();
        let deliver: Deliver = Arc::new(move |update| drop(seen.send(update)));
        let own = tx.clone();
        tokio::spawn(async move { run(path.to_str().unwrap(), rx, own, deliver, |_| {}).await });
        (Self { tx, updates, _dir: dir }, listener)
    }

    async fn next(&mut self) -> ToUi {
        tokio::time::timeout(Duration::from_secs(10), self.updates.recv()).await.expect("an update").unwrap()
    }

    async fn message(&mut self) -> (Kind, String) {
        loop {
            if let ToUi::Message(kind, text) = self.next().await {
                return (kind, text);
            }
        }
    }

    fn sign_in(&self, profile: &ProfileInfo, password: &str) {
        let credentials =
            Credentials { username: "me".into(), password: Secret(password.into()), ..Default::default() };
        let _ = self.tx.send(ToLink::SignIn { profile: profile.clone(), credentials, remember: true });
    }
}

async fn saved(id: &str) -> Option<String> {
    tokio::time::sleep(Duration::from_millis(100)).await;
    keychain::load(id).await.unwrap().map(|c| c.credentials.password.0.clone())
}

#[tokio::test]
async fn a_password_is_saved_only_after_the_server_accepts_it() {
    let (link, listener) = Link::start();
    let a = profile("link-save", "a");
    let mut service = Service::accept(&listener, vec![a.clone()]).await;

    link.sign_in(&a, "wrong");
    let request = service.request().await;
    assert!(matches!(request.command, Command::Connect { .. }));
    service.reply(request.id, Reply::Ok).await;
    service.status(State::Connecting, &a.id, false).await;
    assert_eq!(saved(&a.id).await, None, "not yet accepted");
    service.status(State::Disconnected, &a.id, true).await;
    service.status(State::Connected, &a.id, false).await; // another attempt, say from vpnctl
    assert_eq!(saved(&a.id).await, None, "rejected");

    link.sign_in(&a, "right");
    let request = service.request().await;
    service.reply(request.id, Reply::Ok).await;
    // The state before this attempt, on its way while the command was sent.
    service.status(State::Disconnected, &a.id, false).await;
    service.status(State::Connecting, &a.id, false).await;
    service.status(State::Connected, &a.id, false).await;
    assert_eq!(saved(&a.id).await.as_deref(), Some("right"));

    // The profile is removed elsewhere, for example with vpnctl.
    let event = Event::Profiles(vec![]);
    write_message(&mut service.writer, &ServerMsg::Event { event }).await.unwrap();
    assert_eq!(saved(&a.id).await, None, "forgotten with its profile");
}

#[tokio::test]
async fn sign_in_as_offers_only_the_name_and_forget_removes_it() {
    let (mut link, listener) = Link::start();
    let a = profile("link-forget", "a");
    let credentials = Credentials { username: "me".into(), password: Secret("p".into()), ..Default::default() };
    keychain::save(&a.id, &credentials, &Destination::of(&a)).await.unwrap();
    let _service = Service::accept(&listener, vec![a.clone()]).await;

    let _ = link.tx.send(ToLink::SignInAs(a.clone()));
    let (known, saved_before) = loop {
        if let ToUi::AskCredentials { known, saved, .. } = link.next().await {
            break (known, saved);
        }
    };
    assert!(saved_before, "the box must show that a sign-in is kept");
    assert_eq!((known.username.as_str(), known.password.0.as_str()), ("me", ""));

    let _ = link.tx.send(ToLink::Forget { id: a.id.clone(), announce: true });
    assert_eq!(link.message().await.0, Kind::Info);
    assert_eq!(saved(&a.id).await, None);
}

#[tokio::test]
async fn a_taken_name_gets_a_number_and_success_is_said() {
    let (mut link, listener) = Link::start();
    let mut service = Service::accept(&listener, vec![]).await;
    let _ = link.tx.send(ToLink::Command(Command::ImportProfile { name: "work".into(), config: "x".into() }));
    let request = service.request().await;
    service.reply(request.id, Reply::Error("a profile named \"work\" already exists".into())).await;
    let request = service.request().await;
    let Command::ImportProfile { name, config } = &request.command else { panic!("{:?}", request.command) };
    assert_eq!((name.as_str(), config.as_str()), ("work 2", "x"));
    let imported = Reply::Imported { profile: Box::new(profile("p", "work 2")), warnings: vec![] };
    service.reply(request.id, imported).await;
    let (kind, text) = link.message().await;
    assert_eq!(kind, Kind::Info);
    assert!(text.starts_with("\"work 2\" was imported.") && text.contains("\"work\" already existed"), "{text}");
}

#[tokio::test]
async fn a_file_given_while_the_service_is_away_is_imported_later() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("home.conf");
    std::fs::write(&file, "[Interface]\n").unwrap();
    let socket = dir.path().join("s");
    let (tx, rx) = mpsc::unbounded_channel();
    let (seen, mut updates) = mpsc::unbounded_channel();
    let deliver: Deliver = Arc::new(move |update| drop(seen.send(update)));
    let (own, address) = (tx.clone(), socket.to_str().unwrap().to_owned());
    tokio::spawn(async move { run(&address, rx, own, deliver, |_| {}).await });
    assert!(matches!(updates.recv().await, Some(ToUi::Unavailable { .. })));
    let _ = tx.send(ToLink::Import(vec![file]));
    let listener = UnixListener::bind(&socket).unwrap();
    let _ = tx.send(ToLink::Retry);
    let mut service = Service::accept(&listener, vec![]).await;
    let request = service.request().await;
    assert!(matches!(request.command, Command::ImportProfile { name, .. } if name == "home"));
}

#[test]
fn what_to_do_about_the_service_depends_on_the_system() {
    assert!(unavailable(false, false, false).1.contains("systemctl start vpnsuite"));
    assert!(unavailable(false, true, false).1.contains("net start vpnsuite"));
    for denied in [false, true] {
        let (_, portable) = unavailable(denied, true, true);
        assert!(portable.contains("Start VPN Suite.cmd") && !portable.contains("group"), "{portable}");
    }
    assert!(unavailable(true, false, false).1.contains("usermod"));
}

#[test]
fn a_number_fits_within_the_longest_name() {
    let long = "n".repeat(150);
    assert!(numbered(&long, 2).ends_with(" 2") && numbered(&long, 2).chars().count() == 100);
    assert_eq!(numbered("work", 1), "work");
}

#[test]
fn import_notes_tell_warnings_from_success() {
    let p = profile("p", "n");
    assert_eq!(import_notes(&p, &[], None), (Kind::Info, "\"n\" was imported.".into()));
    let (kind, text) = import_notes(&p, &["ignored: up".into()], None);
    assert!(kind == Kind::Warning && text.ends_with("left out: up."), "{text}");
}

/// The service names no profile once a session is over, unless traffic is held.
#[tokio::test]
async fn a_rejected_password_is_not_saved_by_a_later_connection() {
    let (link, listener) = Link::start();
    let a = profile("link-rejected", "a");
    let mut service = Service::accept(&listener, vec![a.clone()]).await;
    link.sign_in(&a, "wrong");
    let request = service.request().await;
    service.reply(request.id, Reply::Ok).await;
    service.status(State::Connecting, &a.id, false).await;
    let status = Status { auth_failed: true, ..Default::default() };
    let event = Event::Status(Box::new(status));
    write_message(&mut service.writer, &ServerMsg::Event { event }).await.unwrap();
    service.status(State::Connecting, &a.id, false).await; // say from vpnctl
    service.status(State::Connected, &a.id, false).await;
    assert_eq!(saved(&a.id).await, None);
}

#[tokio::test]
async fn a_sign_in_that_was_given_up_is_not_saved() {
    let (link, listener) = Link::start();
    let a = profile("link-gave-up", "a");
    let mut service = Service::accept(&listener, vec![a.clone()]).await;
    link.sign_in(&a, "typed");
    let request = service.request().await;
    service.reply(request.id, Reply::Ok).await;
    service.status(State::Connecting, &a.id, false).await;
    assert_eq!(saved(&a.id).await, None);
    let _ = link.tx.send(ToLink::GiveUp);
    tokio::time::sleep(Duration::from_millis(100)).await;
    service.status(State::Connected, &a.id, false).await;
    assert_eq!(saved(&a.id).await, None);
}

#[test]
fn a_remembered_sign_in_is_not_sent_where_more_is_needed_than_it_holds() {
    let saved = Credentials { username: "u".into(), password: Secret("p".into()), ..Default::default() };
    let mut asks = profile("a", "work");
    assert!(enough(&asks, &saved));
    // The settings or the file changed since: sending it again would only fail.
    asks.sign_in_proxy = Some("proxy:3128".into());
    assert!(!enough(&asks, &saved));
    assert!(enough(&asks, &Credentials { proxy_username: "x".into(), ..saved.clone() }));
    asks.sign_in_proxy = None;
    assert!(!enough(&asks, &Credentials::default()));
}

/// A profile whose sign-in goes to the server with this fingerprint.
fn leads_to(id: &str, fingerprint: &str, proxy: Option<&str>) -> ProfileInfo {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": "work", "server": "h:1", "transport": "UDP",
        "needs_credentials": true, "needs_key_passphrase": false,
        "sign_in_to": {"servers": format!("{fingerprint}.example:1194"), "fingerprint": fingerprint},
        "sign_in_proxy": proxy,
    }))
    .unwrap()
}

/// Sign in to `profile` with a password, which the server accepts.
async fn remembered(link: &Link, service: &mut Service, profile: &ProfileInfo) {
    let credentials = Credentials {
        username: "me".into(),
        password: Secret("p".into()),
        proxy_username: "you".into(),
        proxy_password: Secret("q".into()),
        ..Default::default()
    };
    let _ = link.tx.send(ToLink::SignIn { profile: profile.clone(), credentials, remember: true });
    let request = service.request().await;
    service.reply(request.id, Reply::Ok).await;
    service.status(State::Connecting, &profile.id, false).await;
    service.status(State::Connected, &profile.id, false).await;
    assert_eq!(saved(&profile.id).await.as_deref(), Some("p"));
}

/// Connect, and what the user is asked instead of it being sent.
async fn asked(link: &mut Link, profile: &ProfileInfo) -> (Credentials, String) {
    let _ = link.tx.send(ToLink::Connect(profile.clone(), true));
    loop {
        if let ToUi::AskCredentials { known, notice, .. } = link.next().await {
            return (*known, notice.unwrap_or_default());
        }
    }
}

#[tokio::test]
async fn a_saved_password_is_not_sent_to_another_server_or_proxy() {
    let (mut link, listener) = Link::start();
    let a = leads_to("link-moved", "old", Some("proxy.example:3128"));
    let mut service = Service::accept(&listener, vec![a.clone()]).await;
    remembered(&link, &mut service, &a).await;

    // Unchanged, it is sent without asking.
    let _ = link.tx.send(ToLink::Connect(a.clone(), false));
    let Command::Connect { credentials, .. } = service.request().await.command else { panic!("no connect") };
    assert_eq!((credentials.password.0.as_str(), credentials.proxy_password.0.as_str()), ("p", "q"));

    // Another file: another server.
    let replaced = leads_to(&a.id, "new", Some("proxy.example:3128"));
    let (known, notice) = asked(&mut link, &replaced).await;
    assert_eq!((known.username.as_str(), known.password.0.as_str()), ("me", ""));
    assert!(notice.contains("new.example:1194"), "{notice}");

    // Another proxy, same server.
    let proxied = leads_to(&a.id, "old", Some("other.example:3128"));
    let (known, notice) = asked(&mut link, &proxied).await;
    assert_eq!((known.proxy_username.as_str(), known.proxy_password.0.as_str()), ("you", ""));
    assert!(notice.contains("other.example:3128"), "{notice}");

    // The same when the server asks something and the dialog is filled in.
    let question = Challenge { text: "code".into(), echo: false };
    let _ = link.tx.send(ToLink::Ask { profile: replaced, question });
    loop {
        if let ToUi::AskCredentials { known, notice, .. } = link.next().await {
            assert!(known.password.0.is_empty() && notice.is_some());
            break;
        }
    }
}

#[tokio::test]
async fn a_password_saved_without_a_destination_is_asked_for_again() {
    let (mut link, listener) = Link::start();
    let a = leads_to("link-unrecorded", "server", None);
    let credentials = Credentials { username: "me".into(), password: Secret("p".into()), ..Default::default() };
    // As an earlier version saved it.
    keychain::save_unrecorded(&a.id, &credentials).await.unwrap();
    let _service = Service::accept(&listener, vec![a.clone()]).await;
    let (known, notice) = asked(&mut link, &a).await;
    assert_eq!((known.username.as_str(), known.password.0.as_str()), ("me", ""));
    assert!(notice.contains("server.example:1194"), "{notice}");
}

/// A service that is older than a setting cannot read the request at all, and
/// so does not know which one it answers.
#[tokio::test]
async fn settings_an_older_service_cannot_read_are_reported_as_not_saved() {
    let (mut link, listener) = Link::start();
    let mut service = Service::accept(&listener, vec![]).await;
    let _ = link.tx.send(ToLink::SetOptions { profile_id: "p".into(), options: ProfileOptions::default() });
    service.request().await;
    service.reply(0, Reply::Error("malformed request".into())).await;
    loop {
        if let ToUi::OptionsSaved(result) = link.next().await {
            let error = result.unwrap_err();
            assert!(error.contains("older"), "{error}");
            break;
        }
    }
}
