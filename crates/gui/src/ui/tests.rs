use super::*;
use crate::settings::Settings;
use i_slint_backend_testing::ElementHandle;
use slint::Model;
use slint::platform::{Key, WindowEvent};
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use vpnsuite_protocol::SignInTo;

/// A window on the testing backend, wired as in the program.
fn lab(settings: Settings) -> (AppWindow, UnboundedReceiver<ToLink>) {
    thread_local!(static BACKEND: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
    if !BACKEND.replace(true) {
        i_slint_backend_testing::init_no_event_loop();
    }
    let window = AppWindow::new().unwrap();
    wire(&window);
    let (tx, rx) = unbounded_channel();
    let kept = window.clone_strong();
    UI.set(Some(Ui::new(window, tx, settings, None)));
    kept.show().unwrap();
    (kept, rx)
}

fn profile(id: &str, name: &str, needs_credentials: bool) -> ProfileInfo {
    serde_json::from_value(serde_json::json!({
        "id": id, "name": name, "server": "h:1", "transport": "UDP",
        "needs_credentials": needs_credentials, "needs_key_passphrase": false,
    }))
    .unwrap()
}

fn status(state: State, id: &str) -> Status {
    Status { state, profile_id: Some(id.into()), profile_name: Some("work".into()), ..Default::default() }
}

fn update(update: ToUi) {
    with_ui(|ui| ui.update(update)).unwrap();
}

fn snapshot(profiles: Vec<ProfileInfo>, status: Status) {
    update(ToUi::Snapshot { status: Box::new(status), profiles, logs: vec![], telemetry: vec![] });
}

fn event(status: Status) {
    update(ToUi::Event(Event::Status(Box::new(status))));
}

fn sent(rx: &mut UnboundedReceiver<ToLink>) -> Vec<ToLink> {
    std::iter::from_fn(|| rx.try_recv().ok()).collect()
}

fn press(window: &AppWindow, key: impl Into<SharedString>) {
    let text = key.into();
    window.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    window.window().dispatch_event(WindowEvent::KeyReleased { text });
}

fn labelled(window: &AppWindow, label: &str) -> bool {
    ElementHandle::find_by_accessible_label(window, label).next().is_some()
}

#[test]
fn states_are_shown_and_announced() {
    let (window, mut rx) = lab(Settings::default());
    let state = window.global::<AppState>();
    snapshot(vec![profile("a", "work", false)], Status::default());
    assert_eq!(state.get_phase(), Phase::Disconnected);
    assert!(labelled(&window, "Connect to work") && labelled(&window, "Options for work"));
    assert!(sent(&mut rx).is_empty(), "nothing connects by itself");

    event(status(State::Connecting, "a"));
    event(status(State::Blocked, "a"));
    assert_eq!(state.get_phase_name(), "Blocked");
    assert!(labelled(&window, "Connect again") && labelled(&window, "Use the normal connection"));
    let notes: Vec<_> = sent(&mut rx)
        .into_iter()
        .filter_map(|r| match r {
            ToLink::Notify(note) => Some(note.title),
            _ => None,
        })
        .collect();
    assert_eq!(notes, ["VPN connection lost"]);

    // The button of the notification connects again, and only while blocked.
    update(ToUi::Answered(Answer::Act(Action::ConnectAgain)));
    assert!(matches!(sent(&mut rx)[..], [ToLink::Connect(_, false)]));
    update(ToUi::Answered(Answer::Act(Action::Resume)));
    assert!(sent(&mut rx).is_empty());
}

#[test]
fn notifications_can_be_turned_off() {
    let (_window, mut rx) = lab(Settings { notifications: false, ..Default::default() });
    snapshot(vec![], status(State::Blocked, "a"));
    assert!(!sent(&mut rx).iter().any(|r| matches!(r, ToLink::Notify(_))));
}

#[test]
fn the_sign_in_dialog_forgets_secrets_and_escape_closes_it() {
    let (window, mut rx) = lab(Settings::default());
    let state = window.global::<AppState>();
    let a = profile("a", "work", true);
    snapshot(vec![a.clone()], Status::default());
    let known = Credentials { username: "me".into(), password: Secret("hunter2".into()), ..Default::default() };
    let ask = || ToUi::AskCredentials {
        profile: Box::new(a.clone()),
        known: Box::new(known.clone()),
        question: None,
        saved: false,
        notice: None,
    };

    update(ask());
    assert!(state.get_asking() && state.get_remember());
    state.invoke_submit_credentials();
    assert_eq!((state.get_password().as_str(), state.get_asking()), ("", false));
    let requests = sent(&mut rx);
    let [ToLink::SignIn { credentials, remember: true, .. }] = &requests[..] else { panic!("no sign-in") };
    assert_eq!(credentials.password.0, "hunter2");

    update(ask());
    press(&window, Key::Escape);
    assert_eq!((state.get_password().as_str(), state.get_asking()), ("", false));
    assert!(matches!(sent(&mut rx)[..], [ToLink::GiveUp]), "nothing but giving up");
}

#[test]
fn a_password_is_not_sent_where_the_open_dialog_did_not_name() {
    let (window, mut rx) = lab(Settings::default());
    let state = window.global::<AppState>();
    let to = |fingerprint: &str| {
        let mut p = profile("a", "work", true);
        let servers = format!("{fingerprint}.example:1194");
        p.sign_in_to = Some(Box::new(SignInTo { servers, fingerprint: fingerprint.into() }));
        p
    };
    snapshot(vec![to("old")], Status::default());
    let known = Credentials { username: "me".into(), password: Secret("hunter2".into()), ..Default::default() };
    let (profile, known) = (Box::new(to("old")), Box::new(known));
    update(ToUi::AskCredentials { profile, known, question: None, saved: false, notice: None });
    sent(&mut rx);

    // Somebody else replaces the file while the dialog is open.
    update(ToUi::Event(Event::Profiles(vec![to("new")])));
    state.invoke_submit_credentials();
    assert!(sent(&mut rx).is_empty(), "sent to the new server");
    assert!(state.get_asking() && state.get_password().is_empty());
    assert!(state.get_asking_error().contains("new.example:1194"), "{}", state.get_asking_error());
}

#[test]
fn keys_do_not_reach_what_is_behind_a_dialog() {
    let (window, mut rx) = lab(Settings::default());
    let state = window.global::<AppState>();
    let a = profile("a", "work", true);
    snapshot(vec![a.clone()], Status::default());
    update(ToUi::AskCredentials {
        profile: Box::new(a),
        known: Box::default(),
        question: None,
        saved: false,
        notice: None,
    });
    // Go round the dialog with Tab and press everything that takes the focus,
    // except that a press which closes the dialog ends the test of that round.
    for tabs in 0..12 {
        state.set_asking(true);
        for _ in 0..tabs {
            press(&window, Key::Tab);
        }
        press(&window, " ");
    }
    let behind = sent(&mut rx).into_iter().filter(|r| !matches!(r, ToLink::SignIn { .. } | ToLink::GiveUp)).count();
    assert_eq!(behind, 0);
    assert_eq!(window.get_view(), 0);
}

#[test]
fn keyboard_shortcuts_change_the_view() {
    let (window, _rx) = lab(Settings::default());
    snapshot(vec![], Status::default());
    let control: SharedString = Key::Control.into();
    window.window().dispatch_event(WindowEvent::KeyPressed { text: control.clone() });
    press(&window, "3");
    assert_eq!(window.get_view(), 2);
    press(&window, "5");
    assert_eq!(window.get_view(), 4);
    window.window().dispatch_event(WindowEvent::KeyReleased { text: control });
    assert!(labelled(&window, "Theme"));
}

#[test]
fn pause_lengths_are_sent_and_extended() {
    let (window, mut rx) = lab(Settings { pause_choice: 2, ..Default::default() });
    let state = window.global::<AppState>();
    assert_eq!((state.get_pause_default(), state.get_pause_label().as_str()), (900, "Pause for 15 min"));
    snapshot(
        vec![profile("a", "work", false)],
        Status { pause_remaining_secs: Some(100), ..status(State::Paused, "a") },
    );
    sent(&mut rx);
    let pauses = |rx: &mut UnboundedReceiver<ToLink>| -> Vec<u64> {
        sent(rx)
            .into_iter()
            .filter_map(|r| match r {
                ToLink::Command(Command::Pause { duration_secs, .. }) => duration_secs,
                _ => None,
            })
            .collect()
    };
    state.invoke_extend_pause(900);
    state.invoke_pause_custom("2h".into());
    state.invoke_pause_custom("soon".into());
    assert_eq!(pauses(&mut rx), [1000, 7200]);
    assert!(!state.get_custom_pause_error().is_empty());
    // Never more than a day.
    event(Status { pause_remaining_secs: Some(MAX_PAUSE_SECS), ..status(State::Paused, "a") });
    state.invoke_extend_pause(900);
    assert_eq!(pauses(&mut rx), [MAX_PAUSE_SECS]);
}

#[test]
fn the_last_profile_is_connected_on_start_only_once_and_only_when_asked() {
    for (wanted, state, connects) in
        [(true, State::Disconnected, 1), (false, State::Disconnected, 0), (true, State::Blocked, 0)]
    {
        let settings = Settings { connect_on_launch: wanted, last_profile: Some("a".into()), ..Default::default() };
        let (_window, mut rx) = lab(settings);
        for _ in 0..2 {
            snapshot(vec![profile("a", "work", false)], Status { state, ..Default::default() });
        }
        let found = sent(&mut rx).iter().filter(|r| matches!(r, ToLink::Connect(_, true))).count();
        assert_eq!(found, connects, "{wanted} {state:?}");
    }
}

// After a restart of the computer or the service, what was protected is blocked
// instead of disconnected, and that must not stop the connect the user asked for.
#[test]
fn the_last_profile_is_connected_on_start_also_where_it_is_blocked() {
    for (blocked, auth_failed, connects) in [("a", false, 1), ("b", false, 0), ("a", true, 0)] {
        let settings = Settings { connect_on_launch: true, last_profile: Some("a".into()), ..Default::default() };
        let (_window, mut rx) = lab(settings);
        let profiles = vec![profile("a", "work", false), profile("b", "home", false)];
        snapshot(profiles, Status { auth_failed, ..status(State::Blocked, blocked) });
        let found = sent(&mut rx).iter().filter(|r| matches!(r, ToLink::Connect(p, true) if p.id == "a")).count();
        assert_eq!(found, connects, "blocked on {blocked}, auth failed: {auth_failed}");
    }
}

#[test]
fn another_profile_can_be_chosen_while_connected() {
    let (window, mut rx) = lab(Settings::default());
    // Tall enough for all of it: what is scrolled out of sight is not found.
    window.window().set_size(slint::LogicalSize::new(400., 2000.));
    let profiles = vec![profile("a", "work", false), profile("b", "home", false)];
    snapshot(profiles, status(State::Connected, "a"));
    settle();
    assert!(labelled(&window, "Connect to home"), "the other one is offered");
    assert!(!labelled(&window, "Connect to work"), "not the one in use");
    window.global::<AppState>().invoke_connect(row(&profile("b", "home", false)));
    assert!(sent(&mut rx).iter().any(|r| matches!(r, ToLink::Connect(p, false) if p.id == "b")));
}

#[test]
fn without_a_tray_closing_ends_the_program() {
    let (_window, _rx) = lab(Settings::default());
    update(ToUi::TrayHost(false));
    assert!(!with_ui(|ui| ui.stays_on_close()).unwrap());
}

#[test]
fn messages_say_what_to_do() {
    let (window, _rx) = lab(Settings::default());
    let state = window.global::<AppState>();
    snapshot(vec![profile("a", "work", false)], Status::default());
    let failed =
        Status { last_error: Some("the server cannot be found or reached".into()), ..status(State::Connecting, "a") };
    event(failed);
    assert_eq!(state.get_error_kind(), 0);
    assert!(state.get_error().contains("Check your internet connection"), "{}", state.get_error());
    assert!(labelled(&window, "Show the logs"));
    update(ToUi::Message(Kind::Info, "\"x\" was imported.".into()));
    assert_eq!((state.get_error_kind(), state.get_error().as_str()), (2, "\"x\" was imported."));
    assert!(!labelled(&window, "Show the logs"));
}

#[test]
fn the_log_can_be_searched() {
    let (window, _rx) = lab(Settings::default());
    let state = window.global::<AppState>();
    let line = |seq, message: &str| LogLine {
        seq,
        unix_ms: 1_772_370_309_000,
        severity: vpnsuite_protocol::Severity::Info,
        message: message.into(),
    };
    update(ToUi::Event(Event::Logs(vec![line(1, "Connected"), line(2, "Paused")])));
    state.set_log_search("PAUS".into());
    state.invoke_log_search_changed();
    assert_eq!(state.get_logs().row_count(), 1);
    let copied = state.invoke_log_text();
    assert!(copied.contains("Paused") && !copied.contains("Connected") && copied.starts_with("2026-"), "{copied}");
    state.set_log_search("".into());
    state.invoke_log_search_changed();
    assert_eq!(state.get_logs().row_count(), 2);
}

#[test]
fn the_tray_menu_fits_the_state() {
    let profiles = [profile("a", "work", false)];
    let menu = |state, left| {
        tray_menu(&Status { state, pause_remaining_secs: left, ..Default::default() }, &profiles, Some("a"))
    };
    let idle = menu(State::Disconnected, None);
    assert_eq!((idle.connect_label.as_str(), idle.can_connect, idle.can_disconnect), ("Connect to work", true, false));
    let blocked = menu(State::Blocked, None);
    assert_eq!(blocked.connect_label, "Connect again");
    assert_eq!(blocked.disconnect_label, "Stop blocking (unprotected)");
    let up = menu(State::Connected, None);
    // Another profile can be chosen, which switches to it.
    assert!(up.can_pause && up.can_connect && !up.can_extend && up.connect_label.is_empty());
    assert!(!menu(State::Disconnecting, None).can_connect);
    assert!(menu(State::Paused, Some(9)).can_extend && !menu(State::Paused, None).can_extend);
    assert_eq!(tray_menu(&Status::default(), &profiles, Some("gone")).connect_label, "");
}

#[test]
fn leak_reports_do_not_call_an_open_connection_safe() {
    let mut report =
        LeakReport { ipv4: Egress::Direct("eth0".into()), ipv6: Egress::Unreachable, dns: vec![], problems: vec![] };
    let (summary, lines, bad) = leak_text(&report, State::Paused);
    assert!(summary.contains("not protected") && !bad, "{summary}");
    assert!(lines.contains("IPv4 traffic goes outside the VPN, through eth0"), "{lines}");
    assert!(leak_text(&report, State::Disconnected).0.contains("not protected"));
    assert!(leak_text(&report, State::Connecting).0.contains("not protected"));
    report.problems.push("something leaks".into());
    let (summary, lines, bad) = leak_text(&report, State::Connected);
    assert!(bad && summary == "1 problem found." && lines.starts_with("Problem: Something leaks"), "{lines}");
}

#[test]
fn shortcuts_work_again_after_the_sign_in_dialog() {
    let (window, _rx) = lab(Settings::default());
    snapshot(vec![profile("a", "work", true)], Status::default());
    let control = |key: &str| {
        window.window().dispatch_event(WindowEvent::KeyPressed { text: Key::Control.into() });
        press(&window, key);
        window.window().dispatch_event(WindowEvent::KeyReleased { text: Key::Control.into() });
    };
    control("2");
    assert_eq!(window.get_view(), 1);
    update(ToUi::AskCredentials {
        profile: Box::new(profile("a", "work", true)),
        known: Box::default(),
        question: None,
        saved: false,
        notice: None,
    });
    press(&window, Key::Escape);
    assert!(!window.global::<AppState>().get_asking(), "Escape closes it");
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(20)); // change handlers run
    control("3");
    assert_eq!(window.get_view(), 2);
}

/// The smallest window the program allows.
fn smallest(window: &AppWindow) {
    window.window().set_size(slint::LogicalSize::new(340., 520.));
    settle();
}

/// Let change handlers run, and views finish scrolling.
fn settle() {
    for _ in 0..3 {
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(300));
    }
}

/// Whether the one control with this name lies wholly in the smallest window,
/// above the row that changes the view.
fn in_reach(window: &AppWindow, label: &str) -> bool {
    // What is scrolled out of sight is not found at all.
    let Some(element) = ElementHandle::find_by_accessible_label(window, label).next() else { return false };
    let (at, size) = (element.absolute_position(), element.size());
    at.x >= 0. && at.x + size.width <= 340. && at.y >= 52. && at.y + size.height <= 520. - 62.
}

#[test]
fn the_log_buttons_fit_the_smallest_window() {
    let (window, _rx) = lab(Settings { view: 3, ..Default::default() });
    smallest(&window);
    for label in ["Copy", "Export", "Diagnostics"] {
        assert!(in_reach(&window, label), "{label}");
    }
}

#[test]
fn tab_scrolls_to_what_the_smallest_window_cuts_off() {
    let (window, _rx) = lab(Settings::default());
    smallest(&window);
    let profiles = (0..8).map(|i| profile(&format!("p{i}"), &format!("vpn{i}"), false)).collect();
    snapshot(profiles, Status::default());
    settle();
    let last = "Connect to vpn7";
    assert!(!in_reach(&window, last), "the list is longer than the window");
    // Forward until it is there, then back to the first. Both would take more
    // presses than this if the view did not follow the focus.
    let follows = |key: Key, label: &str| {
        (0..24).any(|_| {
            press(&window, key);
            settle();
            in_reach(&window, label)
        })
    };
    assert!(follows(Key::Tab, last));
    assert!(follows(Key::Backtab, "Connect to vpn0"));
}

#[test]
fn a_blocked_session_with_its_error_can_be_left_in_the_smallest_window() {
    let (window, mut rx) = lab(Settings::default());
    smallest(&window);
    snapshot(vec![profile("a", "work", false)], status(State::Connected, "a"));
    let error = Some("the VPN engine stopped unexpectedly".into());
    event(Status { last_error: error, ..status(State::Blocked, "a") });
    settle();
    sent(&mut rx);
    let leave = "Use the normal connection";
    let there = (0..12).any(|_| {
        press(&window, Key::Tab);
        settle();
        in_reach(&window, leave)
    });
    assert!(there);
}

#[test]
fn escape_leaves_rename_and_delete_and_the_safe_answer_has_the_focus() {
    let (window, mut rx) = lab(Settings::default());
    snapshot(vec![profile("a", "work", false)], Status::default());
    sent(&mut rx);
    let click = |label: &str| {
        ElementHandle::find_by_accessible_label(&window, label).next().expect(label).invoke_accessible_default_action();
        settle();
    };
    click("Options for work");
    click("Rename");
    // The old name is selected, so typing replaces it.
    press(&window, "x");
    press(&window, Key::Return);
    settle();
    let renamed = sent(&mut rx);
    assert!(matches!(&renamed[..], [ToLink::Command(Command::RenameProfile { name, .. })] if name == "x"));
    // The focus is back on the menu button.
    press(&window, " ");
    settle();
    click("Rename");
    press(&window, Key::Escape);
    settle();
    assert!(!labelled(&window, "Save") && sent(&mut rx).is_empty());
    click("Options for work");
    click("Delete");
    press(&window, " "); // keeps it
    settle();
    assert!(!labelled(&window, "Keep") && sent(&mut rx).is_empty());
}

#[test]
fn enter_goes_through_every_field_of_the_sign_in() {
    let (window, mut rx) = lab(Settings::default());
    let mut a = profile("a", "work", true);
    a.needs_key_passphrase = true;
    snapshot(vec![a.clone()], Status::default());
    let question = Some(Challenge { text: "Code".into(), echo: true });
    update(ToUi::AskCredentials {
        profile: Box::new(a),
        known: Box::default(),
        question: None,
        saved: false,
        notice: None,
    });
    with_ui(|ui| ui.ask(&ui.profiles[0].clone(), Credentials::default(), "", Asking::SignIn, question)).unwrap();
    settle();
    for typed in ["u", "p", "k", "c"] {
        press(&window, typed);
        press(&window, Key::Return);
        settle();
    }
    let requests = sent(&mut rx);
    let [ToLink::SignIn { credentials, .. }] = &requests[..] else { panic!("no sign-in") };
    let secrets = [&credentials.password, &credentials.key_passphrase].map(|s| s.0.as_str());
    assert_eq!((credentials.username.as_str(), secrets), ("u", ["p", "k"]));
    assert_eq!(credentials.response.as_ref().map(|c| c.0.as_str()), Some("c"));
}

#[test]
fn the_settings_of_a_profile_are_shown_checked_and_saved() {
    let (window, mut rx) = lab(Settings::default());
    window.window().set_size(slint::LogicalSize::new(400., 2000.));
    let state = window.global::<AppState>();
    let mut a = profile("a", "work", false);
    a.options = ProfileOptions { mtu: Some(1400), block_local_network: true, ..Default::default() };
    snapshot(vec![a], Status::default());
    settle();
    sent(&mut rx);
    state.invoke_edit_options("a".into());
    settle();
    assert!(state.get_editing() && labelled(&window, "Name servers"));
    assert_eq!((state.get_option_mtu().as_str(), state.get_option_block_local()), ("1400", true));

    // What cannot be right is said here, and nothing is sent.
    for (dns, mtu) in [("router", ""), ("127.0.0.1", ""), ("", "9"), ("", "big")] {
        state.set_option_dns(dns.into());
        state.set_option_mtu(mtu.into());
        state.invoke_save_options();
        assert!(!state.get_option_error().is_empty() && sent(&mut rx).is_empty(), "{dns} {mtu}");
    }
    state.set_option_dns("10.0.0.1, 10.0.0.2".into());
    state.set_option_mtu("".into());
    state.set_option_protocol(2);
    state.invoke_save_options();
    let requests = sent(&mut rx);
    let [ToLink::SetOptions { profile_id, options }] = &requests[..] else { panic!("not sent") };
    assert_eq!((profile_id.as_str(), options.dns.len(), options.mtu), ("a", 2, None));
    assert_eq!((options.transport, options.block_local_network), (Some(Transport::Tcp), true));

    // A refusal of the service keeps the page open; success closes it.
    update(ToUi::OptionsSaved(Err("No".into())));
    assert!(state.get_editing() && state.get_option_error() == "No" && !state.get_option_saving());
    state.invoke_reset_options();
    let requests = sent(&mut rx);
    assert!(matches!(&requests[..], [ToLink::SetOptions { options, .. }] if options.is_default()));
    update(ToUi::OptionsSaved(Ok(())));
    assert!(!state.get_editing());

    state.invoke_edit_options("a".into());
    settle();
    press(&window, Key::Escape);
    assert!(!state.get_editing() && sent(&mut rx).is_empty(), "Escape leaves it");
}

#[test]
fn a_profile_offers_its_public_key_and_another_file() {
    let (window, mut rx) = lab(Settings::default());
    window.window().set_size(slint::LogicalSize::new(400., 2000.));
    let state = window.global::<AppState>();
    let mut a = profile("a", "work", false);
    a.public_key = Some("hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=".into());
    snapshot(vec![a], Status::default());
    settle();
    sent(&mut rx);
    state.invoke_edit_options("a".into());
    settle();
    assert!(labelled(&window, "Public key"));
    assert_eq!(state.get_editing_for().public_key.len(), 44);
    state.invoke_close_options();
    state.invoke_replace(state.get_editing_for());
    assert!(matches!(&sent(&mut rx)[..], [ToLink::Replace(id)] if id == "a"));
}

#[test]
fn a_proxy_that_asks_gets_its_own_name_and_password() {
    let (window, mut rx) = lab(Settings::default());
    window.window().set_size(slint::LogicalSize::new(400., 2000.));
    let state = window.global::<AppState>();
    let mut a = profile("a", "work", true);
    a.sign_in_proxy = Some("proxy.example:3128".into());
    snapshot(vec![a.clone()], Status::default());
    settle();
    sent(&mut rx);
    update(ToUi::AskCredentials {
        profile: Box::new(a),
        known: Box::default(),
        question: None,
        saved: false,
        notice: None,
    });
    settle();
    assert!(labelled(&window, "Proxy username") && labelled(&window, "Proxy password"));
    state.set_username("alice".into());
    state.set_password("one".into());
    state.set_proxy_username("bob".into());
    state.set_proxy_password("two".into());
    state.invoke_submit_credentials();
    let requests = sent(&mut rx);
    let [ToLink::SignIn { credentials, .. }] = &requests[..] else { panic!("not sent") };
    assert_eq!((credentials.username.as_str(), credentials.password.0.as_str()), ("alice", "one"));
    assert_eq!((credentials.proxy_username.as_str(), credentials.proxy_password.0.as_str()), ("bob", "two"));
    assert!(state.get_proxy_password().is_empty(), "not kept in the window");

    // Refused: asked again with both names still there.
    settle(); // the first dialog goes
    event(status(State::Connecting, "a"));
    let error = Some("the HTTP proxy rejected the username or password".into());
    event(Status { auth_failed: true, last_error: error, ..status(State::Disconnected, "a") });
    assert!(state.get_asking());
    assert_eq!((state.get_username().as_str(), state.get_proxy_username().as_str()), ("alice", "bob"));

    // Enter after the password goes on to the proxy's, and does not send.
    settle();
    sent(&mut rx);
    press(&window, "x");
    press(&window, Key::Return);
    assert!(state.get_asking() && sent(&mut rx).is_empty());
    press(&window, "y");
    press(&window, Key::Return);
    let requests = sent(&mut rx);
    let [ToLink::SignIn { credentials, .. }] = &requests[..] else { panic!("not sent") };
    assert_eq!((credentials.password.0.as_str(), credentials.proxy_password.0.as_str()), ("x", "y"));
}

#[test]
fn the_keyboard_reaches_the_end_of_the_settings_in_the_smallest_window() {
    let (window, _rx) = lab(Settings::default());
    smallest(&window);
    snapshot(vec![profile("a", "work", false)], Status::default());
    settle();
    window.global::<AppState>().invoke_edit_options("a".into());
    settle();
    // The dialog covers the row that changes the view, so all the window counts.
    let reached = (0..24).any(|_| {
        press(&window, Key::Tab);
        settle();
        ElementHandle::find_by_accessible_label(&window, "Save")
            .next()
            .is_some_and(|save| save.absolute_position().y + save.size().height <= 520.)
    });
    assert!(reached);
}

#[test]
fn a_refusal_of_the_settings_shows_next_to_the_button() {
    let (window, _rx) = lab(Settings::default());
    smallest(&window);
    snapshot(vec![profile("a", "work", false)], Status::default());
    settle();
    let state = window.global::<AppState>();
    state.invoke_edit_options("a".into());
    settle();
    state.set_option_mtu("12".into());
    // Back from the first field: the button that removes, then Save.
    for _ in 0..2 {
        press(&window, Key::Backtab);
        settle();
    }
    press(&window, " ");
    settle();
    // The dialog covers the row that changes the view, so all the window counts.
    let error = state.get_option_error();
    let shown = ElementHandle::find_by_accessible_label(&window, &error).next();
    let shown = shown.map(|e| (e.absolute_position().y, e.size().height));
    assert!(!error.is_empty() && shown.is_some_and(|(y, h)| y >= 0. && y + h <= 520.), "{error:?} {shown:?}");
}

#[test]
fn every_tab_in_a_dialog_lands_on_a_control() {
    let (window, _rx) = lab(Settings::default());
    snapshot(vec![], Status::default());
    // About has one control, so Tab stays on it.
    for tabs in 0..3 {
        ElementHandle::find_by_accessible_label(&window, "About").next().unwrap().invoke_accessible_default_action();
        settle();
        for _ in 0..tabs {
            press(&window, Key::Tab);
        }
        press(&window, Key::Return);
        settle();
        assert!(!labelled(&window, "Close"), "after {tabs} times Tab");
    }
}

#[test]
fn the_public_key_is_shown_whole_and_can_be_copied() {
    let (window, _rx) = lab(Settings::default());
    smallest(&window);
    let key = "NotARealPublicKeyNotARealPublicKeyNotAReal0=";
    let mut a = profile("a", "work", false);
    a.public_key = Some(key.into());
    snapshot(vec![a], Status::default());
    settle();
    window.global::<AppState>().invoke_edit_options("a".into());
    settle();
    // Too long for one line of the smallest window.
    let shown = ElementHandle::find_by_accessible_label(&window, "Public key").next().unwrap();
    assert!(shown.size().height > 24., "{:?}", shown.size());
    ElementHandle::find_by_accessible_label(&window, "Copy the public key")
        .next()
        .unwrap()
        .invoke_accessible_default_action();
    // Pasted into the field that has the focus.
    let control: SharedString = Key::Control.into();
    window.window().dispatch_event(WindowEvent::KeyPressed { text: control.clone() });
    press(&window, "v");
    window.window().dispatch_event(WindowEvent::KeyReleased { text: control });
    assert_eq!(window.global::<AppState>().get_option_dns(), key);
}

#[test]
fn the_keyboard_keeps_its_place_after_replace_from_file() {
    // However many Tabs the menu of the profile is away.
    let (window, mut rx) = (1..10)
        .find_map(|tabs| {
            let (window, rx) = lab(Settings::default());
            window.window().set_size(slint::LogicalSize::new(400., 2000.));
            snapshot(vec![profile("a", "work", false)], Status::default());
            settle();
            for _ in 0..tabs {
                press(&window, Key::Tab);
            }
            press(&window, Key::Return);
            settle();
            labelled(&window, "Replace from file").then_some((window, rx))
        })
        .expect("the profile's menu by keyboard");
    sent(&mut rx);
    // Settings, then Replace from file
    for _ in 0..2 {
        press(&window, Key::Tab);
    }
    press(&window, Key::Return);
    settle();
    assert!(matches!(&sent(&mut rx)[..], [ToLink::Replace(id)] if id == "a"));
    let control: SharedString = Key::Control.into();
    window.window().dispatch_event(WindowEvent::KeyPressed { text: control.clone() });
    press(&window, "3");
    window.window().dispatch_event(WindowEvent::KeyReleased { text: control });
    assert_eq!(window.get_view(), 2, "the shortcuts still work");
}

#[test]
fn a_wrong_passphrase_is_said_in_plain_words() {
    let (window, _rx) = lab(Settings::default());
    update(ToUi::Message(Kind::Error, "PKey::parse_pem: error:1C800064:Provider routines::bad decrypt".into()));
    assert_eq!(window.global::<AppState>().get_error(), "The private key passphrase is wrong.");
}

#[test]
fn a_new_message_is_scrolled_into_view() {
    let (window, _rx) = lab(Settings::default());
    smallest(&window);
    snapshot((0..8).map(|i| profile(&format!("p{i}"), &format!("vpn{i}"), false)).collect(), Status::default());
    settle();
    let reached = (0..24).any(|_| {
        press(&window, Key::Tab);
        settle();
        in_reach(&window, "Connect to vpn7")
    });
    assert!(reached && !in_reach(&window, "Connect to vpn0"));
    update(ToUi::Message(Kind::Error, "something failed".into()));
    settle();
    assert!(in_reach(&window, "Dismiss"));
}

#[test]
fn a_profile_from_a_link_is_saved_only_after_it_was_shown() {
    let (window, mut rx) = lab(Settings::default());
    window.window().set_size(slint::LogicalSize::new(400., 2000.));
    snapshot(vec![], Status::default());
    let state = window.global::<AppState>();
    state.set_service_available(true);
    settle();
    sent(&mut rx);
    assert!(labelled(&window, "Import from a link"));
    let downloaded = || {
        Box::new(vpnsuite_fetch::Downloaded {
            from: "files.example".into(),
            servers: vec!["vpn.example:1194".into()],
            details: vec![],
            weaknesses: vec![],
            name: "office".into(),
            config: vpnsuite_protocol::Secret("remote vpn.example".into()),
        })
    };
    state.invoke_open_link();
    state.set_link_url("https://files.example/office.ovpn".into());
    state.invoke_download_link();
    let requests = sent(&mut rx);
    let [ToLink::Download { number, url }] = &requests[..] else { panic!("no download") };
    assert_eq!(url, "https://files.example/office.ovpn");

    // The answer to a download that was given up is dropped.
    state.invoke_close_link();
    update(ToUi::Downloaded(*number, Ok(downloaded())));
    state.invoke_import_link();
    assert!(!state.get_linking() && state.get_link_found().is_empty() && sent(&mut rx).is_empty());

    state.invoke_open_link();
    state.set_link_url("https://files.example/office.ovpn".into());
    state.invoke_download_link();
    let requests = sent(&mut rx);
    let [ToLink::Download { number, .. }] = &requests[..] else { panic!("no download") };
    update(ToUi::Downloaded(*number, Ok(downloaded())));
    settle();
    assert!(state.get_link_found().contains("vpn.example:1194") && labelled(&window, "Import"));
    assert!(sent(&mut rx).is_empty(), "nothing is saved yet");
    state.invoke_import_link();
    let requests = sent(&mut rx);
    assert!(matches!(&requests[..], [ToLink::Command(Command::ImportProfile { name, .. })] if name == "office"));
    assert!(!state.get_linking());
}

#[test]
fn listed_networks_are_entered_checked_and_warned_about() {
    let (window, mut rx) = lab(Settings::default());
    window.window().set_size(slint::LogicalSize::new(400., 2000.));
    let state = window.global::<AppState>();
    snapshot(vec![profile("a", "work", false)], Status::default());
    settle();
    sent(&mut rx);
    state.invoke_edit_options("a".into());
    settle();
    assert!(labelled(&window, "Networks outside the VPN") && labelled(&window, "Only these networks in the VPN"));

    for (outside, only) in [("printer", ""), ("0.0.0.0/0", ""), ("10.0.0.0/8", "192.168.0.0/16"), ("", "::/0")] {
        state.set_option_outside(outside.into());
        state.set_option_only(only.into());
        state.invoke_save_options();
        assert!(!state.get_option_error().is_empty() && sent(&mut rx).is_empty(), "{outside} {only}");
    }
    state.set_option_only("".into());
    state.set_option_outside("192.0.2.7, 2001:db8::/32".into());
    state.invoke_save_options();
    let requests = sent(&mut rx);
    let [ToLink::SetOptions { options, .. }] = &requests[..] else { panic!("not sent") };
    let listed: Vec<_> = options.outside_vpn.iter().map(ToString::to_string).collect();
    assert_eq!(listed, ["192.0.2.7/32", "2001:db8::/32"]);

    // Said wherever the profile is offered, and shown when editing again.
    let mut a = profile("a", "work", false);
    a.options = options.clone();
    update(ToUi::Event(Event::Profiles(vec![a])));
    update(ToUi::OptionsSaved(Ok(())));
    assert!(state.get_profiles().row_data(0).unwrap().weakness.contains("outside this VPN"));
    state.invoke_edit_options("a".into());
    assert_eq!(state.get_option_outside(), "192.0.2.7/32, 2001:db8::/32");
}
