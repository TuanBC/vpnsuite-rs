use super::*;
use crate::settings::Settings;
use i_slint_backend_testing::ElementHandle;
use slint::platform::{Key, WindowEvent};
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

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
    assert!(matches!(sent(&mut rx)[..], [ToLink::Connect(_)]));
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
    let ask =
        || ToUi::AskCredentials { profile: a.clone(), known: Box::new(known.clone()), question: None, saved: false };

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
fn keys_do_not_reach_what_is_behind_a_dialog() {
    let (window, mut rx) = lab(Settings::default());
    let state = window.global::<AppState>();
    let a = profile("a", "work", true);
    snapshot(vec![a.clone()], Status::default());
    update(ToUi::AskCredentials { profile: a, known: Box::default(), question: None, saved: false });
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
        let found = sent(&mut rx).iter().filter(|r| matches!(r, ToLink::Connect(_))).count();
        assert_eq!(found, connects, "{wanted} {state:?}");
    }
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
    assert!(up.can_pause && !up.can_connect && !up.can_extend && up.connect_label.is_empty());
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
        profile: profile("a", "work", true),
        known: Box::default(),
        question: None,
        saved: false,
    });
    press(&window, Key::Escape);
    assert!(!window.global::<AppState>().get_asking(), "Escape closes it");
    i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(20)); // change handlers run
    control("3");
    assert_eq!(window.get_view(), 2);
}
