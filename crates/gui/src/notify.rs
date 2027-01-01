//! Desktop notifications: what is worth one, and how it is shown.

use std::time::Duration;
use vpnsuite_protocol::time::human_duration;
use vpnsuite_protocol::{State, Status};

/// How long a connection may be re-established before it is worth a word.
const SLOW_RECONNECT: Duration = Duration::from_secs(20);
/// How long before the end of a timed pause to say so.
const PAUSE_WARNING: Duration = Duration::from_secs(60);
/// How far apart two reports of the end of one pause may be.
const PAUSE_JITTER: Duration = Duration::from_secs(3);
/// Shorter pauses end without a warning.
const WARNED_PAUSE: Duration = Duration::from_secs(120);
/// How often to remind of a pause without an end.
const REMINDER: Duration = Duration::from_secs(30 * 60);

/// What a button of a notification does. None of them opens unprotected traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    ConnectAgain,
    Resume,
}

impl Action {
    pub fn key(self) -> &'static str {
        match self {
            Self::ConnectAgain => "connect",
            Self::Resume => "resume",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ConnectAgain => "Connect again",
            Self::Resume => "Resume",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        [Self::ConnectAgain, Self::Resume].into_iter().find(|a| a.key() == key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub title: String,
    pub body: String,
    pub action: Option<Action>,
    /// Only news for someone who does not see the window.
    pub only_unseen: bool,
}

fn note(title: &str, body: impl Into<String>, action: Option<Action>) -> Option<Note> {
    Some(Note { title: title.into(), body: body.into(), action, only_unseen: false })
}

#[derive(Debug, Clone, Copy)]
struct Pause {
    since: Duration,
    ends: Option<Duration>,
    warned: bool,
    reminders: u32,
}

/// Follows the status and says what is news. Times are since any fixed moment.
#[derive(Debug, Default)]
pub struct Watcher {
    state: State,
    reconnecting_since: Option<Duration>,
    told_slow: bool,
    /// Told that an attempt that goes on has failed at least once.
    told_retrying: bool,
    pause: Option<Pause>,
}

impl Watcher {
    pub fn status(&mut self, status: &Status, now: Duration) -> Option<Note> {
        // A step on the way: what is news is where it ends, seen from where it began.
        if status.state == State::Disconnecting {
            self.pause = None;
            self.reconnecting_since = None;
            return None;
        }
        let previous = std::mem::replace(&mut self.state, status.state);
        let name = status.profile_name.as_deref().unwrap_or("the VPN");

        let pause = self.pause;
        if status.state == State::Paused {
            let ends = status.pause_remaining_secs.map(|s| now + Duration::from_secs(s));
            match &mut self.pause {
                // Another length counts as a new pause; the same one goes on.
                // The service gives whole seconds, so the end moves a little.
                Some(p) if p.ends.zip(ends).map_or(p.ends == ends, |(a, b)| a.abs_diff(b) <= PAUSE_JITTER) => {}
                _ => self.pause = Some(Pause { since: now, ends, warned: false, reminders: 0 }),
            }
        } else {
            self.pause = None;
        }
        if status.state == State::Reconnecting {
            self.reconnecting_since.get_or_insert(now);
        } else {
            self.reconnecting_since = None;
        }
        let told_slow = self.told_slow;
        if status.state != State::Reconnecting {
            self.told_slow = false;
        }
        // The service goes on trying after a failure: one word about all of it.
        if status.state != State::Connecting {
            self.told_retrying = false;
        } else if status.last_error.is_some() && !status.held && !std::mem::replace(&mut self.told_retrying, true) {
            return note(
                "The VPN cannot connect yet",
                "Your traffic is not protected. It goes on trying until it is connected.",
                None,
            );
        }
        if status.state == previous {
            return None;
        }
        // Not where the server asks something: the app shows the question.
        let failed = status.last_error.is_some() && status.challenge.is_none();

        match (previous, status.state) {
            (State::Connecting, State::Disconnected) if failed => {
                note("The VPN could not connect", "Your traffic is not protected.", None)
            }
            (State::Paused, State::Disconnected) if failed => note(
                "The VPN ended during your pause",
                "It cannot resume. Your traffic is not protected until you connect again.",
                None,
            ),
            (State::Paused, State::Blocked) => note(
                "The VPN could not resume",
                "Your traffic is blocked, so that nothing gets out unprotected.",
                Some(Action::ConnectAgain),
            ),
            (_, State::Blocked) => note(
                "VPN connection lost",
                "Your traffic is blocked, so that nothing gets out unprotected.",
                Some(Action::ConnectAgain),
            ),
            (State::Connecting, State::Connected) => {
                Some(Note { only_unseen: true, ..note("VPN connected", format!("Connected to {name}."), None)? })
            }
            (State::Reconnecting, State::Connected) if told_slow => {
                note("VPN connected again", format!("Connected to {name}."), None)
            }
            (State::Paused, State::Connected) => {
                // Resumed by itself, not by the user before the time was up.
                let ran_out = pause.and_then(|p| p.ends).is_some_and(|ends| now + Duration::from_secs(3) >= ends);
                ran_out
                    .then(|| note("VPN resumed", "The pause ended. Your traffic uses the VPN again.", None))
                    .flatten()
            }
            _ => None,
        }
    }

    /// Call every second or so, for what is news because time passed.
    pub fn tick(&mut self, now: Duration) -> Option<Note> {
        if let Some(since) = self.reconnecting_since
            && !self.told_slow
            && now.saturating_sub(since) >= SLOW_RECONNECT
        {
            self.told_slow = true;
            return note("VPN still reconnecting", "Your traffic is held until the VPN is back.", None);
        }
        let pause = self.pause.as_mut()?;
        match pause.ends {
            Some(ends) => {
                let long = ends.saturating_sub(pause.since) >= WARNED_PAUSE;
                if !long || pause.warned || now + PAUSE_WARNING < ends || now >= ends {
                    return None;
                }
                pause.warned = true;
                note("The VPN resumes in a minute", "Your traffic is not protected until then.", Some(Action::Resume))
            }
            None => {
                let due = REMINDER * (pause.reminders + 1);
                if now.saturating_sub(pause.since) < due {
                    return None;
                }
                pause.reminders += 1;
                note(
                    "The VPN is still paused",
                    format!("Your traffic has not been protected for {}.", human_duration(due.as_secs())),
                    Some(Action::Resume),
                )
            }
        }
    }
}

/// Some notification servers read markup in the text.
#[cfg(any(target_os = "linux", test))]
fn plain(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// What the user did with a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Open,
    Act(Action),
}

#[cfg(target_os = "linux")]
pub use linux::Sender;
#[cfg(windows)]
pub use windows_toast::Sender;

/// The desktop's notification service, over the session bus.
#[cfg(target_os = "linux")]
mod linux {
    use super::{Action, Answer, Note, plain};
    use futures_util::StreamExt;
    use std::collections::HashMap;
    use zbus::zvariant::Value;

    const NAME: &str = "org.freedesktop.Notifications";
    const PATH: &str = "/org/freedesktop/Notifications";

    /// Shows notifications, each in place of the one before.
    pub struct Sender(tokio::sync::mpsc::UnboundedSender<Note>);

    impl Sender {
        /// Must be called inside the runtime. Without a notification service,
        /// nothing is shown.
        pub fn start(answered: impl Fn(Answer) + Send + 'static) -> Self {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Note>();
            tokio::spawn(async move {
                let Ok(bus) = zbus::Connection::session().await else { return };
                let Ok(proxy) = zbus::Proxy::new(&bus, NAME, PATH, NAME).await else { return };
                let Ok(mut clicks) = proxy.receive_signal("ActionInvoked").await else { return };
                let mut shown = 0u32;
                loop {
                    tokio::select! {
                        note = rx.recv() => {
                            let Some(note) = note else { return };
                            let mut actions = vec!["default", "Open"];
                            if let Some(action) = note.action {
                                actions.extend([action.key(), action.label()]);
                            }
                            let hints: HashMap<&str, Value> =
                                HashMap::from([("desktop-entry", Value::from("vpnsuite"))]);
                            let body = plain(&note.body);
                            let arguments =
                                ("VPN Suite", shown, "vpnsuite", note.title.as_str(), body.as_str(), actions, hints, -1i32);
                            if let Ok(id) = proxy.call::<_, _, u32>("Notify", &arguments).await {
                                shown = id;
                            }
                        }
                        Some(click) = clicks.next() => {
                            // The signal is for everyone: only ours count.
                            if let Ok((id, key)) = click.body().deserialize::<(u32, String)>()
                                && id == shown
                                && shown != 0
                            {
                                answered(Action::from_key(&key).map_or(Answer::Open, Answer::Act));
                            }
                        }
                    }
                }
            });
            Self(tx)
        }

        pub fn show(&self, note: Note) {
            let _ = self.0.send(note);
        }
    }
}

/// Windows toast notifications.
#[cfg(windows)]
mod windows_toast {
    use super::{Action, Answer, Note};
    use std::sync::{Arc, Mutex, PoisonError};
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::Foundation::TypedEventHandler;
    use windows::UI::Notifications::{ToastActivatedEventArgs, ToastNotification, ToastNotificationManager};
    use windows::core::{HSTRING, IInspectable, Interface};

    /// Names this program to Windows; registered below, as it has no package.
    const APP_ID: &str = "VPNSuite.Gui";

    fn register() {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegSetKeyValueW};
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let key = wide(&format!(r"Software\Classes\AppUserModelId\{APP_ID}"));
        let (value, data) = (wide("DisplayName"), wide("VPN Suite"));
        // SAFETY: terminated strings, and the size in bytes of the data. Without
        // it, notifications are only missing.
        unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        };
    }

    fn escaped(text: &str) -> String {
        text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
    }

    type Answered = Arc<dyn Fn(Answer) + Send + Sync>;

    fn toast(note: &Note, answered: &Answered) -> windows::core::Result<ToastNotification> {
        let button = note.action.map_or(String::new(), |a| {
            format!("<actions><action content=\"{}\" arguments=\"{}\"/></actions>", a.label(), a.key())
        });
        let xml = format!(
            "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual>\
             {button}</toast>",
            escaped(&note.title),
            escaped(&note.body)
        );
        let document = XmlDocument::new()?;
        document.LoadXml(&HSTRING::from(xml))?;
        let toast = ToastNotification::CreateToastNotification(&document)?;
        let answered = answered.clone();
        toast.Activated(&TypedEventHandler::<ToastNotification, IInspectable>::new(move |_, arguments| {
            let key = arguments
                .as_ref()
                .and_then(|a| a.cast::<ToastActivatedEventArgs>().ok())
                .and_then(|a| a.Arguments().ok())
                .map(|a| a.to_string_lossy())
                .unwrap_or_default();
            answered(Action::from_key(&key).map_or(Answer::Open, Answer::Act));
            Ok(())
        }))?;
        Ok(toast)
    }

    pub struct Sender {
        answered: Answered,
        /// Kept, so that a click on it still reaches us.
        shown: Mutex<Option<ToastNotification>>,
    }

    impl Sender {
        pub fn start(answered: impl Fn(Answer) + Send + Sync + 'static) -> Self {
            register();
            Self { answered: Arc::new(answered), shown: Mutex::new(None) }
        }

        pub fn show(&self, note: Note) {
            let Ok(toast) = toast(&note, &self.answered) else { return };
            let Ok(notifier) = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID)) else {
                return;
            };
            let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(old) = shown.take() {
                let _ = notifier.Hide(&old);
            }
            if notifier.Show(&toast).is_ok() {
                *shown = Some(toast);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn status(state: State, pause: Option<u64>) -> Status {
        Status { state, pause_remaining_secs: pause, profile_name: Some("work".into()), ..Default::default() }
    }

    fn titles(notes: impl IntoIterator<Item = Option<Note>>) -> Vec<String> {
        notes.into_iter().flatten().map(|n| n.title).collect()
    }

    #[test]
    fn blocked_is_told_once_and_offers_to_connect() {
        let mut w = Watcher::default();
        assert_eq!(w.status(&status(State::Connecting, None), secs(0)), None);
        let up = w.status(&status(State::Connected, None), secs(1)).unwrap();
        assert!(up.only_unseen && up.body.contains("work"));
        let lost = w.status(&status(State::Blocked, None), secs(2)).unwrap();
        assert_eq!((lost.action, lost.only_unseen), (Some(Action::ConnectAgain), false));
        assert_eq!(w.status(&status(State::Blocked, None), secs(3)), None);
        // Found blocked when the program starts.
        assert!(Watcher::default().status(&status(State::Blocked, None), secs(0)).is_some());
        // Found connected when the program starts: nothing new.
        assert_eq!(Watcher::default().status(&status(State::Connected, None), secs(0)), None);
    }

    #[test]
    fn only_a_long_reconnect_is_told() {
        let mut w = Watcher::default();
        w.status(&status(State::Reconnecting, None), secs(0));
        assert_eq!(w.tick(secs(19)), None);
        assert_eq!(titles([w.tick(secs(20)), w.tick(secs(60))]), ["VPN still reconnecting"]);
        assert_eq!(titles([w.status(&status(State::Connected, None), secs(61))]), ["VPN connected again"]);
        // A short one passes without a word.
        w.status(&status(State::Reconnecting, None), secs(70));
        assert_eq!(w.status(&status(State::Connected, None), secs(72)), None);
    }

    #[test]
    fn timed_pauses_are_announced_and_so_is_their_end() {
        let mut w = Watcher::default();
        w.status(&status(State::Connected, None), secs(0));
        w.status(&status(State::Paused, Some(300)), secs(10));
        assert_eq!(w.tick(secs(249)), None);
        let soon = w.tick(secs(250)).unwrap();
        assert_eq!(soon.action, Some(Action::Resume));
        assert_eq!(w.tick(secs(251)), None);
        // The same pause, reported again, is not announced again.
        w.status(&status(State::Paused, Some(50)), secs(260));
        assert_eq!(w.tick(secs(261)), None);
        // Extended: announced again before the new end.
        w.status(&status(State::Paused, Some(600)), secs(262));
        assert!(w.tick(secs(802)).is_some());
        assert_eq!(titles([w.status(&status(State::Connected, None), secs(862))]), ["VPN resumed"]);
        // Resumed by the user: no notification. Short pauses get no warning.
        w.status(&status(State::Paused, Some(600)), secs(900));
        assert_eq!(w.status(&status(State::Connected, None), secs(910)), None);
        w.status(&status(State::Paused, Some(90)), secs(1000));
        assert_eq!(w.tick(secs(1040)), None);
        // It cannot resume.
        assert_eq!(titles([w.status(&status(State::Blocked, None), secs(1090))]), ["The VPN could not resume"]);
    }

    #[test]
    fn a_report_a_moment_off_is_the_same_pause() {
        let ms = Duration::from_millis;
        let mut w = Watcher::default();
        w.status(&status(State::Paused, Some(300)), ms(4_900));
        // The end now reads 305.1 s instead of 304.9 s.
        w.status(&status(State::Paused, Some(100)), ms(205_100));
        assert_eq!(w.tick(secs(246)).and_then(|n| n.action), Some(Action::Resume));
    }

    #[test]
    fn a_failed_resume_is_told_as_one() {
        let mut w = Watcher::default();
        w.status(&status(State::Paused, Some(600)), secs(0));
        // The service ends the session first.
        assert_eq!(w.status(&status(State::Disconnecting, None), secs(10)), None);
        assert_eq!(titles([w.status(&status(State::Blocked, None), secs(11))]), ["The VPN could not resume"]);
    }

    #[test]
    fn pauses_without_an_end_are_remembered_every_half_hour() {
        let mut w = Watcher::default();
        w.status(&status(State::Paused, None), secs(0));
        assert_eq!(w.tick(secs(1799)), None);
        assert!(w.tick(secs(1800)).unwrap().body.contains("30 min"));
        assert_eq!(w.tick(secs(1801)), None);
        assert!(w.tick(secs(3600)).unwrap().body.contains("1 h"));
    }

    fn failed(state: State, held: bool) -> Status {
        Status { last_error: Some("no answer".into()), held, ..status(state, None) }
    }

    #[test]
    fn a_failure_that_leaves_traffic_unprotected_is_told() {
        let cannot = "The VPN could not connect";
        let mut w = Watcher::default();
        w.status(&status(State::Connecting, None), secs(0));
        assert_eq!(titles([w.status(&failed(State::Disconnected, false), secs(1))]), [cannot]);
        assert_eq!(w.status(&failed(State::Disconnected, false), secs(2)), None);
        // Given up by the user, there is no reason to tell.
        w.status(&status(State::Connecting, None), secs(3));
        assert_eq!(w.status(&status(State::Disconnected, None), secs(4)), None);
        // While it is retried, once; then once more when it is given up.
        w.status(&status(State::Connecting, None), secs(10));
        let first = w.status(&failed(State::Connecting, false), secs(11));
        assert_eq!(titles([first]), ["The VPN cannot connect yet"]);
        assert_eq!(w.status(&status(State::Connecting, None), secs(13)), None);
        assert_eq!(w.status(&failed(State::Connecting, false), secs(14)), None);
        assert_eq!(titles([w.status(&failed(State::Disconnected, false), secs(15))]), [cannot]);
        // Held traffic is not unprotected.
        w.status(&status(State::Connecting, None), secs(20));
        assert_eq!(w.status(&failed(State::Connecting, true), secs(21)), None);
    }

    #[test]
    fn a_session_lost_during_an_open_ended_pause_is_told() {
        let mut w = Watcher::default();
        w.status(&status(State::Connected, None), secs(0));
        w.status(&status(State::Paused, None), secs(1));
        assert_eq!(w.status(&status(State::Disconnecting, None), secs(2)), None);
        let note = w.status(&failed(State::Disconnected, false), secs(3));
        assert_eq!(titles([note]), ["The VPN ended during your pause"]);
        assert_eq!(w.tick(secs(4000)), None);
        // Disconnecting during one is the user's own doing.
        w.status(&status(State::Paused, None), secs(5000));
        assert_eq!(w.status(&status(State::Disconnected, None), secs(5001)), None);
    }

    #[test]
    fn markup_is_not_passed_on() {
        assert_eq!(plain("<b>&\"x\"</b>"), "&lt;b&gt;&amp;\"x\"&lt;/b&gt;");
        assert_eq!(Action::from_key("resume"), Some(Action::Resume));
        assert_eq!(Action::from_key("default"), None);
    }
}
