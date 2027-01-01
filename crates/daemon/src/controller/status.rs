//! What subscribers are told.

use super::*;

impl<B: Backend> Controller<B> {
    pub(super) fn status(&self) -> Status {
        let mut status = Status {
            protocol: PROTOCOL_VERSION,
            version: VERSION.into(),
            detailed_log_secs: self
                .detail_until
                .map(|until| until.saturating_sub(boot_clock()).as_millis().div_ceil(1000) as u64),
            last_error: self.last_error.as_deref().map(printable),
            auth_failed: self.auth_failed,
            held: self.holding(),
            // A question that ends the session is asked once it has ended.
            challenge: self
                .question
                .as_ref()
                .filter(|q| q.is_live() || self.session.is_none())
                .map(|q| q.challenge.clone()),
            ..Status::default()
        };
        let Some(s) = &self.session else {
            // A question that outlived its session says whom to connect again.
            let asked = self.question.as_ref().and_then(|q| self.store.info(q.profile_id()));
            if self.blocked.is_some() {
                status.state = State::Blocked;
            }
            let mut profile = self.blocked.as_ref().or(asked);
            if let Some(retry) = self.retry.as_ref().filter(|r| r.due.is_some()) {
                status.state = State::Connecting;
                status.detail = "Waiting to try again".into();
                profile = Some(&retry.profile);
            }
            if let Some(profile) = profile {
                // Empty: a block whose profile is gone.
                status.profile_id = Some(profile.id.clone()).filter(|id| !id.is_empty());
                status.profile_name = Some(profile.name.clone());
            }
            return status;
        };
        status.state = match (s.stopping, s.connected, &s.pause) {
            (Some(_), ..) => State::Disconnecting,
            (_, None, _) => State::Connecting,
            (.., Some(_)) => State::Paused,
            _ if s.up => State::Connected,
            _ => State::Reconnecting,
        };
        status.detail = s.detail.clone();
        status.sign_in_url = s.sign_in.as_ref().filter(|_| s.stopping.is_none()).map(|(url, _)| url.clone());
        status.profile_id = Some(s.profile.id.clone());
        status.profile_name = Some(s.profile.name.clone());
        status.connected_secs = s.connected.map(|c| c.elapsed().as_secs());
        status.pause_remaining_secs = s
            .pause
            .as_ref()
            .and_then(|p| p.until)
            .map(|until| until.saturating_sub(boot_clock()).as_millis().div_ceil(1000) as u64);
        status.session = s.tunnel.is_some().then(|| s.details.clone());
        status
    }

    /// Tell subscribers when something other than a running clock changed.
    pub(super) fn publish(&mut self) {
        let status = self.status();
        let mut comparable = status.clone();
        comparable.connected_secs = None;
        comparable.detailed_log_secs =
            status.detailed_log_secs.map(|_| self.detail_until.unwrap_or_default().as_millis() as u64);
        comparable.pause_remaining_secs = status.pause_remaining_secs.map(|_| {
            // Changes when a new pause begins, not as it counts down.
            let until = self.session.as_ref().and_then(|s| s.pause.as_ref()?.until);
            until.unwrap_or_default().as_millis() as u64
        });
        if comparable != self.published {
            self.published = comparable;
            let _ = self.events.send(Event::Status(Box::new(status)));
        }
    }
}
