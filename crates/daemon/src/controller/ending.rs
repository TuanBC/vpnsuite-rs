//! Ending a session, and what holds afterwards.

use super::*;

impl<B: Backend> Controller<B> {
    pub(super) fn disconnect(&mut self) -> Result<()> {
        self.question = None;
        self.next = None;
        let waiting = self.retry.take().is_some_and(|r| r.due.is_some());
        if let Some(s) = &mut self.session {
            s.wanted = true;
            self.stop();
        } else if self.blocked.take().is_some() {
            self.last_error = None;
            self.net.teardown().context("cannot restore all network settings, will retry")?;
            self.log(Severity::Info, "Disconnected");
        } else if waiting {
            self.stopped_trying();
        }
        Ok(())
    }

    /// End the session as the service stops. Traffic that is protected stays
    /// so, if the system keeps routes and the filter without the service.
    pub(super) fn shut_down(&mut self) {
        self.shutting_down = true;
        self.question = None;
        self.next = None;
        self.retry = None;
        if !self.net.keeps_protection() {
            if let Err(e) = self.disconnect() {
                self.log(Severity::Error, &format!("{e:#}"));
            }
        } else if self.session.is_some() {
            self.stop();
        } else if self.blocked.is_none()
            && self.net.needs_recovery()
            && let Err(e) = self.net.recover()
        {
            self.log(Severity::Error, &format!("Cannot restore network settings: {e:#}"));
        }
    }

    /// End an attempt that has not come up. Only Pause and Disconnect open
    /// direct access, so one that holds traffic ends Blocked.
    pub(super) fn cancel(&mut self) -> Result<()> {
        // Between two attempts there is no session, only the next one to give up.
        if self.session.is_none() && self.retry.take().is_some() {
            if self.blocked.is_none() {
                self.stopped_trying();
            }
            return Ok(());
        }
        let Some(s) = self.session.as_mut().filter(|s| s.connected.is_none() && s.stopping.is_none()) else {
            bail!("not connecting");
        };
        if !s.held {
            return self.disconnect(); // nothing was protected before it
        }
        s.error.get_or_insert_with(|| "The sign-in was cancelled".into());
        self.question = None;
        self.retry = None;
        self.stop();
        Ok(())
    }

    pub(super) fn stopped_trying(&mut self) {
        self.last_error = None;
        self.log(Severity::Info, "Stopped trying to connect");
    }

    pub(super) fn stop(&mut self) {
        let Some(s) = &mut self.session else { return };
        if s.stopping.is_none() {
            s.stopping = Some(Instant::now());
            s.backend.stop();
        }
    }

    pub(super) fn fail(&mut self, message: &str) {
        self.log(Severity::Error, message);
        if let Some(s) = &mut self.session {
            s.error.get_or_insert_with(|| message.to_owned());
        }
        self.stop();
    }

    pub(super) fn finished(&mut self, reason: Option<String>) {
        let Some(s) = self.session.take() else { return };
        let next = self.next.take();
        self.question.take_if(|q| q.is_live() || s.wanted);
        let give_up = s.wanted || s.connected.is_some() || s.auth_failed || s.asked_user;
        self.retry.take_if(|_| give_up);
        self.last_error = s.error.or(if s.stopping.is_some() { None } else { reason });
        self.auth_failed = s.auth_failed;
        // One that ends unasked is news, also where the engine gives no reason.
        if !s.wanted && next.is_none() {
            self.last_error.get_or_insert_with(|| "The VPN connection ended".into());
        }
        // Not for held traffic: then nothing gets through, portal or not.
        let unreached = s.connected.is_none() && !s.wanted && !s.held && !s.auth_failed;
        if unreached
            && let Some(error) = &mut self.last_error
            && self.net.captive_portal()
        {
            *error = format!("{error}. {PORTAL}");
        }
        if let Some(e) = self.last_error.clone() {
            self.log(Severity::Error, &format!("Session ended: {e}"));
        }
        // Anyone on the way to the server can end a session, for example with a
        // wrong certificate. That must not turn protected traffic into open traffic.
        let keep_blocked = !s.wanted
            && match &s.pause {
                // The user opened traffic until further notice.
                Some(Pause { until: None, .. }) => false,
                // A timed pause ends in protection, which this session can no longer give.
                Some(_) => true,
                // A service that stops keeps whatever is protected already.
                None => s.held || (s.connected.is_some() || self.shutting_down) && self.net.is_protecting(),
            };
        if keep_blocked {
            // On record before anything changes, for a crash and for a restart.
            if let Err(e) =
                self.net.protect_for(&s.profile.id).and_then(|()| self.net.keep_protection(s.tunnel.as_ref()))
            {
                self.log(Severity::Error, &format!("{e:#}"));
            }
            if s.pause.is_some() {
                self.log(Severity::Error, "The VPN ended during a timed pause: traffic is blocked from now on");
            }
            self.blocked = Some(s.profile);
            let blocked = match &s.tunnel {
                _ if self.net.is_protecting() => self.net.hold().map(|()| None),
                Some(tunnel) => self.net.block(tunnel),
                None => self.net.block_all().map(|()| None),
            };
            // The server's exception closes too; nothing needs it any more.
            let closed = self.net.keep_protected(&[]);
            match blocked.and_then(|instead| closed.map(|()| instead)) {
                Ok(instead) => {
                    if let Some(reason) = instead {
                        let reason = format!("All traffic is blocked, not only the VPN's networks: {reason:#}");
                        self.log(Severity::Warning, &printable(&reason));
                    }
                    self.log(Severity::Warning, "Traffic is blocked until you connect again or disconnect");
                }
                Err(e) => self.log(Severity::Error, &format!("Traffic is blocked, with errors: {e:#}")),
            }
        } else {
            match self.net.teardown() {
                Ok(()) => self.log(Severity::Info, "Disconnected"),
                Err(e) => {
                    self.log(Severity::Error, &format!("Cannot restore all network settings, will retry: {e:#}"));
                }
            }
        }
        if let Some(next) = next {
            self.connect_next(next);
        } else if let Some(mut retry) = self.retry.take() {
            self.wait_for(&mut retry);
            self.retry = Some(retry);
        }
    }
}
