//! Pause and resume.

use super::*;

impl<B: Backend> Controller<B> {
    pub(super) fn pause(&mut self, duration_secs: Option<u64>, dormant: bool) -> Result<()> {
        let Some(s) = self.session.as_mut().filter(|s| s.connected.is_some() && s.stopping.is_none()) else {
            bail!("the VPN is not connected");
        };
        if duration_secs.is_some_and(|d| d == 0 || d > MAX_PAUSE_SECS) {
            bail!("the pause must be between 1 second and {} hours", MAX_PAUSE_SECS / 3600);
        }
        if dormant && !s.backend.supports_dormant() {
            bail!("only WireGuard connections can stop all traffic while paused");
        }
        // A timed pause ends in protection, so a restart meanwhile blocks.
        let paused = match duration_secs {
            Some(_) => self.net.suspend().and_then(|()| self.net.keep_protection(s.tunnel.as_ref())),
            None => self.net.deactivate(),
        };
        if let Err(e) = paused {
            // Half paused is neither: put the tunnel back.
            if s.pause.is_none()
                && let Some(tunnel) = &s.tunnel
                && let Err(e) = self.net.reactivate(tunnel)
            {
                s.held = true;
                self.fail(&format!("Cannot restore the tunnel: {e:#}"));
            }
            return Err(e.context("cannot restore the normal network"));
        }
        if dormant != s.pause.as_ref().is_some_and(|p| p.dormant) {
            s.backend.set_dormant(dormant);
        }
        s.pause = Some(Pause { until: duration_secs.map(|d| boot_clock() + Duration::from_secs(d)), dormant });
        self.log(
            Severity::Info,
            &match duration_secs {
                Some(d) => format!("Paused for {d} s: traffic bypasses the VPN, the session stays up"),
                None => "Paused: traffic bypasses the VPN, the session stays up".into(),
            },
        );
        Ok(())
    }

    /// Protect traffic again. If that does not work, the session ends and
    /// traffic stays blocked.
    pub(super) fn resume(&mut self) -> Result<()> {
        let Some(s) = &mut self.session else { return Ok(()) };
        let Some(pause) = s.pause.take() else { return Ok(()) };
        s.held = true; // whatever happens now
        if let Some(tunnel) = &s.tunnel
            && let Err(e) = self.net.reactivate(tunnel)
        {
            self.fail(&format!("Cannot resume, traffic is blocked: {e:#}"));
            return Err(e.context("cannot resume, traffic is blocked"));
        }
        if pause.dormant {
            s.backend.set_dormant(false);
        }
        if std::mem::take(&mut s.stale) {
            s.backend.reconnect();
        }
        // A tunnel that came up during the pause has set no name servers yet.
        let warn =
            takes_all_lookups(&self.net, s.tunnel.as_ref()) && !s.details.warnings.iter().any(|w| w == ALL_LOOKUPS);
        if warn {
            s.details.warnings.push(ALL_LOOKUPS.into());
            self.log(Severity::Warning, ALL_LOOKUPS);
        }
        self.log(Severity::Info, "Resumed: traffic uses the VPN");
        Ok(())
    }
}
