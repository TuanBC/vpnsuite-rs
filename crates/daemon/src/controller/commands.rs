//! The commands of clients.

use super::*;

impl<B: Backend> Controller<B> {
    pub(super) fn command(&mut self, command: Command) -> Result<Reply> {
        if let Some(name) = command_name(&command) {
            self.log(Severity::Debug, &format!("Command: {name}"));
        }
        Ok(match command {
            Command::Status | Command::Subscribe => Reply::Status(Box::new(self.status())),
            Command::ListProfiles => Reply::Profiles(self.store.list()),
            Command::ImportProfile { name, config } => {
                let (profile, warnings) = self.store.import(&name, &config)?;
                self.log(Severity::Info, &format!("Imported profile \"{}\"", profile.name));
                self.profiles_changed();
                Reply::Imported { profile: Box::new(profile), warnings }
            }
            Command::ReplaceProfile { profile_id, config } => {
                if self.session.as_ref().is_some_and(|s| s.profile.id == profile_id)
                    || self.next.as_ref().is_some_and(|n| n.profile.id == profile_id)
                {
                    bail!("this profile is in use; disconnect first");
                }
                let (profile, warnings) = self.store.replace(&profile_id, &config)?;
                self.log(Severity::Info, &format!("Replaced the file of profile \"{}\"", profile.name));
                // Both were about the configuration that is gone.
                self.retry.take_if(|r| r.profile.id == profile_id);
                self.question.take_if(|q| q.profile_id() == profile_id);
                self.profiles_changed();
                Reply::Imported { profile: Box::new(profile), warnings }
            }
            Command::RemoveProfile { profile_id } => {
                if self.session.as_ref().is_some_and(|s| s.profile.id == profile_id) {
                    bail!("this profile is in use; disconnect first");
                }
                if self.next.as_ref().is_some_and(|n| n.profile.id == profile_id) {
                    bail!("this profile is about to be connected; disconnect first");
                }
                self.store.remove(&profile_id)?;
                self.retry.take_if(|r| r.profile.id == profile_id);
                self.question.take_if(|q| q.profile_id() == profile_id);
                self.profiles_changed();
                Reply::Ok
            }
            Command::SetProfileOptions { profile_id, options } => {
                self.store.set_options(&profile_id, options)?;
                if let Some(info) = self.store.info(&profile_id) {
                    self.log(Severity::Info, &format!("Changed the settings of \"{}\"", info.name));
                }
                self.profiles_changed();
                Reply::Ok
            }
            Command::RenameProfile { profile_id, name } => {
                self.store.rename(&profile_id, &name)?;
                if let Some(s) = self.session.as_mut().filter(|s| s.profile.id == profile_id)
                    && let Some(info) = self.store.info(&profile_id)
                {
                    s.profile.name.clone_from(&info.name);
                }
                self.profiles_changed();
                Reply::Ok
            }
            Command::Connect { profile_id, credentials, retry } => {
                self.connect(&profile_id, credentials, retry)?;
                Reply::Ok
            }
            Command::Disconnect => {
                self.disconnect()?;
                Reply::Ok
            }
            Command::Cancel => {
                self.cancel()?;
                Reply::Ok
            }
            Command::Respond { response } => {
                let Some(s) = self.session.as_mut().filter(|s| s.stopping.is_none()) else { bail!("not connecting") };
                if self.question.take_if(|q| q.is_live()).is_none() {
                    bail!("the server is not asking anything");
                }
                s.backend.respond(&response);
                s.started = Instant::now();
                Reply::Ok
            }
            Command::Pause { duration_secs, dormant } => {
                self.pause(duration_secs, dormant)?;
                Reply::Ok
            }
            Command::Resume => {
                if self.session.as_ref().is_none_or(|s| s.pause.is_none()) {
                    bail!("the VPN is not paused");
                }
                self.resume()?;
                Reply::Ok
            }
            Command::Logs { after_seq } => Reply::Logs(self.logs.after(after_seq)),
            Command::TelemetryHistory => Reply::Telemetry(self.telemetry.history()),
            Command::LeakCheck => Reply::LeakCheck(self.leak_check()?),
            Command::SetLogDetail { duration_secs } => {
                self.set_log_detail(duration_secs)?;
                Reply::Ok
            }
        })
    }

    pub(super) fn set_log_detail(&mut self, duration_secs: u64) -> Result<()> {
        if duration_secs > MAX_LOG_DETAIL_SECS {
            bail!("detailed logging lasts at most {} hours", MAX_LOG_DETAIL_SECS / 3600);
        }
        let was_on = self.detail_until.is_some();
        self.detail_until = (duration_secs > 0).then(|| boot_clock() + Duration::from_secs(duration_secs));
        match self.detail_until {
            Some(_) => self.log(Severity::Info, &format!("Detailed logging is on for {duration_secs} s")),
            None if was_on => self.log(Severity::Info, "Detailed logging is off"),
            None => {}
        }
        Ok(())
    }

    pub(super) fn profiles_changed(&self) {
        let _ = self.events.send(Event::Profiles(self.store.list()));
    }
}

/// What a detailed log calls a command; `None` for those that clients repeat.
/// Never formatted from the command itself: even a part of that would first copy
/// all of it, private keys of an imported profile included, into memory that
/// nothing wipes.
pub(super) fn command_name(command: &Command) -> Option<&'static str> {
    Some(match command {
        Command::Status
        | Command::Subscribe
        | Command::Logs { .. }
        | Command::ListProfiles
        | Command::TelemetryHistory => return None,
        Command::ImportProfile { .. } => "ImportProfile",
        Command::RemoveProfile { .. } => "RemoveProfile",
        Command::ReplaceProfile { .. } => "ReplaceProfile",
        Command::RenameProfile { .. } => "RenameProfile",
        Command::Connect { .. } => "Connect",
        Command::Disconnect => "Disconnect",
        Command::Cancel => "Cancel",
        Command::Respond { .. } => "Respond",
        Command::Pause { .. } => "Pause",
        Command::Resume => "Resume",
        Command::LeakCheck => "LeakCheck",
        Command::SetLogDetail { .. } => "SetLogDetail",
        Command::SetProfileOptions { .. } => "SetProfileOptions",
    })
}
