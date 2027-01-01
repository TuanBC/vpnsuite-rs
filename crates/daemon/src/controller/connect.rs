//! Starting a session, switching between two, and trying again.

use super::*;

impl<B: Backend> Controller<B> {
    pub(super) fn connect(&mut self, profile_id: &str, credentials: Credentials, retry: bool) -> Result<()> {
        // Else a switch would start a session while the last one is waited for.
        if self.shutting_down {
            bail!("the service is stopping");
        }
        // Before anything else: settings that no longer suit must change nothing.
        let (info, profile) = self.prepare(profile_id, &credentials)?;
        if self.session.is_some() {
            return self.switch(Next { profile: info, credentials, retry });
        }
        self.start_and_retry(info, profile, credentials, retry)
    }

    /// Start what was asked for, which ends what was being retried.
    pub(super) fn start_and_retry(
        &mut self,
        info: ProfileInfo,
        profile: Profile,
        credentials: Credentials,
        retry: bool,
    ) -> Result<()> {
        // A one-time code is good once.
        let again = retry && credentials.response.is_none() && info.static_challenge.is_none();
        let again = again.then(|| Retry {
            profile: info.clone(),
            credentials: credentials.clone(),
            wait: FIRST_RETRY,
            due: None,
        });
        if retry && again.is_none() {
            self.log(Severity::Info, "A sign-in with a one-time code is not tried again by itself");
        }
        self.start(info, profile, credentials)?;
        self.retry = again;
        Ok(())
    }

    /// The next attempt of a connect that is retried.
    pub(super) fn try_again(&mut self) {
        let Some(mut retry) = self.retry.take() else { return };
        if let Err(e) = self.same_proxy(&retry.profile) {
            let message = format!("Cannot connect to \"{}\": {e:#}", retry.profile.name);
            self.log(Severity::Error, &message);
            self.last_error = Some(message);
            return;
        }
        let error = self.last_error.take();
        let loaded = self.prepare(&retry.profile.id, &retry.credentials);
        let credentials = retry.credentials.clone();
        match loaded.and_then(|(info, profile)| self.start(info, profile, credentials)) {
            Ok(()) => {
                retry.due = None;
                // Still the news until this attempt says otherwise.
                self.last_error = error;
            }
            Err(e) => {
                let message = format!("Cannot connect to \"{}\": {e:#}", retry.profile.name);
                self.log(Severity::Error, &message);
                self.last_error = Some(message);
                if self.store.info(&retry.profile.id).is_none() {
                    return;
                }
                self.wait_for(&mut retry);
            }
        }
        self.retry = Some(retry);
    }

    pub(super) fn wait_for(&mut self, retry: &mut Retry) {
        self.log(Severity::Info, &format!("Trying again in {} s", retry.wait.as_secs()));
        retry.due = Some(Instant::now() + retry.wait);
        retry.wait = (retry.wait * 2).min(LONGEST_RETRY);
    }

    /// The profile as it would be connected, or why it cannot be.
    pub(super) fn prepare(&self, profile_id: &str, credentials: &Credentials) -> Result<(ProfileInfo, Profile)> {
        let (info, mut profile) = self.store.load(profile_id)?;
        if let Profile::OpenVpn(openvpn) = &mut profile {
            openvpn.apply(&info.options)?;
            openvpn.admit(info.options.security)?;
        }
        if info.needs_credentials && credentials.username.is_empty() {
            bail!("this profile needs a username and password");
        }
        if info.sign_in_proxy.is_some() && credentials.proxy_username.is_empty() {
            bail!("this profile needs a username and password for its HTTP proxy");
        }
        if info.static_challenge.is_some() && credentials.response.is_none() {
            bail!("this profile needs a one-time code");
        }
        Ok((info, profile))
    }

    /// A password that is kept for a later attempt was given for the proxy
    /// that `asked` named, and is not for another one. (A replaced file, which
    /// changes the servers, ends such attempts by itself.)
    pub(super) fn same_proxy(&self, asked: &ProfileInfo) -> Result<()> {
        let now = self.store.info(&asked.id).and_then(|info| info.sign_in_proxy.as_ref());
        if now.is_some() && now != asked.sign_in_proxy.as_ref() {
            bail!("the HTTP proxy has changed; sign in again");
        }
        Ok(())
    }

    /// End the session and then connect `next`. Whatever was protected stays
    /// so: traffic is held from here on, and if the new connection does not
    /// come up, the state is Blocked.
    pub(super) fn switch(&mut self, next: Next) -> Result<()> {
        let Some(s) = &mut self.session else { return Ok(()) };
        if s.profile.id == next.profile.id && s.stopping.is_none() {
            bail!("a session of this profile is already active; disconnect first");
        }
        // One that the user is ending already ends as they asked.
        // The tunnel can carry traffic before the session says it is connected.
        let hold = !s.wanted && (s.connected.is_some() || s.held || self.net.is_protecting());
        let mut blocked = Ok(());
        if hold {
            s.held = true;
            // A pause ends here, and with it direct access, before the old
            // session does.
            if s.pause.take().is_some() {
                blocked = match &s.tunnel {
                    Some(tunnel) => self.net.block(tunnel).map(drop),
                    None => self.net.block_all(),
                };
            }
        }
        self.retry = None;
        let Some(s) = &mut self.session else { return Ok(()) };
        s.detail = format!("Switching to \"{}\"", next.profile.name);
        if let Err(e) = blocked {
            self.log(Severity::Error, &format!("Traffic is blocked, with errors: {e:#}"));
        }
        self.log(Severity::Info, &format!("Switching to \"{}\"", next.profile.name));
        self.question.take_if(|q| q.is_live());
        self.next = Some(next);
        self.stop();
        Ok(())
    }

    /// The connection that waited for the previous session to end.
    pub(super) fn connect_next(&mut self, next: Next) {
        let Next { profile, credentials, retry } = next;
        let loaded = self.same_proxy(&profile).and_then(|()| self.prepare(&profile.id, &credentials));
        let started = loaded.and_then(|(info, loaded)| self.start_and_retry(info, loaded, credentials, retry));
        if let Err(e) = started {
            let message = format!("Cannot connect to \"{}\": {e:#}", profile.name);
            self.log(Severity::Error, &message);
            self.last_error = Some(message);
            // "Connect again" then means what was asked for last.
            if self.blocked.is_some() {
                self.blocked = Some(profile);
            }
        }
    }

    pub(super) fn start(
        &mut self,
        info: ProfileInfo,
        mut profile: Profile,
        mut credentials: Credentials,
    ) -> Result<()> {
        let profile_id = &info.id;
        if let Some(question) = self.question.take() {
            question.answer_with(profile_id, &mut credentials);
        }
        // Only Pause and Disconnect open direct access, so a new attempt from
        // Blocked keeps traffic held until its tunnel carries it.
        let held = self.blocked.take();
        let ready = match held {
            Some(_) => self.net.release_previous(),
            None => self.net.recover().map(drop),
        };
        if let Err(e) = ready {
            self.blocked = held;
            return Err(e.context("cannot clean up after the previous session"));
        }

        self.last_error = None;
        self.auth_failed = false;
        self.telemetry = Telemetry::default();
        self.sessions_started += 1;
        let id = self.sessions_started;
        self.log(Severity::Info, &format!("Connecting to \"{}\" ({})", info.name, info.server));

        let tx = self.tx.clone();
        let waiting = self.waiting.clone();
        let events: EventSink = Arc::new(move |event| {
            // Else a flood. The log keeps only so much anyway, and an engine
            // that waits for an answer to a dropped event gives up by itself.
            if waiting.admit(&event) {
                let _ = tx.send(Msg::Backend { session: id, event });
            }
        });
        let servers = servers(&profile);
        if held.is_some()
            && let Profile::OpenVpn(openvpn) = &mut profile
        {
            // The engine asks the system, whose lookups lead nowhere now.
            openvpn.use_addresses(&self.look_up(&servers));
        }
        let ports = servers.iter().map(|(_, port, tcp)| (*port, *tcp)).collect();
        let before = self.net.access();
        self.net.set_server_access(self.tunnels.helper(&profile), ports);
        // Held traffic: the new tunnel may open the local network, not the
        // attempt to set one up. Until then the stricter setting holds.
        let local = !info.options.block_local_network && (held.is_none() || before.allows_local());
        self.net.set_local_access(local);
        let literals = servers.iter().filter_map(|(host, ..)| host.parse().ok()).collect();
        let server_name = one_name(&servers);
        let backend = match self.tunnels.start(profile, &credentials, events) {
            Ok(backend) => backend,
            Err(e) => {
                self.net.restore_access(before);
                self.blocked = held;
                return Err(e);
            }
        };
        if held.is_some() {
            self.log(Severity::Info, "Traffic stays blocked until the new connection is up");
        }
        if let Err(e) = self.net.protect_for(&info.id) {
            self.log(Severity::Error, &format!("{e:#}"));
        }
        let now = Instant::now();
        self.next_tick = now;
        self.session = Some(Session {
            id,
            profile: info,
            backend,
            started: now,
            begun: now,
            connected: None,
            up: false,
            detail: "Starting".into(),
            sign_in: None,
            pause: None,
            tunnel: None,
            details: SessionDetails { interface: self.dev.clone(), ..Default::default() },
            error: None,
            auth_failed: false,
            stopping: None,
            wanted: false,
            asked_user: false,
            stale: false,
            held: held.is_some(),
            literals,
            server_name,
            intrusions: Vec::new(),
            next_network_check: now,
        });
        Ok(())
    }

    /// End the session, or the blocking after it, and allow normal traffic.
    /// Look up the names among `servers` while traffic is held.
    pub(super) fn look_up(&mut self, servers: &[(String, u16, bool)]) -> HashMap<String, Vec<IpAddr>> {
        /// A lookup stops every other work for up to a few seconds.
        const MOST: usize = 4;
        let names = servers.iter().map(|(host, ..)| host).filter(|host| host.parse::<IpAddr>().is_err());
        let names: BTreeSet<String> = names.cloned().collect();
        let mut found = HashMap::new();
        for name in names.into_iter().take(MOST) {
            match self.net.lookup(&name) {
                Ok(addresses) => {
                    found.insert(name, addresses);
                }
                Err(e) => self.log(
                    Severity::Warning,
                    &printable(&format!("{e:#}. If this does not connect, disconnect and connect again")),
                ),
            }
        }
        self.log_notes();
        found
    }
}

/// The one host name that every server of a profile goes by, if there is one.
fn one_name(servers: &[(String, u16, bool)]) -> Option<String> {
    let (first, ..) = servers.first()?;
    let same = servers.iter().all(|(host, ..)| host.eq_ignore_ascii_case(first));
    (same && first.parse::<IpAddr>().is_err()).then(|| first.clone())
}

/// The servers of a profile as (host, port, TCP).
pub(super) fn servers(profile: &Profile) -> Vec<(String, u16, bool)> {
    match profile {
        // Behind a proxy, this computer talks to the proxy only.
        Profile::OpenVpn(profile) if let Some((host, port)) = profile.proxy() => vec![(host, port, true)],
        Profile::OpenVpn(profile) => profile
            .remotes()
            .into_iter()
            .filter_map(|r| Some((r.host, r.port.parse().ok()?, r.proto.starts_with("tcp"))))
            .collect(),
        Profile::WireGuard(config) => {
            let endpoints = config.peers.iter().filter_map(|p| p.endpoint.as_ref());
            endpoints.map(|e| (e.host.clone(), e.port, false)).collect()
        }
    }
}
