//! What a session reports.

use super::*;

impl<B: Backend> Controller<B> {
    pub(super) fn receive(&mut self, session: u64, event: BackendEvent) {
        self.waiting.done(&event);
        // Else it is from a session that has already ended.
        if self.session.as_ref().is_some_and(|s| s.id == session) {
            self.backend_event(event);
        }
    }

    pub(super) fn backend_event(&mut self, event: BackendEvent) {
        if self.detail_until.is_some()
            && let Some(detail) = detail(&event)
        {
            self.log(Severity::Debug, &detail);
        }
        let Some(s) = &mut self.session else { return };
        match event {
            BackendEvent::Log(text) => {
                self.log(classify(&text), &text);
            }
            BackendEvent::Note(severity, text) => self.log(severity, &text),
            BackendEvent::Process(process) => {
                if let Err(e) = self.net.set_engine(Some(process)) {
                    self.fail(&format!("{e:#}"));
                }
            }
            BackendEvent::Protect { id, ip } => {
                let result = self.net.protect(ip);
                s.backend.ack(id, result.is_ok());
                // Whoever answers name lookups chooses where the VPN connects to.
                let surprising = is_local(&ip.into()) && !s.literals.contains(&ip);
                if let Err(e) = result {
                    self.log(Severity::Warning, &format!("{e:#}"));
                } else if surprising {
                    self.log(
                        Severity::Warning,
                        &format!("The server's name leads to the private address {ip}: check that this is expected"),
                    );
                }
            }
            BackendEvent::Resolve { id, host } => {
                // While nothing is protected, the system can look it up.
                let answer = self.net.is_protecting().then(|| self.net.lookup(&host));
                let answer = answer.map(|found| match found {
                    Ok(addresses) => addresses,
                    Err(e) => {
                        self.log(Severity::Warning, &printable(&format!("{e:#}")));
                        Vec::new()
                    }
                });
                self.log_notes();
                if let Some(s) = &mut self.session {
                    s.backend.resolved(id, answer);
                }
            }
            BackendEvent::CreateInterface { id } => {
                let result = self.net.create_wireguard();
                s.backend.ack(id, result.is_ok());
                if let Err(e) = result {
                    self.log(Severity::Info, &format!("No WireGuard in this kernel: {e:#}"));
                }
            }
            BackendEvent::BringUp { id, mut config } => {
                if config.dev != self.dev {
                    let result = self.net.accept(&config);
                    self.answer(id, result);
                    return;
                }
                let result =
                    adjust(&mut config, &s.profile.options).and_then(|()| self.net.configure_interface(&config));
                self.answer(id, result);
            }
            BackendEvent::Tunnel { id, mut config } => {
                // Not even kept: nothing may ever act on another interface.
                if config.dev != self.dev {
                    let result = self.net.accept(&config);
                    self.answer(id, result);
                    return;
                }
                let routing = routing_warnings(&config, &s.profile.options);
                if let Err(e) = adjust(&mut config, &s.profile.options) {
                    self.answer(id, Err(e));
                    return;
                }
                // The tunnel is here: from now on, its profile's setting.
                let before = self.net.access();
                self.net.set_local_access(!s.profile.options.block_local_network);
                let result = match s.pause {
                    Some(_) => self.net.configure_interface(&config),
                    None => self.net.activate(&config),
                };
                if result.is_err() && s.held && !before.allows_local() {
                    self.net.restore_access(before);
                    // What was refused before the tunnel is refused again.
                    // If this fails, the end of the session tries again and says so.
                    if s.pause.is_none() {
                        let _ = self.net.hold();
                    }
                }
                let warned = !s.details.warnings.is_empty();
                // One that is too long is not shown either; it is kept, so
                // that a resume fails and blocks.
                let acceptable = self.net.accept(&config).is_ok();
                if acceptable {
                    describe(&mut s.details, &config);
                }
                s.intrusions.clear(); // to be reported for the new configuration
                s.tunnel = Some(*config);
                // During a pause the session is not ended here: a resume has to
                // find it, and block.
                if !acceptable
                    && s.pause.is_some()
                    && let Err(e) = result
                {
                    let message = format!("Cannot set up the tunnel: {e:#}");
                    s.error.get_or_insert_with(|| message.clone());
                    s.backend.ack(id, false);
                    self.log(Severity::Error, &message);
                    return;
                }
                let split = s.tunnel.as_ref().is_some_and(|t| !t.full_ipv4);
                let refused = s.profile.options.block_local_network && split;
                for warning in routing {
                    if !s.details.warnings.contains(&warning) {
                        s.details.warnings.push(warning);
                    }
                }
                if refused && !s.details.warnings.iter().any(|w| w == LOCAL_LOOKUPS) {
                    s.details.warnings.push(LOCAL_LOOKUPS.into());
                }
                if result.is_ok() && takes_all_lookups(&self.net, s.tunnel.as_ref()) {
                    s.details.warnings.push(ALL_LOOKUPS.into());
                }
                let warnings = if warned { Vec::new() } else { s.details.warnings.clone() };
                for warning in warnings {
                    self.log(Severity::Warning, &warning);
                }
                self.answer(id, result);
            }
            BackendEvent::Connected { endpoint, transport, servers } => {
                if let Err(e) = self.net.keep_protected(&servers) {
                    self.log(Severity::Warning, &format!("{e:#}"));
                }
                let name = self.session.as_ref().and_then(|s| s.server_name.clone());
                if let Some(name) = name
                    && let Err(e) = self.net.remember_addresses(&name, &servers)
                {
                    self.log(Severity::Warning, &format!("{e:#}"));
                }
                let Some(s) = &mut self.session else { return };
                s.up = true;
                s.sign_in = None;
                self.question = None;
                s.connected.get_or_insert_with(Instant::now);
                self.retry = None;
                self.last_error = None;
                s.detail.clear();
                s.details.endpoint = Some(printable(&endpoint));
                s.details.transport = Some(printable(&transport));
                self.log(Severity::Info, &format!("Connected to {}", printable(&endpoint)));
            }
            BackendEvent::Cipher { data, digest, control } => {
                // What the server decided, which the profile may not have said.
                // It is known before the tunnel is set up.
                let security = s.profile.options.security;
                let refused = data.as_deref().and_then(|data| refused_cipher(security, data, digest.as_deref()));
                s.details.data_cipher = data.or(s.details.data_cipher.take());
                s.details.control_cipher = control.or(s.details.control_cipher.take());
                if let Some(message) = refused {
                    self.fail(message);
                }
            }
            BackendEvent::Progress(step) => {
                s.up = false;
                if step == Progress::Retrying {
                    s.sign_in = None;
                    self.question.take_if(|q| q.is_live());
                }
                s.detail = match step {
                    Progress::Resolving => "Looking up the server",
                    Progress::Contacting => "Contacting the server",
                    Progress::Securing => "Securing the connection",
                    Progress::Authenticating => "Authenticating",
                    Progress::SettingUp => "Setting up the tunnel",
                    Progress::Retrying => "Connection lost, retrying",
                }
                .into();
            }
            BackendEvent::Fatal(failure) => {
                s.auth_failed |= failure.credentials;
                self.fail(&failure.message);
            }
            BackendEvent::Challenge { question, cookie } => {
                s.asked_user = true;
                if cookie.is_none() {
                    s.started = Instant::now() + ANSWER_TIME;
                }
                self.question = Some(Question::new(&s.profile.id, question, cookie));
                self.log(Severity::Info, "The server asks for more to sign you in");
            }
            BackendEvent::OpenUrl { url } => self.browser_sign_in(url.0.clone()),
            BackendEvent::AuthPending { timeout_secs } => {
                s.asked_user = true;
                let wait = timeout_secs.map_or(PENDING_TIME, Duration::from_secs).min(MAX_PENDING_TIME);
                if s.connected.is_none() {
                    s.allow_sign_in(wait);
                    s.detail = "Waiting for the sign-in to be approved".into();
                }
            }
            BackendEvent::Stats(stats) => self.telemetry.update(stats),
            BackendEvent::Exit(reason) => self.finished(reason),
        }
    }

    /// Offer the server's sign-in page to the user. The daemon never opens it.
    pub(super) fn browser_sign_in(&mut self, url: String) {
        let Some(s) = &mut self.session else { return };
        s.asked_user = true;
        let Some(host) = sign_in_host(&url) else {
            self.fail(
                "The server asks for a sign-in on a page whose address is not a plain web address of another computer",
            );
            return;
        };
        let https = url.get(..8).is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
        if !https && !s.profile.options.http_sign_in {
            self.fail(
                "The server asks for a sign-in on a page that is not https, which others on the way could read or \
                 change. If you trust it all the same, allow it in the profile's settings (`--http-sign-in`)",
            );
            return;
        }
        // Held traffic cannot reach the page, and opening it up for that is the
        // user's decision.
        if !s.up && s.pause.is_none() && self.net.is_protecting() {
            self.fail(
                "The server asks for a sign-in with a browser, which cannot work while traffic is blocked. \
                 Disconnect, then connect again",
            );
            return;
        }
        let message = format!("The server asks you to sign in with your browser at {host}");
        let now = Instant::now();
        if s.connected.is_none() {
            s.allow_sign_in(PENDING_TIME);
        }
        s.sign_in = Some((url, now + PENDING_TIME.max(s.started.saturating_duration_since(now) + CONNECT_TIMEOUT)));
        self.log(Severity::Info, &message);
    }

    pub(super) fn answer(&mut self, id: u64, result: Result<()>) {
        if let Some(s) = &mut self.session {
            s.backend.ack(id, result.is_ok());
        }
        if let Err(e) = result {
            self.fail(&format!("Cannot set up the tunnel: {e:#}"));
        }
    }
}

impl Session {
    /// Give the attempt `wait` from now for a sign-in. The server asks for this
    /// as often as it likes, so it is counted from when the attempt began.
    pub(super) fn allow_sign_in(&mut self, wait: Duration) {
        let asked = Instant::now() + wait.saturating_sub(CONNECT_TIMEOUT);
        self.started = self.started.max(asked.min(self.begun + (MAX_PENDING_TIME - CONNECT_TIMEOUT)));
    }
}

/// What a backend's event adds to a detailed log, if anything. Never the words
/// of a question or anything of a sign-in.
pub(super) fn detail(event: &BackendEvent) -> Option<String> {
    Some(match event {
        BackendEvent::Progress(step) => format!("Session step: {step:?}"),
        BackendEvent::Protect { ip, .. } => format!("Keeping {ip} outside the tunnel"),
        BackendEvent::Resolve { host, .. } => format!("Asked to look up {host}"),
        BackendEvent::CreateInterface { .. } => "Asked for a kernel WireGuard interface".into(),
        BackendEvent::BringUp { config, .. } => format!("Bringing up the interface: {config:?}"),
        BackendEvent::Tunnel { config, .. } => format!("Tunnel settings: {config:?}"),
        BackendEvent::Process(process) => format!("Started a helper: {process:?}"),
        BackendEvent::Connected { servers, .. } => format!("Servers in use: {servers:?}"),
        BackendEvent::Fatal(failure) => format!("Fatal: credentials can help: {}", failure.credentials),
        BackendEvent::Exit(reason) => format!("Session process ended: {reason:?}"),
        _ => return None,
    })
}

/// Why a connection with this data channel is not used at this level.
fn refused_cipher(level: Security, cipher: &str, digest: Option<&str>) -> Option<&'static str> {
    let none = |name: &str| name.eq_ignore_ascii_case("none");
    let aead = ["GCM", "POLY1305"].iter().any(|mode| cipher.to_ascii_uppercase().contains(mode));
    match level {
        Security::AllowWeak => None,
        _ if none(cipher) || digest.is_some_and(none) => Some(
            "The server turned off encryption or message authentication. The connection is not used unless you \
             allow that in the profile's settings (`--security allow-weak`)",
        ),
        Security::Strict if !aead => {
            Some("The server chose a data cipher that the strict security level of this profile does not accept")
        }
        _ => None,
    }
}
