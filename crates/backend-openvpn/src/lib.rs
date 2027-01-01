//! OpenVPN sessions: translates between the daemon and the `ovpn-engine` package.

// A panic here takes down what protects the traffic: errors are returned instead.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::panic, clippy::todo, clippy::dbg_macro))]
#![forbid(unsafe_code)]

use anyhow::Result;
use ovpn_engine::{Config, Engine, Event, Step};
use std::sync::Arc;
use vpnsuite_backend::{BackendEvent, EventSink, Failure, Progress, Stats, TunnelSession};
use vpnsuite_core_net::{DnsConfig, ProcessRef, TunnelConfig};
use vpnsuite_protocol::profile::Profile;
use vpnsuite_protocol::{Challenge, Credentials, Secret};

pub use ovpn_engine::Options;

pub struct OpenVpn(Engine);

impl OpenVpn {
    pub fn start(options: &Options, profile: &Profile, credentials: &Credentials, events: EventSink) -> Result<Self> {
        let config = config(profile, credentials);
        let sink = events.clone();
        let forward = move |event| {
            if let Some(event) = translate(event) {
                sink(event);
            }
        };
        let engine = Engine::start(options, config, Arc::new(forward))?;
        if let Some(process) = engine.pid().and_then(ProcessRef::of) {
            events(BackendEvent::Process(process));
        }
        Ok(Self(engine))
    }
}

impl TunnelSession for OpenVpn {
    fn ack(&mut self, id: u64, ok: bool) {
        self.0.ack(id, ok);
    }
    fn reconnect(&mut self) {
        self.0.reconnect();
    }
    fn stop(&mut self) {
        self.0.stop();
    }
    fn kill(&mut self) {
        self.0.kill();
    }
    fn respond(&mut self, answer: &Secret) {
        self.0.respond(&answer.0);
    }
}

fn config(profile: &Profile, credentials: &Credentials) -> Config {
    let mut password = credentials.password.0.clone();
    let mut response = credentials.response.as_ref().map(|r| r.0.clone()).unwrap_or_default();
    let cookie = credentials.challenge_cookie.0.clone();
    // "static-challenge ... concat": the server expects one string. The answer to
    // a question of the server itself (with a cookie) is never added.
    let password_has_code = cookie.is_empty() && profile.static_challenge().is_some_and(|c| c.concat);
    if password_has_code {
        password += &std::mem::take(&mut response);
    }
    // Only a proxy that the profile or the user says asks for them gets them.
    let proxy = profile.proxy_needs_sign_in();
    Config {
        proxy_username: if proxy { credentials.proxy_username.clone() } else { String::new() },
        proxy_password: if proxy { credentials.proxy_password.0.clone() } else { String::new() }.into(),
        profile: profile.render().into(),
        username: credentials.username.clone(),
        password: password.into(),
        response: response.into(),
        password_has_code,
        challenge_cookie: cookie.into(),
        key_passphrase: credentials.key_passphrase.0.clone().into(),
        client: Some(format!("vpnsuite {}", vpnsuite_protocol::VERSION)),
        allow_legacy_ciphers: profile.needs_legacy_ciphers(),
    }
}

fn translate(event: Event) -> Option<BackendEvent> {
    Some(match event {
        Event::Log(text) => BackendEvent::Log(text),
        Event::Step(step) => BackendEvent::Progress(match step {
            Step::Resolving => Progress::Resolving,
            Step::Contacting => Progress::Contacting,
            Step::Securing => Progress::Securing,
            Step::Authenticating => Progress::Authenticating,
            Step::SettingUp => Progress::SettingUp,
            Step::Retrying => Progress::Retrying,
            _ => return None,
        }),
        Event::Fatal(f) => BackendEvent::Fatal(Failure { message: f.message, credentials: f.credentials }),
        Event::Challenge { text, echo, cookie } => BackendEvent::Challenge {
            question: Challenge { text, echo },
            cookie: cookie.map(|c| Secret(c.expose().to_owned())),
        },
        Event::OpenUrl { url } => BackendEvent::OpenUrl { url: Secret(url) },
        Event::AuthPending { timeout_secs } => BackendEvent::AuthPending { timeout_secs },
        Event::Protect { id, ip } => BackendEvent::Protect { id, ip },
        Event::Tunnel { id, settings: s } => {
            let dns = DnsConfig { servers: s.dns_servers, search: s.search_domains, split_domains: s.split_domains };
            let config = TunnelConfig {
                dev: s.interface,
                addresses: s.addresses,
                gateways: s.gateways,
                mtu: s.mtu,
                routes: s.routes,
                excluded: s.excluded,
                full_ipv4: s.all_ipv4,
                full_ipv6: s.all_ipv6,
                dns,
            };
            BackendEvent::Tunnel { id, config: Box::new(config) }
        }
        Event::Connected { endpoint, server, transport } => {
            BackendEvent::Connected { endpoint, transport, servers: server.into_iter().collect() }
        }
        Event::Cipher { data, digest, control } => BackendEvent::Cipher { data, digest, control },
        Event::Stats { received, sent } => {
            BackendEvent::Stats(Stats { rx_bytes: received, tx_bytes: sent, last_handshake_secs: None })
        }
        Event::Exit(reason) => BackendEvent::Exit(reason),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_proxy_password_goes_only_to_a_proxy_that_asks() {
        let credentials = vpnsuite_protocol::Credentials {
            proxy_username: "p".into(),
            proxy_password: vpnsuite_protocol::Secret("secret".into()),
            ..Default::default()
        };
        let parse = |text: &str| super::Profile::parse(text).unwrap().0;
        let open = parse("client\nremote a\nproto tcp\nhttp-proxy p 80\n");
        let config = super::config(&open, &credentials);
        assert!(config.proxy_username.is_empty() && config.proxy_password.is_empty());
        let asks = parse("client\nremote a\nproto tcp\nhttp-proxy p 80 auto\n");
        let config = super::config(&asks, &credentials);
        assert_eq!((config.proxy_username.as_str(), config.proxy_password.as_str()), ("p", "secret"));
    }

    use super::*;

    #[test]
    fn answers_go_where_the_server_expects_them() {
        let config = |extra: &str, cookie: &str| {
            let text = format!("client\nremote h\nauth-user-pass\n{extra}");
            let credentials = Credentials {
                password: Secret("pass".into()),
                response: Some(Secret("123456".into())),
                challenge_cookie: Secret(cookie.into()),
                ..Default::default()
            };
            let c = config(&Profile::parse(&text).unwrap().0, &credentials);
            (c.password.to_string(), c.response.to_string(), c.password_has_code)
        };
        assert_eq!(config("static-challenge Code 1\n", ""), ("pass".into(), "123456".into(), false));
        assert_eq!(config("static-challenge Code 1 concat\n", ""), ("pass123456".into(), String::new(), true));
        assert_eq!(config("static-challenge Code 1 concat\n", "CRV1:x"), ("pass".into(), "123456".into(), false));
    }
}
