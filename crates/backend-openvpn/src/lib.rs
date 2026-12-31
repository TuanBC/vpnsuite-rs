//! OpenVPN sessions: translates between the daemon and the `ovpn-engine` package.

use anyhow::Result;
use ovpn_engine::{Config, Engine, Event, Step};
use std::sync::Arc;
use vpnsuite_backend::{BackendEvent, EventSink, Failure, Progress, Stats, TunnelSession};
use vpnsuite_core_net::{DnsConfig, ProcessRef, TunnelConfig};
use vpnsuite_protocol::Credentials;
use vpnsuite_protocol::profile::Profile;

pub use ovpn_engine::Options;

pub struct OpenVpn(Engine);

impl OpenVpn {
    pub fn start(options: &Options, profile: &Profile, credentials: &Credentials, events: EventSink) -> Result<Self> {
        let config = Config {
            profile: profile.render().into(),
            username: credentials.username.clone(),
            password: credentials.password.0.clone().into(),
            key_passphrase: credentials.key_passphrase.0.clone().into(),
            client: Some(format!("vpnsuite {}", vpnsuite_protocol::VERSION)),
            allow_legacy_ciphers: profile.needs_legacy_ciphers(),
        };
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
        Event::Cipher { data, control } => BackendEvent::Cipher { data, control },
        Event::Stats { received, sent } => {
            BackendEvent::Stats(Stats { rx_bytes: received, tx_bytes: sent, last_handshake_secs: None })
        }
        Event::Exit(reason) => BackendEvent::Exit(reason),
        _ => return None,
    })
}
