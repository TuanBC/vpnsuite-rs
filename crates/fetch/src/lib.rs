//! Downloads a profile from an `https` address.
//!
//! Only the unprivileged clients use this: the service never fetches anything,
//! and this crate must not become one of its dependencies. What comes back is
//! given to the service like the text of a file, and checked there the same way.
//! Nothing it names is ever read from this computer.
//!
//! An address can carry a token, so it is never logged or repeated in errors.

use anyhow::{Result, anyhow, bail};
use std::collections::HashSet;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;
use ureq::Agent;
use ureq::ResponseExt;
use ureq::tls::{RootCerts, TlsConfig};
use vpnsuite_protocol::profile::{MAX_PROFILE_BYTES, Profile};
use vpnsuite_protocol::{ProfileKind, Security, printable, web_host};

/// For all of it: looking up, connecting, redirects and the transfer.
const TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REDIRECTS: u32 = 5;

/// A profile as downloaded, with what to show before it is saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downloaded {
    /// The host that sent the file, after redirects.
    pub from: String,
    /// Every VPN server that the profile names.
    pub servers: Vec<String>,
    /// What else it asks for, as label and value: a proxy, name servers, routes
    /// and the like.
    pub details: Vec<(&'static str, String)>,
    /// Why the profile is less safe than usual.
    pub weaknesses: Vec<String>,
    /// From the file's name in the address.
    pub name: String,
    /// The file. It holds keys: do not show or log it.
    pub config: vpnsuite_protocol::Secret,
}

/// Whether `text` is meant as a web address rather than a file.
pub fn is_url(text: &str) -> bool {
    let starts = |scheme: &str| text.get(..scheme.len()).is_some_and(|s| s.eq_ignore_ascii_case(scheme));
    starts("https://") || starts("http://")
}

/// Download the profile at `url`. Blocks for at most `TIMEOUT`.
pub fn download(url: &str) -> Result<Downloaded> {
    get(url, agent(RootCerts::PlatformVerifier, TIMEOUT).build().into())
}

/// *ring* rather than the library's newer default, which needs another C
/// library to be built for every system. It has no post-quantum key exchange,
/// which is why it is marked deprecated; nothing secret is sent from here.
#[allow(deprecated)]
fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn agent(roots: RootCerts, timeout: Duration) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    let tls = TlsConfig::builder().root_certs(roots).unversioned_rustls_crypto_provider(Arc::new(provider())).build();
    // Verification cannot be turned off. `https_only` also covers redirects.
    Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .max_redirects(MAX_REDIRECTS)
        .max_redirects_will_error(true)
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .user_agent(concat!("vpnsuite/", env!("CARGO_PKG_VERSION")))
}

fn get(url: &str, agent: Agent) -> Result<Downloaded> {
    let url = url.trim();
    let scheme = url.split_once("://").map(|(s, _)| s);
    if !scheme.is_some_and(|s| s.eq_ignore_ascii_case("https")) {
        bail!("only https:// addresses are downloaded: anything else could be changed on the way");
    }
    if web_host(url).is_none() {
        bail!("this is not a plain web address; a name and password in it are not supported");
    }
    let mut response = agent.get(url).call().map_err(explain)?;
    let status = response.status();
    if status.as_u16() != 200 {
        bail!("the server answered with status {}", status.as_u16());
    }
    let last = response.get_uri().clone();
    // Without a name before the host, which a redirect could choose to look
    // like another host.
    let authority = last.authority().map(|a| a.as_str().rsplit('@').next().unwrap_or_default());
    let from = authority.map(printable).unwrap_or_default();
    let mut bytes = Vec::new();
    let limit = MAX_PROFILE_BYTES as u64 + 1;
    response.body_mut().as_reader().take(limit).read_to_end(&mut bytes).map_err(|e| explain(ureq::Error::from(e)))?;
    if bytes.len() > MAX_PROFILE_BYTES {
        bail!("the file is too large for a profile");
    }
    let config = String::from_utf8(bytes).map_err(|_| anyhow!("what was downloaded is not a text file"))?;
    // The reason can quote the file.
    let Preview { servers, details, weaknesses } =
        preview(&config).map_err(|e| anyhow!("{}", printable(&e.to_string())))?;
    let file = last.path().rsplit('/').find(|s| !s.is_empty()).unwrap_or_default();
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    let name: String = printable(stem).chars().take(100).collect();
    let name = if name.trim().is_empty() { from.clone() } else { name };
    Ok(Downloaded { from, servers, details, weaknesses, name, config: vpnsuite_protocol::Secret(config) })
}

/// What to show of a profile before it is saved.
struct Preview {
    servers: Vec<String>,
    details: Vec<(&'static str, String)>,
    weaknesses: Vec<String>,
}

/// Nothing is cut off: what is not shown could not be checked. The file is
/// limited in size, and so is all of this. The service checks the file again,
/// and decides.
fn preview(config: &str) -> Result<Preview> {
    let (mut servers, mut details, weaknesses) = match ProfileKind::detect(config) {
        ProfileKind::OpenVpn => {
            let (profile, _) = Profile::parse(config).map_err(|e| anyhow!("not a usable profile: {e}"))?;
            let shown = |r: vpnsuite_protocol::profile::Remote| {
                let host = if r.host.contains(':') { format!("[{}]", r.host) } else { r.host };
                format!("{host}:{}", r.port)
            };
            let servers = profile.remotes().into_iter().map(shown).collect::<Vec<_>>();
            let mut details = profile.requests();
            if profile.check_security(Security::Standard).is_err() {
                details.push(("Note", "it does not connect unless you allow it in its settings".to_owned()));
            }
            (servers, details, profile.weaknesses())
        }
        ProfileKind::WireGuard => (endpoints(config), wireguard_details(config), Vec::new()),
    };
    let mut seen = HashSet::new();
    servers = servers.iter().map(|s| printable(s).chars().take(260).collect()).collect();
    servers.retain(|s: &String| seen.insert(s.clone()));
    if servers.is_empty() {
        bail!("not a usable profile: it names no server");
    }
    details.iter_mut().for_each(|(_, value)| *value = printable(value));
    Ok(Preview { servers, details, weaknesses })
}

/// The settings of a WireGuard file, as name and value.
fn settings(config: &str) -> impl Iterator<Item = (&str, &str)> {
    config.lines().filter_map(|line| {
        let line = line.split('#').next().unwrap_or_default().trim();
        let (key, value) = line.split_once('=')?;
        Some((key.trim(), value.trim()))
    })
}

/// Name servers, and the networks that the peers take.
fn wireguard_details(config: &str) -> Vec<(&'static str, String)> {
    [("DNS", "dns"), ("Routes", "allowedips")]
        .into_iter()
        .filter_map(|(label, name)| {
            let values: Vec<&str> = settings(config)
                .filter(|(key, value)| key.eq_ignore_ascii_case(name) && !value.is_empty())
                .map(|(_, value)| value)
                .collect();
            (!values.is_empty()).then(|| (label, values.join(", ")))
        })
        .collect()
}

/// Each peer's `Endpoint`: of several, the service takes the last one.
fn endpoints(config: &str) -> Vec<String> {
    let mut peers: Vec<Option<&str>> = vec![None];
    for line in config.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.starts_with('[') {
            peers.push(None);
        } else if let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("endpoint")
            && let Some(peer) = peers.last_mut()
        {
            *peer = Some(value.trim());
        }
    }
    peers.into_iter().flatten().map(str::to_owned).collect()
}

/// What went wrong, without the address.
fn explain(error: ureq::Error) -> anyhow::Error {
    use ureq::Error as E;
    match error {
        E::RequireHttpsOnly(_) => anyhow!("the server redirects to an address that is not https"),
        E::TooManyRedirects => anyhow!("the server redirects too many times"),
        E::Timeout(_) => anyhow!("the download took too long"),
        E::HostNotFound => anyhow!("the server's name was not found"),
        E::Io(e) => anyhow!("the download failed: {}", shown(&e)),
        E::Rustls(e) => anyhow!("no secure connection to the server: {}", shown(&e)),
        E::Tls(e) => anyhow!("no secure connection to the server: {}", shown(&e)),
        E::ConnectionFailed => anyhow!("cannot connect to the server"),
        _ => anyhow!("the download failed"),
    }
}

/// An error that can quote what the server sent, such as the names in its
/// certificate.
fn shown(error: &dyn std::fmt::Display) -> String {
    printable(&error.to_string()).chars().take(300).collect()
}

#[cfg(test)]
mod tests;
