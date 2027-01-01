//! Types shared by the privileged daemon and its unprivileged clients.
//!
//! The wire format is newline-delimited JSON: clients send [`Request`]s and the
//! daemon answers with [`ServerMsg`]s. Events are only sent after
//! [`Command::Subscribe`].

pub mod crash;
pub mod options;
pub mod profile;
pub mod redact;
pub mod same_user;
pub mod time;
pub mod transport;

pub use options::{ProfileOptions, Security, Transport};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Set by `scripts/package.sh`, for example to mark nightly builds.
pub const VERSION: &str = match option_env!("VPNSUITE_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
/// Bumped on incompatible wire changes; reported in [`Status::protocol`].
pub const PROTOCOL_VERSION: u32 = 2;
/// Upper bound on one wire message. Profiles with inline keys are the largest.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// Longest time detailed logging stays on (24 h).
pub const MAX_LOG_DETAIL_SECS: u64 = 24 * 60 * 60;
/// Longest timed pause (24 h).
pub const MAX_PAUSE_SECS: u64 = 24 * 60 * 60;

/// Remove characters that could control a terminal or disguise text: control
/// codes (C0 and C1), and invisible or direction-changing ones. For everything
/// that a server or profile can influence and a person will read.
pub fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control() && !disguises(*c)).collect()
}

/// Unicode's format characters (category Cf, as of Unicode 16), the line and
/// paragraph separators, and letters that show as nothing.
fn disguises(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{890}'..='\u{891}'
        | '\u{8e2}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
        | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
        // Tags, which can carry a whole hidden text, and the rest of that invisible block.
        | '\u{e0000}'..='\u{e0fff}')
}

/// The host (and port) of a web address that may be opened in a browser, or
/// `None` for anything else. Such addresses come from servers, so only plain
/// `http` and `https` ones pass, in printable ASCII and without the tricks that
/// make one host look like another.
pub fn web_host(url: &str) -> Option<&str> {
    if url.len() > 2048 || !url.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"' | b'<' | b'>')) {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (address, after) = v6.split_once(']')?;
            address.parse::<std::net::Ipv6Addr>().ok()?;
            (address, if after.is_empty() { None } else { Some(after.strip_prefix(':')?) })
        }
        None => {
            let (host, port) = authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p)));
            if !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')) {
                return None;
            }
            (host, port)
        }
    };
    if host.is_empty() || port.is_some_and(|p| p.parse::<u16>().is_err()) {
        return None;
    }
    Some(authority)
}

/// [`web_host`] for the sign-in page that a server names: nor an address of
/// this computer or of a single link, where a server has no business to send a
/// browser. A name is not looked up, so one that leads there is not seen.
pub fn sign_in_host(url: &str) -> Option<&str> {
    let authority = web_host(url)?;
    let elsewhere = match authority.strip_prefix('[') {
        Some(v6) => {
            let address: std::net::Ipv6Addr = v6.split_once(']')?.0.parse().ok()?;
            match address.to_ipv4_mapped() {
                Some(v4) => remote_v4(v4),
                None => !(address.is_loopback() || address.is_unspecified() || address.is_unicast_link_local()),
            }
        }
        None => remote_name(authority.split(':').next()?),
    };
    elsewhere.then_some(authority)
}

/// Not loopback, link-local, "this network" (which reaches this computer too) or
/// broadcast.
fn remote_v4(address: std::net::Ipv4Addr) -> bool {
    !(address.is_loopback() || address.is_link_local() || address.is_broadcast() || address.octets()[0] == 0)
}

fn remote_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(address) = host.parse() {
        return remote_v4(address);
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    // A browser reads a host that ends in a number as an IPv4 address, also in
    // forms such as `127.1` or `0x7f000001`.
    let number = match last.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => last.bytes().all(|b| b.is_ascii_digit()),
    };
    let own = ["localhost", "localhost4", "localhost6", "ip6-localhost", "ip6-loopback"];
    !number && !own.contains(&last) && host != "localhost.localdomain" && host != "localhost6.localdomain6"
}

/// A string that is wiped on drop and never shown by `Debug`.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<secret>")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Credentials {
    pub username: String,
    pub password: Secret,
    /// Passphrase of an encrypted private key, if the profile has one.
    pub key_passphrase: Secret,
    /// The answer to a [`Challenge`] of the profile ([`ProfileInfo::static_challenge`])
    /// or of the server ([`Status::challenge`]), such as a one-time code. It is
    /// only good once: never keep it.
    pub response: Option<Secret>,
    /// For an HTTP proxy that asks for them ([`ProfileInfo::sign_in_proxy`]).
    pub proxy_username: String,
    pub proxy_password: Secret,
    /// What the server needs to match the answer to its question. Only the
    /// daemon has it and sets it; it never crosses the socket.
    #[serde(skip)]
    pub challenge_cookie: Secret,
}

/// A question that only the user can answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    /// The server's or profile's words, not ours.
    pub text: String,
    /// Whether the answer may be shown while it is typed.
    pub echo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub command: Command,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", content = "args", rename_all = "snake_case")]
pub enum Command {
    Status,
    ListProfiles,
    /// `config` must be self-contained: see [`profile::inline_external_files`].
    ImportProfile {
        name: String,
        config: String,
    },
    RemoveProfile {
        profile_id: String,
    },
    /// Put another configuration in a profile's place. Its id, name and
    /// settings stay, and so does what clients remember under the id.
    ReplaceProfile {
        profile_id: String,
        config: String,
    },
    /// Replace the settings of a profile. They apply from the next connect.
    SetProfileOptions {
        profile_id: String,
        options: ProfileOptions,
    },
    /// Give a profile another name; everything else, its id included, stays.
    RenameProfile {
        profile_id: String,
        name: String,
    },
    Connect {
        profile_id: String,
        credentials: Credentials,
        /// Should the attempt fail before it is ever connected, try again, with
        /// longer waits, until it is or until [`Command::Disconnect`] or
        /// [`Command::Cancel`]. Not after a rejected sign-in, and not where
        /// signing in needs a person: a one-time code, a question, a web page.
        #[serde(default)]
        retry: bool,
    },
    Disconnect,
    /// Give up a connection that is still being set up, such as when its
    /// question is not answered. Unlike [`Command::Disconnect`], it never opens
    /// traffic that is held: from [`State::Blocked`], it ends there again.
    Cancel,
    /// Answer [`Status::challenge`] while the session that asked is running. If
    /// it has ended, connect again with [`Credentials::response`].
    Respond {
        response: Secret,
    },
    /// Send traffic outside the tunnel while keeping the session alive.
    /// `None` pauses until an explicit resume.
    Pause {
        duration_secs: Option<u64>,
        /// Also stop all VPN traffic, keepalives included. WireGuard only.
        #[serde(default)]
        dormant: bool,
    },
    Resume,
    /// The next buffered log lines after `after_seq`. Ask again until none are
    /// left: a reply holds only as many as fit.
    Logs {
        after_seq: u64,
    },
    TelemetryHistory,
    LeakCheck,
    /// Record details ([`Severity::Debug`]) for this long; 0 ends it.
    SetLogDetail {
        duration_secs: u64,
    },
    /// Reply with the current status, then stream [`Event`]s.
    Subscribe,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Reply { id: u64, reply: Reply },
    Event { event: Event },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Reply {
    Ok,
    Error(String),
    Status(Box<Status>),
    Profiles(Vec<ProfileInfo>),
    Imported { profile: Box<ProfileInfo>, warnings: Vec<String> },
    Logs(Vec<LogLine>),
    Telemetry(Vec<Sample>),
    LeakCheck(LeakReport),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Event {
    Status(Box<Status>),
    Telemetry(Sample),
    Logs(Vec<LogLine>),
    Profiles(Vec<ProfileInfo>),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    /// The session is up but traffic goes over the normal network.
    Paused,
    /// The session dropped and is being re-established. Tunnel routes stay in
    /// place, so traffic is held rather than leaked.
    Reconnecting,
    Disconnecting,
    /// The session ended by itself. Traffic that used it is refused until the
    /// user disconnects or connects again.
    Blocked,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub protocol: u32,
    /// The daemon's [`VERSION`]; empty from daemons that do not say.
    #[serde(default)]
    pub version: String,
    pub state: State,
    /// Human-readable progress such as "Authenticating".
    pub detail: String,
    pub profile_id: Option<String>,
    pub profile_name: Option<String>,
    /// Seconds since the session was first established.
    pub connected_secs: Option<u64>,
    /// Seconds until auto-resume; `None` when not paused or paused indefinitely.
    pub pause_remaining_secs: Option<u64>,
    /// Seconds for which details are still logged; `None` when they are not.
    #[serde(default)]
    pub detailed_log_secs: Option<u64>,
    /// Why the last session failed, cleared by the next connect.
    pub last_error: Option<String>,
    /// The last failure was a rejected username, password or passphrase.
    pub auth_failed: bool,
    /// Traffic that the VPN takes is refused, with no tunnel to carry it.
    #[serde(default)]
    pub held: bool,
    /// The server waits for an answer. Disconnected or blocked, it takes a new
    /// [`Command::Connect`]; otherwise [`Command::Respond`].
    #[serde(default)]
    pub challenge: Option<Challenge>,
    /// The web page on which the server wants the user to sign in. It passed
    /// [`web_host`]; a client shows it and opens it only when asked to.
    #[serde(default)]
    pub sign_in_url: Option<String>,
    pub session: Option<SessionDetails>,
}

impl Status {
    /// What to tell the user if the daemon that sent this speaks another
    /// version of the protocol than this program, which is so after an update
    /// until both have been restarted.
    pub fn mismatch(&self) -> Option<String> {
        if self.protocol == PROTOCOL_VERSION {
            return None;
        }
        let restart = if self.protocol > PROTOCOL_VERSION {
            "Close this program and start it again"
        } else {
            "Restart the VPN service, or the computer"
        };
        let service = if self.version.is_empty() { "unknown".to_owned() } else { printable(&self.version) };
        Some(format!(
            "The VPN service (version {service}) and this program (version {VERSION}) do not fit together. {restart}."
        ))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    #[default]
    OpenVpn,
    WireGuard,
}

impl ProfileKind {
    /// WireGuard files start with an `[Interface]` section, which no OpenVPN
    /// profile contains.
    pub fn detect(text: &str) -> Self {
        let section = |l: &str| l.trim().trim_start_matches('\u{feff}').eq_ignore_ascii_case("[interface]");
        if text.lines().any(section) { Self::WireGuard } else { Self::OpenVpn }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::OpenVpn => "OpenVPN",
            Self::WireGuard => "WireGuard",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionDetails {
    pub interface: String,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub search_domains: Vec<String>,
    /// `address:port`
    pub endpoint: Option<String>,
    pub transport: Option<String>,
    pub data_cipher: Option<String>,
    pub control_cipher: Option<String>,
    pub mtu: Option<u32>,
    pub full_tunnel: bool,
    pub ipv6_mode: Ipv6Mode,
    pub routes: Vec<String>,
    /// Networks that the server or profile keeps outside the tunnel.
    #[serde(default)]
    pub excluded: Vec<String>,
    /// What the user should know about this connection's protection.
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Mode {
    /// Split tunnel: IPv6 is left alone.
    #[default]
    Untouched,
    Tunneled,
    /// Full IPv4 tunnel without IPv6 support: IPv6 is blocked so it cannot leak.
    Blocked,
}

/// Where the sign-in of a profile goes, so that a client does not send what it
/// remembers to another place. Nothing secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignInTo {
    /// The profile's servers, as shown to people.
    pub servers: String,
    /// Changes with the servers, and with how their certificate is checked.
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProfileInfo {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub kind: ProfileKind,
    /// First remote as `host:port`.
    pub server: String,
    pub transport: String,
    pub needs_credentials: bool,
    pub needs_key_passphrase: bool,
    /// Ask this together with the username and password, every time.
    #[serde(default)]
    pub static_challenge: Option<Challenge>,
    /// See [`profile::Profile::weaknesses`].
    #[serde(default)]
    pub weaknesses: Vec<String>,
    #[serde(default)]
    pub options: ProfileOptions,
    /// WireGuard: the public key of this computer, which the server has to
    /// know. Nothing secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<Box<str>>,
    /// The HTTP proxy (`host:port`) that a user name and password are needed
    /// for, beside those of the VPN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_proxy: Option<Box<str>>,
    /// OpenVPN: the servers that the VPN's user name and password go to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in_to: Option<Box<SignInTo>>,
    /// Why the stored profile cannot be used, as when a newer version wrote it.
    /// It is listed so that it does not vanish; the other fields but `id` and
    /// `name` then say nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<Box<str>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub unix_ms: u64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    /// Totals since the session was started, across reconnects.
    pub rx_total: u64,
    pub tx_total: u64,
    /// Age of the last handshake. WireGuard only.
    #[serde(default)]
    pub last_handshake_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Debug,
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogLine {
    pub seq: u64,
    pub unix_ms: u64,
    pub severity: Severity,
    pub message: String,
}

/// Where the operating system would send traffic right now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeakReport {
    pub ipv4: Egress,
    pub ipv6: Egress,
    pub dns: Vec<DnsEgress>,
    /// Problems given the current state; empty when everything is as intended.
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsEgress {
    pub server: String,
    pub egress: Egress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "via", content = "interface", rename_all = "snake_case")]
pub enum Egress {
    Tunnel,
    Direct(String),
    /// No route, or an explicit block.
    Unreachable,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// After an update, or a downgrade, the program and the service are of
    /// different versions until both are restarted.
    #[test]
    fn profiles_and_status_of_other_versions_are_understood() {
        // The fewest fields that any version with this protocol sends.
        let older = r#"{"id":"a","name":"n","server":"h:1","transport":"UDP",
            "needs_credentials":false,"needs_key_passphrase":false}"#;
        let profile: ProfileInfo = serde_json::from_str(older).unwrap();
        assert_eq!(profile.unreadable, None);
        let status = r#"{"protocol":2,"state":"blocked","detail":"","profile_id":null,"profile_name":null,
            "connected_secs":null,"pause_remaining_secs":null,"last_error":null,"auth_failed":false,"session":null}"#;
        assert_eq!(serde_json::from_str::<Status>(status).unwrap().state, State::Blocked);
        // A newer one may say more, which an older program passes over.
        let mut newer = serde_json::to_value(&profile).unwrap();
        newer["added_later"] = 1.into();
        assert_eq!(serde_json::from_value::<ProfileInfo>(newer).unwrap(), profile);
    }

    #[test]
    fn requests_round_trip() {
        for command in [
            Command::Status,
            Command::Pause { duration_secs: Some(60), dormant: false },
            Command::Connect {
                retry: false,
                profile_id: "x".into(),
                credentials: Credentials {
                    username: "u".into(),
                    password: Secret("p\"\n".into()),
                    response: Some(Secret("123456".into())),
                    ..Default::default()
                },
            },
            Command::Respond { response: Secret("123456".into()) },
            Command::Cancel,
        ] {
            let json = serde_json::to_string(&Request { id: 7, command }).unwrap();
            assert!(!json.contains('\n'));
            let back: Request = serde_json::from_str(&json).unwrap();
            assert_eq!(back.id, 7);
            assert_eq!(serde_json::to_string(&back).unwrap(), json);
        }
    }

    #[test]
    fn replies_round_trip() {
        for reply in [Reply::Ok, Reply::Error("no".into()), Reply::Status(Box::default()), Reply::Logs(vec![])] {
            let json = serde_json::to_string(&ServerMsg::Reply { id: 1, reply }).unwrap();
            let back: ServerMsg = serde_json::from_str(&json).unwrap();
            assert_eq!(serde_json::to_string(&back).unwrap(), json);
        }
    }

    #[test]
    fn tells_profiles_apart() {
        assert_eq!(ProfileKind::detect("\u{feff}# x\n [interface] \nPrivateKey = a"), ProfileKind::WireGuard);
        assert_eq!(ProfileKind::detect("client\nremote a\n<ca>\n</ca>\n"), ProfileKind::OpenVpn);
    }

    #[test]
    fn untrusted_text_is_defused() {
        assert_eq!(printable("a\x1b[31m\u{9b}b\u{202e}c\r\n\u{200b}é"), "a[31mbcé");
        // Arabic letter mark, soft hyphen, Mongolian vowel separator, tags, fillers.
        for hidden in ['\u{61c}', '\u{ad}', '\u{180e}', '\u{e0001}', '\u{e0041}', '\u{e007f}', '\u{3164}', '\u{2066}'] {
            assert_eq!(printable(&format!("a{hidden}b")), "ab", "{hidden:?}");
        }
        // Ordinary text of other scripts stays.
        assert_eq!(printable("Zürich 東京 العربية 🔒"), "Zürich 東京 العربية 🔒");
    }

    #[test]
    fn only_plain_web_addresses_may_be_opened() {
        for (url, host) in [
            ("https://sso.example/login?a=1&b=%20#x", "sso.example"),
            ("HTTP://10.0.0.1:8080", "10.0.0.1:8080"),
            ("https://[2001:db8::1]:443/", "[2001:db8::1]:443"),
            ("https://xn--bcher-kva.example", "xn--bcher-kva.example"),
        ] {
            assert_eq!(web_host(url), Some(host), "{url}");
        }
        for url in [
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://h/",
            "https:/h",
            "https://",
            "https://:443/",
            "https://bank.example@evil.example/",
            "https://evil.example\\@bank.example/",
            "https://h/a b",
            "https://h/\n",
            "https://h/\u{202e}",
            "https://bücher.example/",
            "https://h%2e/",
            "https://h:99999/",
            "https://[nonsense]/",
            "https://[::1]evil/",
            "-https://h",
        ] {
            assert_eq!(web_host(url), None, "{url:?}");
        }
        assert_eq!(web_host(&format!("https://h/{}", "a".repeat(3000))), None);
    }

    #[test]
    fn a_sign_in_page_is_never_on_this_computer_or_link() {
        for url in [
            "https://sso.example/x",
            "http://10.0.0.1:8080",
            "https://192.168.1.1/",
            "https://[2001:db8::1]:443/",
            "https://[fd00::1]/",
            "https://localhost.example/",
            "https://1password.example/",
        ] {
            assert!(sign_in_host(url).is_some(), "{url}");
        }
        for url in [
            "https://localhost/",
            "https://LocalHost.:8443/",
            "https://a.localhost/",
            "https://localhost.localdomain/",
            "https://ip6-localhost/",
            "https://127.0.0.1/",
            "https://127.9.9.9./",
            "https://127.1/",
            "https://2130706433/",
            "https://0x7f000001/",
            "https://017700000001/",
            "https://0.0.0.0/",
            "https://0/",
            "https://169.254.169.254/latest",
            "https://[::1]/",
            "https://[::]/",
            "https://[fe80::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:169.254.0.1]/",
            "file:///etc/passwd",
        ] {
            assert_eq!(sign_in_host(url), None, "{url}");
        }
    }

    #[test]
    fn debug_never_prints_secrets() {
        let c = Credentials {
            username: "u".into(),
            password: Secret("hunter2".into()),
            key_passphrase: Secret("k3y".into()),
            response: Some(Secret("424242".into())),
            proxy_username: "p".into(),
            proxy_password: Secret("pr0xy".into()),
            challenge_cookie: Secret("CRV1:cookie".into()),
        };
        let s = format!("{c:?} {:?}", Command::Respond { response: Secret("424242".into()) });
        assert!(
            !s.contains("hunter2")
                && !s.contains("k3y")
                && !s.contains("424242")
                && !s.contains("CRV1")
                && !s.contains("pr0xy")
        );
    }

    #[test]
    fn a_client_cannot_set_or_see_the_cookie() {
        let sent = Credentials { challenge_cookie: Secret("CRV1:cookie".into()), ..Default::default() };
        assert!(!serde_json::to_string(&sent).unwrap().contains("cookie"));
        let received: Credentials = serde_json::from_str(r#"{"challenge_cookie":"CRV1:forged"}"#).unwrap();
        assert!(received.challenge_cookie.0.is_empty());
    }
}
