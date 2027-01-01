//! `.ovpn` profile parsing.
//!
//! OpenVPN configs can run commands and read or write arbitrary files, and the
//! daemon is privileged while profiles come from unprivileged users. The daemon
//! therefore never passes a user's text on: it parses the file, keeps only
//! directives from `ALLOWED`, and renders a fresh config with its own quoting.

use crate::options::{ProfileOptions, Security, Transport};
use base64::Engine as _;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::Path;

/// Directives that only affect the protocol, TLS or pushed network settings.
/// Nothing here can name a file, load a module or run a command.
const ALLOWED: &[&str] = &[
    "allow-compression",
    "auth",
    "auth-nocache",
    "auth-user-pass",
    "block-ipv6",
    "cipher",
    "client",
    "comp-lzo",
    "compress",
    "connect-retry",
    "connect-timeout",
    "data-ciphers",
    "data-ciphers-fallback",
    "dhcp-option",
    "dns",
    "explicit-exit-notify",
    "float",
    "hand-window",
    "http-proxy",
    "key-direction",
    "keepalive",
    "link-mtu",
    "mssfix",
    "ncp-ciphers",
    "nobind",
    "peer-fingerprint",
    "ping",
    "ping-exit",
    "ping-restart",
    "port",
    "proto",
    "pull",
    "pull-filter",
    "push-peer-info",
    "rcvbuf",
    "redirect-gateway",
    "redirect-private",
    "remote",
    "remote-cert-eku",
    "remote-cert-ku",
    "remote-cert-tls",
    "remote-random",
    "remote-random-hostname",
    "reneg-bytes",
    "reneg-pkts",
    "reneg-sec",
    "route",
    "route-gateway",
    "route-ipv6",
    "route-metric",
    "route-nopull",
    "rport",
    "server-poll-timeout",
    "sndbuf",
    "static-challenge",
    "tls-cert-profile",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-client",
    "tls-groups",
    "tls-remote",
    "tls-timeout",
    "tls-version-max",
    "tls-version-min",
    "topology",
    "tran-window",
    "tun-mtu",
    "verify-x509-name",
];

/// The directives that may also stand in a `<connection>` block: those that say
/// how to reach one server. None of their arguments is a path.
const IN_CONNECTION: &[&str] = &[
    "connect-retry",
    "connect-timeout",
    "explicit-exit-notify",
    "float",
    "link-mtu",
    "mssfix",
    "nobind",
    "port",
    "proto",
    "remote",
    "rport",
    "server-poll-timeout",
    "tun-mtu",
];

/// Dropped without a warning: common, harmless, and handled by the daemon.
const IGNORED: &[&str] = &[
    "block-outside-dns",
    "dev",
    "dev-node",
    "dev-type",
    "disable-dco",
    "fast-io",
    "ip-win32",
    "mute",
    "mute-replay-warnings",
    "persist-key",
    "persist-tun",
    "register-dns",
    "resolv-retry",
    "route-delay",
    "route-method",
    "setenv",
    "tap-sleep",
    "verb",
    "windows-driver",
];

/// Material that may appear as an inline `<tag>` block.
const INLINE: &[&str] = &[
    "ca",
    "cert",
    "crl-verify",
    "extra-certs",
    "key",
    "peer-fingerprint",
    "pkcs12",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
];

/// OpenVPN 2 reads config files in 256-byte chunks. A longer line would be
/// split there, and its tail could be read as a closing tag.
const MAX_LINE: usize = 250;

/// OpenVPN 3 accepts no larger profile.
pub const MAX_PROFILE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ProfileError {}

fn err<T>(message: impl Into<String>) -> Result<T, ProfileError> {
    Err(ProfileError(message.into()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Directive(Vec<String>),
    Inline { tag: String, lines: Vec<String> },
    Connection(Vec<Vec<String>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub host: String,
    pub port: String,
    pub proto: String,
}

/// Why a profile with this directive must not be imported. Leaving it out would
/// give a connection that checks less than the profile asks for, or one without
/// the client certificate that it expects.
fn refusal(name: &str) -> Option<&'static str> {
    Some(match name {
        "socks-proxy" => "socks-proxy is not supported",
        "secret" => "static-key profiles are not supported",
        "verify-hash" => {
            "this profile checks the server with \"verify-hash\", which OpenVPN 3 cannot do; ask for a profile that \
             uses \"peer-fingerprint\" or \"verify-x509-name\" instead"
        }
        "x509-username-field" => {
            "this profile uses \"x509-username-field\", which OpenVPN 3 does not support, so the server certificate \
             would not be checked as it asks; ask for a profile without it"
        }
        "cryptoapicert" => "certificates from the Windows certificate store are not supported",
        "pkcs11-id" | "pkcs11-id-management" => "certificates on smart cards and tokens (PKCS#11) are not supported",
        _ => return None,
    })
}

/// The `dns` settings that are used. Others, such as encrypted transport, are
/// reported as left out. OpenVPN 3 parses the values again.
fn valid_dns(tokens: &[String]) -> bool {
    let domain = |d: &String| {
        !d.is_empty() && d.len() <= 253 && d.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
    };
    let address = |a: &String| !a.is_empty() && a.chars().all(|c| c.is_ascii_hexdigit() || ".:[]".contains(c));
    match tokens.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [_, "search-domains", _, ..] => tokens[2..].iter().all(domain),
        [_, "server", priority, "address", _, ..] => {
            priority.parse::<i8>().is_ok() && tokens.len() <= 12 && tokens[4..].iter().all(address)
        }
        [_, "server", priority, "resolve-domains", _, ..] => {
            priority.parse::<i8>().is_ok() && tokens[4..].iter().all(domain)
        }
        _ => false,
    }
}

fn valid_proxy(tokens: &[String]) -> bool {
    matches!(tokens, [_, host, port, how @ ..]
        if proxy_method(how).is_some() && crate::options::host_port(&proxy_address(host, port)).is_some())
}

/// What follows the port of `http-proxy`, as OpenVPN 3 reads it: how to sign in,
/// "none" for not at all. `None` if it is something else, such as the file with a
/// password that OpenVPN 2 allows there. "stdin" is how OpenVPN 2 says that the
/// user is to be asked.
fn proxy_method(how: &[String]) -> Option<&'static str> {
    let known = |word: &str| ["none", "auto", "auto-nct", "basic", "digest", "ntlm"].into_iter().find(|k| *k == word);
    match how {
        [] => Some("none"),
        [word] if word == "stdin" => Some("auto"),
        [word] => known(word),
        [file, method] if file == "stdin" => known(method),
        _ => None,
    }
}

/// `host:port` of a proxy, as [`crate::options::host_port`] reads it.
fn proxy_address(host: &str, port: &str) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

/// `static-challenge`: ask the user for more than a password, such as a one-time
/// code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticChallenge {
    /// What to ask, in the profile's words.
    pub text: String,
    /// Whether the answer may be shown while it is typed.
    pub echo: bool,
    /// The answer goes right after the password, instead of beside it.
    pub concat: bool,
}

/// A profile reduced to directives that are safe for a privileged process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    items: Vec<Item>,
}

/// Split a line the way OpenVPN does: whitespace separated, `"` and `'` quotes,
/// backslash escapes outside single quotes, `#` or `;` starting a comment.
fn tokenize(line: &str) -> Result<Vec<String>, ProfileError> {
    let mut tokens = Vec::new();
    let mut current: Option<String> = None;
    let mut quote = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('\'') => current.get_or_insert_default().push(c),
            _ if c == '\\' => match chars.next() {
                Some(e) => current.get_or_insert_default().push(e),
                None => return err("line ends in a backslash"),
            },
            Some(_) => current.get_or_insert_default().push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                current.get_or_insert_default();
            }
            None if c.is_whitespace() => tokens.extend(current.take()),
            None if (c == '#' || c == ';') && current.is_none() => break,
            None => current.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return err("unterminated quote");
    }
    tokens.extend(current);
    Ok(tokens)
}

fn quote(token: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.:/+=,@%*!".contains(c);
    if !token.is_empty() && token.chars().all(plain) {
        return token.to_owned();
    }
    format!("\"{}\"", token.replace('\\', "\\\\").replace('"', "\\\""))
}

fn opening_tag(line: &str) -> Option<&str> {
    let tag = line.trim().strip_prefix('<')?.strip_suffix('>')?;
    (!tag.is_empty() && tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')).then_some(tag)
}

fn parse_items(text: &str) -> Result<Vec<Item>, ProfileError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return err("the profile contains binary data");
    }
    let mut items = Vec::new();
    let mut lines = text.lines().enumerate();
    while let Some((index, line)) = lines.next() {
        let number = index + 1;
        let at = |e: ProfileError| ProfileError(format!("line {number}: {e}"));
        let Some(tag) = opening_tag(line) else {
            let mut tokens = tokenize(line).map_err(at)?;
            if let Some(name) = tokens.first_mut() {
                if let Some(stripped) = name.strip_prefix("--") {
                    *name = stripped.to_owned();
                }
                items.push(Item::Directive(tokens));
            }
            continue;
        };
        let close = format!("</{tag}>");
        let mut body = Vec::new();
        loop {
            match lines.next() {
                Some((_, l)) if l.trim_start().starts_with(&close) => break,
                Some((_, l)) => body.push(l.trim_end().to_owned()),
                None => return err(format!("line {number}: <{tag}> is never closed")),
            }
        }
        items.push(if tag == "connection" {
            Item::Connection(connection_entries(&body).map_err(at)?)
        } else {
            Item::Inline { tag: tag.to_owned(), lines: body }
        });
    }
    Ok(items)
}

/// The lines of a `<connection>` block. Of a block inside it only the tag is
/// kept, as `<tag>`: what it holds, which may be a key, must not be read as
/// directives and named in warnings.
fn connection_entries(body: &[String]) -> Result<Vec<Vec<String>>, ProfileError> {
    let mut entries = Vec::new();
    let mut lines = body.iter();
    while let Some(line) = lines.next() {
        let Some(tag) = opening_tag(line) else {
            let tokens = tokenize(line)?;
            if !tokens.is_empty() {
                entries.push(tokens);
            }
            continue;
        };
        let close = format!("</{tag}>");
        if !lines.by_ref().any(|l| l.trim_start().starts_with(&close)) {
            return err(format!("<{tag}> is never closed"));
        }
        entries.push(vec![format!("<{tag}>")]);
    }
    Ok(entries)
}

fn render_items(items: &[Item]) -> String {
    let directive = |tokens: &[String]| tokens.iter().map(|t| quote(t)).collect::<Vec<_>>().join(" ") + "\n";
    let mut out = String::new();
    for item in items {
        match item {
            Item::Directive(tokens) => out += &directive(tokens),
            Item::Inline { tag, lines } => {
                out += &format!("<{tag}>\n{}\n</{tag}>\n", lines.join("\n"));
            }
            Item::Connection(entries) => {
                out += "<connection>\n";
                entries.iter().for_each(|e| out += &directive(e));
                out += "</connection>\n";
            }
        }
    }
    out
}

/// Keep only what belongs into a block: PEM sections, or fingerprints.
///
/// OpenVPN 3 reads `# OVPN_ACCESS_SERVER_...` comments as options wherever they
/// are, so nothing else may pass. It also keeps other content of a file, which a
/// hostile profile could name, from being copied.
fn block_content<'a>(tag: &str, lines: impl Iterator<Item = &'a str>) -> Result<Vec<String>, ProfileError> {
    let mut kept = Vec::new();
    let mut inside = false;
    if tag == "pkcs12" {
        // The bundle itself, in base64. The engine reads it.
        let base64 = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=');
        for line in lines.map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
            if !line.chars().all(base64) {
                return err("pkcs12 is damaged");
            }
            kept.push(line.to_owned());
        }
        // Every bundle is a DER sequence, which begins like this.
        if !kept.first().is_some_and(|line| line.starts_with('M')) {
            return err("pkcs12 contains no PKCS#12 bundle");
        }
        return Ok(kept);
    }
    for line in lines.map(str::trim) {
        if tag == "peer-fingerprint" {
            if !line.is_empty() && line.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
                kept.push(line.to_owned());
            }
            continue;
        }
        let label = |l: &str| l.chars().all(|c| c.is_ascii_alphanumeric() || c == ' ');
        let marker = |start: &str| line.strip_prefix(start).and_then(|l| l.strip_suffix("-----")).is_some_and(label);
        let data = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=');
        // Encrypted keys in the older format have these two headers.
        let header = |c: char| c.is_ascii_alphanumeric() || matches!(c, ',' | '-' | ' ');
        let is_header =
            ["Proc-Type: ", "DEK-Info: "].iter().any(|h| line.strip_prefix(h).is_some_and(|v| v.chars().all(header)));
        if marker("-----BEGIN ") {
            inside = true;
            kept.push(line.to_owned());
        } else if inside && marker("-----END ") {
            inside = false;
            kept.push(line.to_owned());
        } else if inside && (line.is_empty() || line.chars().all(data) || is_header) {
            kept.push(line.to_owned());
        } else if inside && !line.starts_with('#') {
            return err(format!("{tag} is damaged"));
        }
    }
    if inside || kept.is_empty() {
        return err(format!("{tag} contains no complete PEM block"));
    }
    Ok(kept)
}

/// Read a file that a profile refers to. The profile may be hostile, so only
/// ordinary files next to it or below are read, and never more than fits.
fn read_beside(base_dir: &Path, name: &str) -> Result<Vec<u8>, String> {
    let base = base_dir.canonicalize().map_err(|e| e.to_string())?;
    let path = base.join(name).canonicalize().map_err(|e| e.to_string())?;
    if !path.starts_with(&base) {
        return Err("it is outside of the profile's folder; copy it there if you trust the profile".into());
    }
    if !path.is_file() {
        return Err("it is not an ordinary file".into());
    }
    let mut content = Vec::new();
    let file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
    file.take(MAX_PROFILE_BYTES as u64 + 1).read_to_end(&mut content).map_err(|e| e.to_string())?;
    if content.len() > MAX_PROFILE_BYTES {
        return Err("it is too large".into());
    }
    Ok(content)
}

/// A file as the lines of its inline block.
fn inline_lines(tag: &str, content: Vec<u8>) -> Result<Vec<String>, String> {
    if tag == "pkcs12" {
        // The one binary file. Base64 lines of the usual length.
        let text = base64::engine::general_purpose::STANDARD.encode(content);
        let lines = text.as_bytes().chunks(64).map(|line| String::from_utf8_lossy(line).into_owned());
        return Ok(lines.collect());
    }
    let text = String::from_utf8(content).map_err(|_| "it is not a text (PEM) file".to_owned())?;
    Ok(text.lines().map(str::to_owned).collect())
}

/// Replace `ca ca.crt`-style references with inline blocks.
///
/// Runs in the client, with the user's own file permissions, so the daemon
/// never opens a path chosen by a user.
pub fn inline_external_files(text: &str, base_dir: &Path) -> Result<String, ProfileError> {
    let mut out = Vec::new();
    for item in parse_items(text)? {
        let Item::Directive(tokens) = &item else {
            out.push(item);
            continue;
        };
        let tag = tokens[0].as_str();
        if tag == "auth-user-pass" {
            out.push(Item::Directive(vec![tag.to_owned()])); // the user is asked instead
            continue;
        }
        let Some(file) =
            tokens.get(1).filter(|f| *f != "[inline]" && INLINE.contains(&tag) && tag != "peer-fingerprint")
        else {
            out.push(item);
            continue;
        };
        let lines = read_beside(base_dir, file)
            .and_then(|content| inline_lines(tag, content))
            .map_err(|e| ProfileError(format!("{tag}: cannot use {file}: {e}")))?;
        if let Some(direction) = tokens.get(2).filter(|_| tag == "tls-auth") {
            out.push(Item::Directive(vec!["key-direction".into(), direction.clone()]));
        }
        let lines = block_content(tag, lines.iter().map(String::as_str))?;
        out.push(Item::Inline { tag: tag.to_owned(), lines });
    }
    Ok(render_items(&out))
}

impl Profile {
    /// Parse and sanitize. The second value lists directives that were left out.
    pub fn parse(text: &str) -> Result<(Self, Vec<String>), ProfileError> {
        if text.len() > MAX_PROFILE_BYTES {
            return err("the profile is too large");
        }
        let mut dropped = BTreeSet::<String>::new();
        let keep = |tokens: &[String], dropped: &mut BTreeSet<String>| -> Result<bool, ProfileError> {
            let name = tokens[0].as_str();
            if let Some(reason) = refusal(name) {
                return err(reason);
            }
            match name {
                "static-challenge"
                    if !matches!(&tokens[1..], [text, rest @ ..]
                        if text.len() <= 256
                            && rest.first().is_none_or(|echo| echo == "0" || echo == "1")
                            && rest.get(1).is_none_or(|format| format == "scrv1" || format == "concat")
                            && rest.len() <= 2) =>
                {
                    return err("\"static-challenge\" is invalid");
                }
                // Further arguments can name a file with a password.
                "http-proxy" if !valid_proxy(tokens) => {
                    return err(
                        "write an HTTP proxy as \"http-proxy HOST PORT\" for no sign-in, or with \"auto\", \"basic\", \
                         \"digest\" or \"ntlm\" after it; a name and password are never read from a file",
                    );
                }
                "tls-remote" if !matches!(&tokens[1..], [server] if !server.is_empty()) => {
                    return err("\"tls-remote\" needs the name of the server");
                }
                "dns" if !valid_dns(tokens) => {
                    let what = if tokens.get(1).is_some_and(|t| t == "server") { tokens.get(3) } else { tokens.get(1) };
                    dropped.insert(what.map_or("dns".into(), |w| format!("dns {w}")));
                    return Ok(false);
                }
                "fragment" if tokens.get(1).is_none_or(|size| size != "0") => {
                    return err(
                        "this profile uses \"fragment\", which OpenVPN 3 does not support; ask for a profile without it, \
                         after it has been removed on the server",
                    );
                }
                "dev" | "dev-type" if tokens.get(1).is_some_and(|d| d.starts_with("tap")) => {
                    return err("bridged (tap) profiles are not supported");
                }
                _ => {}
            }
            if ALLOWED.contains(&name) {
                return Ok(true);
            }
            if !IGNORED.contains(&name) {
                dropped.insert(name.to_owned());
            }
            Ok(false)
        };

        let mut items = Vec::new();
        for item in parse_items(text)? {
            match item {
                Item::Directive(tokens) => {
                    let name = tokens[0].as_str();
                    if INLINE.contains(&name) && name != "peer-fingerprint" {
                        if tokens.get(1).is_some_and(|v| v != "[inline]") {
                            return err(format!("{name} refers to a separate file; import the .ovpn with its files"));
                        }
                    } else if name == "auth-user-pass" {
                        items.push(Item::Directive(vec![name.to_owned()]));
                    } else if keep(&tokens, &mut dropped)? {
                        let mut tokens = tokens;
                        if tokens[0] == "http-proxy" {
                            let method = proxy_method(&tokens[3..]).unwrap_or("none");
                            tokens.truncate(3);
                            tokens.extend((method != "none").then(|| method.to_owned()));
                        }
                        items.push(Item::Directive(tokens));
                    }
                }
                Item::Inline { tag, lines } if tag == "auth-user-pass" => {
                    drop(lines);
                    dropped.insert("saved username and password".into());
                    items.push(Item::Directive(vec![tag]));
                }
                Item::Inline { tag, lines } if INLINE.contains(&tag.as_str()) => {
                    let lines = block_content(&tag, lines.iter().map(String::as_str))?;
                    items.push(Item::Inline { tag, lines });
                }
                // Dropping it would connect past the proxy the profile asks for.
                Item::Inline { tag, .. } if tag == "http-proxy" => {
                    return err("write the proxy as one line, \"http-proxy HOST PORT\"");
                }
                Item::Inline { tag, .. } => {
                    if let Some(reason) = refusal(&tag) {
                        return err(reason);
                    }
                    dropped.insert(tag);
                }
                Item::Connection(entries) => {
                    let mut kept = Vec::new();
                    for tokens in entries {
                        let name = tokens[0].trim_start_matches('<').trim_end_matches('>');
                        if name == "http-proxy" {
                            return err("\"http-proxy\" is only supported outside <connection> blocks");
                        }
                        if let Some(reason) = refusal(name) {
                            return err(reason);
                        }
                        if !keep(&tokens, &mut dropped)? {
                            continue;
                        }
                        // None of these takes a path, so none may look like one.
                        let path = tokens[1..].iter().any(|argument| argument.contains(['/', '\\']));
                        if IN_CONNECTION.contains(&name) && !path {
                            kept.push(tokens);
                        } else {
                            dropped.insert(format!("{name} in <connection>"));
                        }
                    }
                    items.push(Item::Connection(kept));
                }
            }
        }

        let profile = Self { items };
        // OpenVPN 3 also accepts a certificate without the Netscape type that this
        // asks for, so it is left out (not in ALLOWED). Alone it must not be.
        if dropped.contains("ns-cert-type") && !profile.checks_server() {
            return err(
                "this profile checks the server only with \"ns-cert-type\", which OpenVPN 3 cannot do; ask for a profile \
                 that uses \"remote-cert-tls server\" or \"verify-x509-name\" instead",
            );
        }
        let bundles = profile.items.iter().filter(|i| matches!(i, Item::Inline { tag, .. } if tag == "pkcs12")).count();
        if bundles > 1 || bundles == 1 && (profile.has_inline("cert") || profile.has_inline("key")) {
            return err("use either one \"pkcs12\" bundle or \"cert\" and \"key\"");
        }
        if profile.render().lines().any(|l| l.len() > MAX_LINE) {
            return err(format!("the profile has a line longer than {MAX_LINE} characters"));
        }
        let remotes = profile.remotes();
        if remotes.is_empty() {
            return err("the profile has no remote server");
        }
        let host = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':');
        for r in remotes {
            if r.host.is_empty() || r.host.len() > 253 || !r.host.chars().all(host) {
                return err("a remote server has an invalid name");
            }
            if r.port.parse::<u16>().is_err() || !r.proto.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return err("a remote server has an invalid port or protocol");
            }
        }
        let mut warnings: Vec<String> = dropped.into_iter().map(|d| format!("ignored: {d}")).collect();
        if let Some(cipher) = profile.outdated_cipher() {
            warnings.push(format!(
                "this profile asks for the outdated encryption {cipher}, which is not supported; it only works if the \
                 server also offers a newer one"
            ));
        }
        Ok((profile, warnings))
    }

    /// A cipher with 64-bit blocks (Blowfish, DES and the like), named without a
    /// better alternative. Such ciphers are too weak today (SWEET32).
    fn outdated_cipher(&self) -> Option<&str> {
        let list = self.value("data-ciphers").or(self.value("ncp-ciphers")).or(self.value("cipher"))?;
        let outdated = |c: &str| {
            let c = c.to_ascii_uppercase();
            ["BF-", "DES", "RC2", "CAST5", "IDEA"].iter().any(|old| c.starts_with(old))
        };
        list.split(':').all(outdated).then_some(list)
    }

    /// The weaknesses that are not accepted unless the user allows them: what
    /// would leave traffic or the server unprotected altogether.
    fn forbidden(&self) -> Vec<&'static str> {
        let ciphers = ["cipher", "data-ciphers", "data-ciphers-fallback", "ncp-ciphers"];
        let no_cipher = ciphers
            .iter()
            .filter_map(|name| self.value(name))
            .any(|list| list.split(':').any(|c| c.trim_start_matches('?').eq_ignore_ascii_case("none")));
        let found = [
            (no_cipher, "allows sending traffic without encryption (cipher none)"),
            (
                self.value("auth").is_some_and(|a| a.eq_ignore_ascii_case("none")),
                "turns off message authentication (auth none)",
            ),
            (
                self.value("tls-cert-profile") == Some("insecure"),
                "accepts certificates with broken signatures (tls-cert-profile insecure)",
            ),
        ];
        found.into_iter().filter(|(applies, _)| *applies).map(|(_, text)| text).collect()
    }

    /// What makes a connection with this profile less safe than usual, each
    /// completing the sentence "This profile ...". See also
    /// [`Self::check_security`].
    pub fn weaknesses(&self) -> Vec<String> {
        let proxy = self.directives().filter(|t| t[0] == "http-proxy").last().and_then(|t| t.get(3));
        let found = [
            (matches!(self.value("tls-version-min"), Some("1.0" | "1.1")), "allows the outdated TLS 1.0 or 1.1"),
            // Without a check of its own, OpenVPN 3 still refuses a certificate
            // that is marked for something else, but not an unmarked one.
            (
                !self.checks_server(),
                "does not require the server's certificate to be marked for servers, so another certificate of this \
                 VPN that has no stated purpose could pose as the server",
            ),
            (proxy.is_some_and(|how| how == "basic"), "sends the HTTP proxy's password unencrypted (Basic sign-in)"),
            (
                proxy.is_some_and(|how| how == "auto"),
                "sends the HTTP proxy's password unencrypted if the proxy asks for that (Basic sign-in)",
            ),
        ];
        let weak = found.into_iter().filter(|(applies, _)| *applies).map(|(_, text)| text);
        self.forbidden().into_iter().chain(weak).map(str::to_owned).collect()
    }

    /// Whether the profile may be connected with at this level. To be asked
    /// after [`Self::apply`].
    pub fn check_security(&self, level: Security) -> Result<(), ProfileError> {
        let forbidden = self.forbidden();
        if level == Security::AllowWeak || forbidden.is_empty() {
            return Ok(());
        }
        err(format!(
            "this profile {}. It is not used unless you allow that for it: in the app under the profile's Settings, \
             or with `vpnctl options NAME --security allow-weak`",
            forbidden.join("; it ")
        ))
    }

    /// [`Self::check_security`] for a profile that is about to be connected. The
    /// core has no level for `tls-cert-profile insecure` and would not connect,
    /// so an allowed one gets the weakest that there is.
    pub fn admit(&mut self, level: Security) -> Result<(), ProfileError> {
        self.check_security(level)?;
        for item in &mut self.items {
            if let Item::Directive(t) = item
                && t[0] == "tls-cert-profile"
                && t.get(1).is_some_and(|name| name == "insecure")
            {
                t[1] = "legacy".into();
            }
        }
        Ok(())
    }

    /// Change the profile so that the core accepts nothing below
    /// [`Security::Strict`].
    fn make_strict(&mut self) {
        let minimum = if self.value("tls-version-min") == Some("1.3") { "1.3" } else { "1.2" };
        let certificates = if self.value("tls-cert-profile") == Some("suiteb") { "suiteb" } else { "preferred" };
        // Without these, OpenVPN 3 offers and accepts only AEAD data ciphers.
        let replaced = [
            "cipher",
            "data-ciphers",
            "data-ciphers-fallback",
            "ncp-ciphers",
            "tls-cert-profile",
            "tls-cipher",
            "tls-version-min",
        ];
        self.items.retain(|i| !matches!(i, Item::Directive(t) if replaced.contains(&t[0].as_str())));
        let mut add = |name: &str, value: &str| self.items.push(Item::Directive(vec![name.into(), value.into()]));
        add("tls-version-min", minimum);
        add("tls-cert-profile", certificates);
        // A name to look for is not a purpose: only these say what the server's
        // certificate is for, or which one it is.
        let marked = self.value("remote-cert-tls") == Some("server")
            || self.has("remote-cert-eku")
            || self.has("peer-fingerprint")
            || self.has_inline("peer-fingerprint");
        if !marked {
            self.items.push(Item::Directive(vec!["remote-cert-tls".into(), "server".into()]));
        }
        for item in &mut self.items {
            if let Item::Directive(t) = item
                && t[0] == "http-proxy"
                && t.get(3).is_some_and(|how| how == "auto" || how == "basic")
            {
                // Any method but one that sends the password as it is.
                t[3] = "auto-nct".into();
            }
        }
    }

    /// Whether the profile says how to tell the server's certificate from others.
    fn checks_server(&self) -> bool {
        let checks = [
            "peer-fingerprint",
            "remote-cert-eku",
            "remote-cert-ku",
            "remote-cert-tls",
            "tls-remote",
            "verify-x509-name",
        ];
        checks.iter().any(|name| self.has(name)) || self.has_inline("peer-fingerprint")
    }

    pub fn render(&self) -> String {
        render_items(&self.items)
    }

    fn directives(&self) -> impl Iterator<Item = &[String]> {
        self.items.iter().filter_map(|i| match i {
            Item::Directive(t) => Some(t.as_slice()),
            _ => None,
        })
    }

    pub fn has(&self, name: &str) -> bool {
        self.directives().any(|t| t[0] == name)
    }

    /// First argument of the last occurrence, which is the one OpenVPN uses.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.directives().filter(|t| t[0] == name).last()?.get(1).map(String::as_str)
    }

    pub fn has_inline(&self, name: &str) -> bool {
        self.items.iter().any(|i| matches!(i, Item::Inline { tag, .. } if tag == name))
    }

    pub fn remotes(&self) -> Vec<Remote> {
        let default_proto = self.value("proto").unwrap_or("udp").to_owned();
        let default_port = self.value("rport").or(self.value("port")).unwrap_or("1194").to_owned();
        let remote = |t: &[String], proto: &str, port: &str| {
            Some(Remote {
                host: t.get(1)?.clone(),
                port: t.get(2).map_or(port, String::as_str).to_owned(),
                proto: t.get(3).map_or(proto, String::as_str).to_owned(),
            })
        };
        let mut out = Vec::new();
        for item in &self.items {
            match item {
                Item::Directive(t) if t[0] == "remote" => out.extend(remote(t, &default_proto, &default_port)),
                Item::Connection(entries) => {
                    let get = |n: &str| entries.iter().find(|t| t[0] == n).and_then(|t| t.get(1)).map(String::as_str);
                    let proto = get("proto").unwrap_or(&default_proto);
                    let port = get("rport").or(get("port")).unwrap_or(&default_port);
                    out.extend(entries.iter().filter(|t| t[0] == "remote").filter_map(|t| remote(t, proto, port)));
                }
                _ => {}
            }
        }
        out
    }

    /// The servers (`host:port`, in no particular order), and a text that
    /// changes with them and with what the server's certificate is checked
    /// against: whom a password of this profile is given to.
    pub fn sign_in_destination(&self) -> (Vec<String>, String) {
        let remotes = self.remotes();
        let servers: BTreeSet<String> =
            remotes.iter().map(|r| proxy_address(&r.host.to_ascii_lowercase(), &r.port)).collect();
        let checks = ["peer-fingerprint", "remote-cert-eku", "remote-cert-ku", "remote-cert-tls", "tls-remote"];
        let trust: BTreeSet<String> = self
            .items
            .iter()
            .filter(|item| match item {
                Item::Directive(t) => checks.contains(&t[0].as_str()) || t[0] == "verify-x509-name",
                Item::Inline { tag, .. } => matches!(tag.as_str(), "ca" | "peer-fingerprint" | "pkcs12"),
                Item::Connection(_) => false,
            })
            .map(|item| render_items(std::slice::from_ref(item)))
            .collect();
        let servers: Vec<String> = servers.into_iter().collect();
        let text = format!("{}\n{}", servers.join("\n"), trust.into_iter().collect::<String>());
        (servers, text)
    }

    /// What the profile asks for besides its servers, all of it, as label and
    /// value, for a person to read before saving the profile. The values are the
    /// profile's words: pass them through [`crate::printable`].
    pub fn requests(&self) -> Vec<(&'static str, String)> {
        let all = |names: &[&str], each: &dyn Fn(&[String]) -> String| {
            let found: Vec<String> = self.directives().filter(|t| names.contains(&t[0].as_str())).map(each).collect();
            (!found.is_empty()).then(|| found.join("; "))
        };
        let arguments = |t: &[String]| t[1..].join(" ");
        let whole = |t: &[String]| t.join(" ");
        let proxy = self.proxy().map(|(host, port)| {
            let sign_in = if self.proxy_needs_sign_in() { " (asks for a sign-in)" } else { "" };
            format!("{}{sign_in}", proxy_address(&host, &port.to_string()))
        });
        let random = (self.has("remote-random") || self.has("remote-random-hostname"))
            .then(|| all(&["remote-random", "remote-random-hostname"], &whole).unwrap_or_default());
        [
            ("Proxy", proxy),
            ("DNS", all(&["dhcp-option", "dns"], &arguments)),
            ("Routes", all(&["redirect-gateway", "redirect-private", "route", "route-ipv6", "route-nopull"], &whole)),
            ("Server's settings", all(&["pull-filter"], &arguments)),
            ("Order of servers", random.map(|how| format!("random ({how})"))),
        ]
        .into_iter()
        .filter_map(|(label, value)| Some((label, value?)))
        .collect()
    }

    /// The HTTP proxy that the connection goes through, if there is one.
    pub fn proxy(&self) -> Option<(String, u16)> {
        let tokens = self.directives().filter(|t| t[0] == "http-proxy").last()?;
        Some((tokens.get(1)?.clone(), tokens.get(2)?.parse().ok()?))
    }

    /// Change the profile as the user's settings for it ask. Fails if they do
    /// not suit it. Name servers and the MTU are not settings of the profile:
    /// the tunnel gets those.
    pub fn apply(&mut self, options: &ProfileOptions) -> Result<(), ProfileError> {
        options.check().map_err(|e| ProfileError(e.into()))?;
        if let Some(wanted) = &options.server {
            self.only_server(wanted)?;
        }
        if let Some(transport) = options.transport {
            self.set_transport(transport);
        }
        if options.tls13 {
            self.items.retain(|i| !matches!(i, Item::Directive(t) if t[0] == "tls-version-min"));
            self.items.push(Item::Directive(vec!["tls-version-min".into(), "1.3".into()]));
        }
        if let Some(proxy) = &options.proxy {
            let (host, port) = crate::options::host_port(proxy).ok_or_else(|| ProfileError("bad proxy".into()))?;
            self.items.retain(|i| !matches!(i, Item::Directive(t) if t[0] == "http-proxy"));
            self.items.push(Item::Directive(vec!["http-proxy".into(), host.into(), port.to_string()]));
        }
        if options.proxy_sign_in {
            let proxy = self.items.iter_mut().rev().find_map(|i| match i {
                Item::Directive(t) if t[0] == "http-proxy" => Some(t),
                _ => None,
            });
            let Some(proxy) = proxy else { return err("there is no HTTP proxy to sign in to") };
            if proxy.len() == 3 {
                proxy.push("auto".into());
            }
        }
        if options.security == Security::Strict {
            self.make_strict();
        }
        if self.proxy().is_some() && !self.remotes().iter().any(|r| r.proto.starts_with("tcp")) {
            return err("an HTTP proxy only carries TCP: the profile has no TCP server, or set the protocol to TCP");
        }
        Ok(())
    }

    /// Drop all `remote` lines but those named `host` or `host:port`.
    fn only_server(&mut self, wanted: &str) -> Result<(), ProfileError> {
        let remotes = self.remotes();
        let named = |host: &str, port: Option<&str>| {
            host == wanted || port.is_some_and(|port| proxy_address(host, port) == wanted)
        };
        if !remotes.iter().any(|r| named(&r.host, Some(&r.port))) {
            let known: Vec<_> = remotes.iter().map(|r| proxy_address(&r.host, &r.port)).collect();
            return err(format!("the profile has no server \"{wanted}\"; it has {}", known.join(", ")));
        }
        let default_port = self.value("rport").or(self.value("port")).unwrap_or("1194").to_owned();
        let keep = |t: &[String], port: &str| {
            t[0] != "remote" || t.get(1).is_some_and(|host| named(host, Some(t.get(2).map_or(port, String::as_str))))
        };
        self.items.retain_mut(|item| match item {
            Item::Directive(t) => keep(t, &default_port),
            Item::Connection(entries) => {
                let port = entries.iter().find(|t| t[0] == "rport" || t[0] == "port").and_then(|t| t.get(1));
                let port = port.unwrap_or(&default_port).clone();
                let had = entries.iter().any(|t| t[0] == "remote");
                entries.retain(|t| keep(t, &port));
                // A block without its server has nothing left to say.
                !had || entries.iter().any(|t| t[0] == "remote")
            }
            Item::Inline { .. } => true,
        });
        Ok(())
    }

    /// Name the protocol on every server, keeping the address family it asks for.
    fn set_transport(&mut self, transport: Transport) {
        let renamed = |old: &str| {
            let family = old.chars().find(|c| matches!(c, '4' | '6')).map(String::from).unwrap_or_default();
            match transport {
                Transport::Udp => format!("udp{family}"),
                Transport::Tcp => format!("tcp{family}-client"),
            }
        };
        let default = renamed(self.value("proto").unwrap_or("udp"));
        let change = |t: &mut Vec<String>| {
            if t[0] == "proto" && t.len() > 1 {
                t[1] = renamed(&t[1]);
            } else if t[0] == "remote" && t.len() > 3 {
                t[3] = renamed(&t[3]);
            }
        };
        for item in &mut self.items {
            match item {
                Item::Directive(t) => change(t),
                Item::Connection(entries) => entries.iter_mut().for_each(change),
                Item::Inline { .. } => {}
            }
        }
        if !self.items.iter().any(|i| matches!(i, Item::Directive(t) if t[0] == "proto")) {
            self.items.insert(0, Item::Directive(vec!["proto".into(), default]));
        }
    }

    /// Write addresses where remotes have names, for when the engine cannot
    /// look the names up itself. A name without a suitable address stays.
    pub fn use_addresses(&mut self, addresses: &HashMap<String, Vec<IpAddr>>) {
        /// How many addresses of one name are worth trying.
        const MOST: usize = 4;
        let default_proto = self.value("proto").unwrap_or("udp").to_owned();
        // A protocol may name the address family it wants.
        let suitable = |remote: &[String], proto: &str| -> Vec<String> {
            let proto = remote.get(3).map_or(proto, String::as_str);
            let fits = |ip: &&IpAddr| !(proto.contains('4') && ip.is_ipv6()) && !(proto.contains('6') && ip.is_ipv4());
            let found = remote.get(1).and_then(|host| addresses.get(host));
            found.into_iter().flatten().filter(fits).take(MOST).map(ToString::to_string).collect()
        };
        let with_host = |tokens: &[String], host: &str| {
            let mut tokens = tokens.to_vec();
            tokens[1] = host.to_owned();
            tokens
        };
        let mut items = Vec::new();
        // Behind a proxy, the proxy looks the servers up, and this computer only
        // the proxy.
        let proxy = self.proxy();
        for item in std::mem::take(&mut self.items) {
            match item {
                Item::Directive(t) if t[0] == "http-proxy" => {
                    let address = addresses.get(&t[1]).and_then(|found| found.first());
                    items.push(Item::Directive(match address {
                        Some(ip) => with_host(&t, &ip.to_string()),
                        None => t,
                    }));
                }
                Item::Directive(t) if t[0] == "remote" && proxy.is_none() => {
                    let hosts = suitable(&t, &default_proto);
                    match hosts.as_slice() {
                        [] => items.push(Item::Directive(t)),
                        _ => items.extend(hosts.iter().map(|h| Item::Directive(with_host(&t, h)))),
                    }
                }
                // A connection block holds one server, so there is one per address.
                Item::Connection(entries) if proxy.is_none() => {
                    let proto = entries.iter().find(|t| t[0] == "proto").and_then(|t| t.get(1));
                    let proto = proto.unwrap_or(&default_proto);
                    let remote = entries.iter().position(|t| t[0] == "remote");
                    let hosts = remote.map(|i| suitable(&entries[i], proto)).unwrap_or_default();
                    match remote {
                        Some(i) if !hosts.is_empty() => items.extend(hosts.iter().map(|host| {
                            let mut block = entries.clone();
                            block[i] = with_host(&entries[i], host);
                            Item::Connection(block)
                        })),
                        _ => items.push(Item::Connection(entries)),
                    }
                }
                other => items.push(other),
            }
        }
        self.items = items;
    }

    pub fn proxy_needs_sign_in(&self) -> bool {
        self.directives().filter(|t| t[0] == "http-proxy").last().is_some_and(|t| t.len() > 3)
    }

    pub fn needs_credentials(&self) -> bool {
        self.has("auth-user-pass")
    }

    /// Only used together with a username and password.
    pub fn static_challenge(&self) -> Option<StaticChallenge> {
        let tokens = self.directives().filter(|t| t[0] == "static-challenge").last()?;
        Some(StaticChallenge {
            text: tokens.get(1)?.clone(),
            echo: tokens.get(2).is_some_and(|echo| echo == "1"),
            concat: tokens.get(3).is_some_and(|format| format == "concat"),
        })
    }

    /// A PKCS#12 bundle always counts: only reading it would tell whether its
    /// passphrase is empty, which can simply be entered.
    pub fn needs_key_passphrase(&self) -> bool {
        self.items.iter().any(|i| match i {
            Item::Inline { tag, .. } if tag == "pkcs12" => true,
            Item::Inline { tag, lines } if tag == "key" => {
                lines.iter().any(|l| l.contains("ENCRYPTED PRIVATE KEY") || l.starts_with("Proc-Type: 4,ENCRYPTED"))
            }
            _ => false,
        })
    }

    /// The profile names a data cipher that OpenVPN 2.6 and 3 no longer offer by
    /// default (CBC and older), and does not list any modern one.
    pub fn needs_legacy_ciphers(&self) -> bool {
        let modern = |c: &str| c.to_ascii_uppercase().contains("GCM") || c.to_ascii_uppercase().contains("POLY1305");
        let listed = self.value("data-ciphers").or(self.value("ncp-ciphers"));
        match (listed, self.value("cipher")) {
            (Some(list), _) => !list.split(':').any(modern),
            (None, Some(cipher)) => !modern(cipher),
            (None, None) => false,
        }
    }
}

/// Decode the base64 `.ovpn` column of VPN Gate's public server list.
pub fn decode_base64_profile(data: &str) -> Result<String, ProfileError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data.trim())
        .map_err(|e| ProfileError(format!("invalid base64: {e}")))?;
    String::from_utf8(bytes).map_err(|_| ProfileError("profile is not text".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "client\ndev tun\nproto udp\nremote vpn.example.com 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n</ca>\n";

    fn parse(extra: &str) -> (Profile, Vec<String>) {
        Profile::parse(&format!("{BASE}{extra}")).unwrap()
    }

    #[test]
    fn names_of_remotes_can_be_replaced_by_their_addresses() {
        let extra = "remote two.example 443 tcp\nremote 192.0.2.9 80\nremote unknown.example\n\
                     <connection>\nremote two.example\nproto udp4\n</connection>\n";
        let (mut profile, _) = parse(extra);
        let ips = |list: &[&str]| list.iter().map(|ip| ip.parse().unwrap()).collect::<Vec<IpAddr>>();
        let two = ips(&["198.51.100.1", "2001:db8::1"]);
        let vpn = ips(&["198.51.100.2"]);
        profile.use_addresses(&HashMap::from([("two.example".into(), two), ("vpn.example.com".into(), vpn)]));
        let remotes: Vec<String> =
            profile.remotes().into_iter().map(|r| format!("{} {} {}", r.host, r.port, r.proto)).collect();
        assert_eq!(
            remotes,
            [
                "198.51.100.2 1194 udp",
                "198.51.100.1 443 tcp",
                "2001:db8::1 443 tcp",
                "192.0.2.9 80 udp",
                "unknown.example 1194 udp",
                "198.51.100.1 1194 udp4",
            ]
        );
        // What comes out is still a profile.
        let (again, warnings) = Profile::parse(&profile.render()).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(again.remotes(), profile.remotes());
    }

    #[test]
    fn code_execution_directives_never_survive() {
        let dangerous = "script-security 2\nup /tmp/x\n--down \"/tmp/x y\"\nroute-up /tmp/x\nipchange x\n\
            tls-verify /tmp/x\nplugin /tmp/x.so\nlearn-address x\nauth-user-pass-verify x via-env\niproute /tmp/x\n\
            management 0.0.0.0 1\nconfig /etc/x\ncd /\nchroot /\nlog /etc/passwd\nlog-append /x\nstatus /etc/x\n\
            writepid /etc/x\nengine x\nproviders /tmp/x\npkcs11-providers /tmp/x.so\ntls-export-cert /x\n\
            tmp-dir /x\nuser x\ngroup x\ndaemon\naskpass /etc/shadow\n<plugin>\nx\n</plugin>\n";
        let (profile, warnings) = parse(dangerous);
        for line in profile.render().lines() {
            let name = line.split(' ').next().unwrap();
            assert!(
                ALLOWED.contains(&name) || line.contains("ca>") || line.starts_with("-----") || line == "QUJD",
                "{line}"
            );
        }
        assert!(warnings.contains(&"ignored: up".to_owned()));
        assert!(warnings.contains(&"ignored: plugin".to_owned()));
    }

    #[test]
    fn dangerous_directives_inside_connection_blocks_are_dropped() {
        let (p, w) = parse("<connection>\nremote b 2 tcp\nup /tmp/x\n</connection>\n");
        assert!(!p.render().contains("/tmp/x"));
        assert_eq!(w, ["ignored: up"]);
        assert_eq!(p.remotes()[1], Remote { host: "b".into(), port: "2".into(), proto: "tcp".into() });
    }

    #[test]
    fn long_lines_cannot_smuggle_a_closing_tag() {
        let line = format!("{}</ca>", "A".repeat(255));
        assert!(Profile::parse(&format!("client\nremote a\n<ca>\n{line}\nup /tmp/x\n</ca>\n")).is_err());
    }

    #[test]
    fn rendering_is_stable_under_reparsing() {
        let (p, _) = parse("verify-x509-name \"CN=a \\\"b\\\" c\" subject\nauth SHA256 # note\n; comment\n");
        let (again, _) = Profile::parse(&p.render()).unwrap();
        assert_eq!(p, again);
        assert!(p.render().contains("auth SHA256\n"));
    }

    #[test]
    fn file_references_are_refused_by_the_daemon() {
        for d in ["cert /etc/shadow", "key k.pem", "tls-auth ta.key 1", "crl-verify /etc/x"] {
            assert!(Profile::parse(&format!("{BASE}{d}\n")).is_err(), "{d}");
        }
    }

    #[test]
    fn external_files_are_inlined_by_the_client() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("ta.key"),
            "secret=1\n-----BEGIN OpenVPN Static key V1-----\nab12\n-----END OpenVPN Static key V1-----\n# OVPN_X=1\n",
        )
        .unwrap();
        let text = inline_external_files("client\nremote a\ntls-auth ta.key 1\nauth-user-pass pass.txt\n", dir.path())
            .unwrap();
        let (p, _) = Profile::parse(&text).unwrap();
        assert!(p.has_inline("tls-auth"));
        assert_eq!(p.value("key-direction"), Some("1"));
        assert!(p.needs_credentials());
        assert!(!p.render().contains("pass.txt") && !p.render().contains("secret") && !p.render().contains("OVPN_X"));
    }

    #[test]
    fn a_profile_cannot_collect_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let (inside, outside) = (dir.path().join("vpn"), dir.path().join("netrc"));
        std::fs::create_dir(&inside).unwrap();
        std::fs::write(&outside, "-----BEGIN X-----\nQUJD\n-----END X-----\n").unwrap();
        std::fs::write(inside.join("notes.txt"), "password = hunter2\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, inside.join("link.crt")).unwrap();
        for file in [outside.to_str().unwrap(), "../netrc", "link.crt", "notes.txt", "/dev/zero", ".", "missing"] {
            let text = format!("client\nremote a\nextra-certs {file}\n");
            assert!(inline_external_files(&text, &inside).is_err(), "{file}");
        }
    }

    #[test]
    fn options_hidden_in_blocks_are_removed() {
        let pem = "-----BEGIN CERTIFICATE-----\n# OVPN_ACCESS_SERVER_http-proxy=x\nQUJD\n-----END CERTIFICATE-----";
        let text = format!("client\nremote a\n<ca>\n# OVPN_ACCESS_SERVER_PROFILE=x\n{pem}\n</ca>\n");
        assert!(!Profile::parse(&text).unwrap().0.render().contains("OVPN_"));
        for bad in [
            "<ca>\nhello\n</ca>",
            "<ca>\n-----BEGIN X-----\nQUJD\n</ca>",
            "<ca>\n-----BEGIN X-----\na b\n-----END X-----\n</ca>",
        ] {
            assert!(Profile::parse(&format!("client\nremote a\n{bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn server_names_are_checked() {
        for bad in ["remote \"a\u{9b}b\"", "remote \"a b\"", "remote a 99999", "remote a 1 \"u d\""] {
            assert!(Profile::parse(&format!("client\n{bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_proxy_is_kept_without_a_sign_in() {
        let (p, w) = parse("proto tcp\nhttp-proxy proxy.example 3128\n");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(p.proxy(), Some(("proxy.example".into(), 3128)));
        assert!(Profile::parse(&p.render()).unwrap().0.proxy().is_some());
        for bad in [
            "http-proxy p\n",
            "http-proxy p 80 auth.txt\n",
            "http-proxy p 80 /etc/shadow basic\n",
            "http-proxy p 80 stdin /etc/shadow\n",
            "http-proxy p 80 auto extra\n",
            "http-proxy \"a b\" 80\n",
            "<connection>\nremote b\nhttp-proxy p 80\n</connection>\n",
            "<http-proxy>\np 80\n</http-proxy>\n",
        ] {
            assert!(Profile::parse(&format!("client\nremote a\n{bad}")).is_err(), "{bad}");
        }
        let (p, w) = parse("<http-proxy-user-pass>\nalice\nhunter2\n</http-proxy-user-pass>\n");
        assert_eq!(w, ["ignored: http-proxy-user-pass"]);
        assert!(!p.render().contains("hunter2"));
    }

    #[test]
    fn the_destination_of_a_sign_in_follows_the_servers_and_the_checks() {
        let of = |text: &str| Profile::parse(text).unwrap().0.sign_in_destination();
        let ca = |data: &str| format!("<ca>\n-----BEGIN CERTIFICATE-----\n{data}\n-----END CERTIFICATE-----\n</ca>\n");
        let base = format!("client\nremote a.example 443\nremote b.example 1194\n{}", ca("AAAA"));
        let (servers, first) = of(&base);
        assert_eq!(servers, ["a.example:443", "b.example:1194"]);
        // The order and settings that name nobody change nothing.
        let same = format!("client\nmssfix 1400\nremote B.example 1194\nremote a.example 443\n{}", ca("AAAA"));
        assert_eq!(of(&same).1, first);
        for other in [
            base.replace("a.example", "c.example"),
            base.replace("443", "444"),
            base.replace("AAAA", "BBBB"),
            format!("{base}remote c.example 1194\n"),
            format!("{base}verify-x509-name a.example name\n"),
        ] {
            assert_ne!(of(&other).1, first, "{other}");
        }
    }

    #[test]
    fn a_proxy_sign_in_is_asked_of_the_user() {
        for (how, kept) in
            [("auto", "auto"), ("auto-nct", "auto-nct"), ("stdin", "auto"), ("stdin ntlm", "ntlm"), ("basic", "basic")]
        {
            let (p, _) = parse(&format!("proto tcp\nhttp-proxy p 3128 {how}\n"));
            assert!(p.proxy_needs_sign_in(), "{how}");
            assert!(p.render().contains(&format!("http-proxy p 3128 {kept}\n")), "{how}: {}", p.render());
        }
        for how in ["", "none", "stdin none"] {
            let (mut p, _) = parse(&format!("proto tcp\nhttp-proxy p 3128 {how}\n"));
            assert!(!p.proxy_needs_sign_in(), "{how}");
            p.apply(&ProfileOptions { proxy_sign_in: true, ..Default::default() }).unwrap();
            assert!(p.proxy_needs_sign_in(), "the user says that it asks: {how}");
        }
        let (mut p, _) = parse("proto tcp\n");
        assert!(p.apply(&ProfileOptions { proxy_sign_in: true, ..Default::default() }).is_err());
    }

    #[test]
    fn settings_change_the_profile() {
        let text = "client\nremote a.example 1194\nremote b.example 443 tcp6\ntls-version-min 1.2\n\
                    <connection>\nremote c.example 8443\nproto udp\n</connection>\n";
        let apply = |options: ProfileOptions| {
            let mut p = Profile::parse(text).unwrap().0;
            p.apply(&options).map(|()| p)
        };
        let servers = |p: &Profile| {
            p.remotes().into_iter().map(|r| format!("{} {} {}", r.host, r.port, r.proto)).collect::<Vec<_>>()
        };
        let p = apply(ProfileOptions { transport: Some(Transport::Tcp), tls13: true, ..Default::default() }).unwrap();
        assert_eq!(
            servers(&p),
            ["a.example 1194 tcp-client", "b.example 443 tcp6-client", "c.example 8443 tcp-client"]
        );
        assert!(p.render().contains("tls-version-min 1.3\n") && !p.render().contains("tls-version-min 1.2"));
        for wanted in ["c.example", "c.example:8443"] {
            let p = apply(ProfileOptions { server: Some(wanted.into()), ..Default::default() }).unwrap();
            assert_eq!(servers(&p), ["c.example 8443 udp"]);
        }
        let p = apply(ProfileOptions { server: Some("a.example".into()), ..Default::default() }).unwrap();
        assert_eq!(servers(&p), ["a.example 1194 udp"]);
        assert!(!p.render().contains("<connection>"));
        let missing = apply(ProfileOptions { server: Some("a.example:1".into()), ..Default::default() });
        assert!(missing.unwrap_err().0.contains("b.example:443"));
        let proxy = Some("10.0.0.9:3128".to_owned());
        let p = apply(ProfileOptions { proxy: proxy.clone(), ..Default::default() }).unwrap();
        assert_eq!(p.proxy(), Some(("10.0.0.9".into(), 3128)));
        let udp = apply(ProfileOptions { proxy, transport: Some(Transport::Udp), ..Default::default() });
        assert!(udp.unwrap_err().0.contains("TCP"));
    }

    #[test]
    fn behind_a_proxy_only_the_proxy_is_looked_up() {
        let (mut p, _) = parse("remote vpn.example 443\nproto tcp\nhttp-proxy proxy.example 3128\n");
        let found = |ip: &str| vec![ip.parse().unwrap()];
        p.use_addresses(&HashMap::from([
            ("proxy.example".to_owned(), found("192.0.2.1")),
            ("vpn.example".to_owned(), found("192.0.2.2")),
        ]));
        assert_eq!(p.proxy(), Some(("192.0.2.1".into(), 3128)));
        assert!(p.remotes().iter().any(|r| r.host == "vpn.example"));
    }

    #[test]
    fn unsupported_kinds_are_explained() {
        for (text, want) in [
            ("client\n", "no remote"),
            ("client\nremote a\ndev tap0\n", "tap"),
            ("client\nremote a\nproto tcp\nhttp-proxy p 80 auth.txt\n", "no sign-in"),
            ("client\nremote a\nsocks-proxy p 80\n", "socks-proxy"),
            ("client\nremote a\nfragment 1300\n", "fragment"),
            ("client\nremote a\n<ca>\nX\n", "never closed"),
            ("client\nremote \"a\n", "quote"),
            ("client\0", "binary"),
        ] {
            let e = Profile::parse(text).unwrap_err().to_string();
            assert!(e.contains(want), "{e}");
        }
    }

    #[test]
    fn server_checks_are_kept_or_the_profile_is_refused() {
        let (p, w) = parse("tls-remote vpn.example.com\n");
        assert!(w.is_empty(), "{w:?}");
        assert!(p.render().contains("tls-remote vpn.example.com\n"));
        for (extra, want) in [
            // Alone it would pass for a check that is not made.
            ("ns-cert-type server\n", "ns-cert-type"),
            ("--ns-cert-type server\n", "ns-cert-type"),
            ("ns-cert-type client\n", "ns-cert-type"),
            ("ns-cert-type\n", "ns-cert-type"),
            ("<ns-cert-type>\nserver\n</ns-cert-type>\n", "ns-cert-type"),
            ("<connection>\nremote b\nns-cert-type server\n</connection>\n", "ns-cert-type"),
            ("tls-remote\n", "tls-remote"),
            ("verify-hash AB:CD\n", "verify-hash"),
            ("--verify-hash AB:CD SHA256\n", "verify-hash"),
            ("<verify-hash>\nAB:CD\n</verify-hash>\n", "verify-hash"),
            ("x509-username-field emailAddress\n", "x509-username-field"),
            ("<connection>\nremote b\nverify-hash AB\n</connection>\n", "verify-hash"),
        ] {
            let e = Profile::parse(&format!("{BASE}{extra}")).unwrap_err().to_string();
            assert!(e.contains(want), "{extra}: {e}");
        }
    }

    #[test]
    fn ns_cert_type_beside_a_real_check_is_reported_as_left_out() {
        for check in [
            "remote-cert-tls server\n",
            "remote-cert-eku \"TLS Web Server Authentication\"\n",
            "remote-cert-ku a0\n",
            "verify-x509-name a name\n",
            "tls-remote a\n",
            "peer-fingerprint AB:CD\n",
            "<peer-fingerprint>\nAB:CD\n</peer-fingerprint>\n",
        ] {
            let (p, w) = parse(&format!("ns-cert-type server\n{check}"));
            assert_eq!(w, ["ignored: ns-cert-type"], "{check}");
            assert!(!p.render().contains("ns-cert-type") && p.weaknesses().is_empty(), "{check}");
        }
    }

    #[test]
    fn a_client_certificate_elsewhere_is_not_silently_left_out() {
        for (extra, want) in [
            ("pkcs12 me.p12\n", "separate file"),
            ("<pkcs12>\nQUJD\n</pkcs12>\n", "no PKCS#12 bundle"),
            ("<pkcs12>\nMIIB setenv\n</pkcs12>\n", "damaged"),
            ("<pkcs12>\nMIIB\n</pkcs12>\n<pkcs12>\nMIIB\n</pkcs12>\n", "either"),
            (
                "<pkcs12>\nMIIB\n</pkcs12>\n<key>\n-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----\n</key>\n",
                "either",
            ),
            ("cryptoapicert \"SUBJ:me\"\n", "Windows certificate store"),
            ("pkcs11-providers /x.so\npkcs11-id 'vendor/1'\n", "PKCS#11"),
            ("pkcs11-id-management\n", "PKCS#11"),
        ] {
            let e = Profile::parse(&format!("{BASE}{extra}")).unwrap_err().to_string();
            assert!(e.contains(want), "{extra}: {e}");
        }
    }

    #[test]
    fn dns_settings_and_random_host_names_are_kept() {
        let (p, w) = parse(
            "remote-random-hostname\ndns search-domains corp.example lab.example\n\
             dns server 1 address 10.0.0.1 fd00::1 [fd00::2]:5353\ndns server 1 resolve-domains corp.example\n",
        );
        assert!(w.is_empty(), "{w:?}");
        for line in ["remote-random-hostname", "dns search-domains corp.example lab.example", "dns server 1 address"] {
            assert!(p.render().contains(line), "{line}");
        }
        for (bad, want) in [
            ("dns server 1 transport DoT\n", "ignored: dns transport"),
            ("dns server 1 dnssec yes\n", "ignored: dns dnssec"),
            ("dns server 200 address 10.0.0.1\n", "ignored: dns address"),
            ("dns server 1 address /etc/passwd\n", "ignored: dns address"),
            ("dns search-domains \"a b\"\n", "ignored: dns search-domains"),
            ("dns\n", "ignored: dns"),
        ] {
            let (p, w) = parse(bad);
            assert_eq!(w, [want], "{bad}");
            assert!(!p.has("dns"), "{bad}");
        }
    }

    #[test]
    fn weak_settings_are_named() {
        let weak = |extra: &str| parse(extra).0.weaknesses();
        let checked = "remote-cert-tls server\n";
        assert!(weak(checked).is_empty());
        assert_eq!(weak("").len(), 1);
        // OpenVPN 3 refuses certificates marked for clients anyway: claim no more.
        assert!(weak("")[0].contains("no stated purpose could pose as the server"));
        for check in ["verify-x509-name a name\n", "peer-fingerprint AB:CD\n", "tls-remote a\n"] {
            assert!(weak(check).is_empty(), "{check}");
        }
        assert!(weak("<peer-fingerprint>\nAB:CD\n</peer-fingerprint>\n").is_empty());
        for (extra, want) in [
            ("cipher none\n", "without encryption"),
            ("data-ciphers AES-256-GCM:?NONE\n", "without encryption"),
            ("data-ciphers-fallback none\n", "without encryption"),
            ("auth NONE\n", "authentication"),
            ("tls-version-min 1.0\n", "TLS 1.0"),
            ("tls-version-min 1.1 or-highest\n", "TLS 1.0"),
            ("tls-cert-profile insecure\n", "broken signatures"),
        ] {
            let found = weak(&format!("{checked}{extra}"));
            assert!(matches!(&found[..], [one] if one.contains(want)), "{extra}: {found:?}");
        }
        for fine in ["tls-version-min 1.2\n", "tls-cert-profile preferred\n", "cipher AES-128-CBC\nauth SHA1\n"] {
            assert!(weak(&format!("{checked}{fine}")).is_empty(), "{fine}");
        }
    }

    #[test]
    fn pkcs12_bundles_are_read_and_kept_as_they_are() {
        let dir = tempfile::tempdir().unwrap();
        // Binary, as such files are.
        let bundle = [&[0x30, 0x82, 0x01, 0x00][..], &[0xff; 100]].concat();
        std::fs::write(dir.path().join("me.p12"), bundle).unwrap();
        let text = inline_external_files("client\nremote a\npkcs12 me.p12\n", dir.path()).unwrap();
        let (profile, warnings) = Profile::parse(&text).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(profile.has_inline("pkcs12") && profile.needs_key_passphrase());
        assert!(profile.render().contains("<pkcs12>\nMIIBAP//"), "{}", profile.render());

        std::fs::write(dir.path().join("me.p12"), "-----BEGIN CERTIFICATE-----\n").unwrap();
        let wrong = inline_external_files("remote a\npkcs12 me.p12\n", dir.path()).unwrap_err();
        assert!(wrong.0.contains("no PKCS#12 bundle"), "{wrong:?}");
    }

    #[test]
    fn static_challenges_are_read() {
        let challenge = |extra: &str| parse(extra).0.static_challenge();
        assert_eq!(challenge(""), None);
        let asked = challenge("static-challenge \"Enter your code\" 1\n").unwrap();
        assert_eq!((asked.text.as_str(), asked.echo, asked.concat), ("Enter your code", true, false));
        assert!(!challenge("static-challenge PIN 0\n").unwrap().echo);
        assert!(!challenge("static-challenge PIN\n").unwrap().echo);
        assert!(challenge("static-challenge PIN 0 concat\n").unwrap().concat);
        assert!(!challenge("static-challenge PIN 0 scrv1\n").unwrap().concat);
        let long = format!("static-challenge {} 1\n", "x".repeat(200));
        assert!(challenge(&long).is_some());
        for bad in [
            "static-challenge\n",
            "static-challenge a 2\n",
            "static-challenge a 1 b\n",
            "static-challenge a 1 scrv1 x\n",
        ] {
            assert!(Profile::parse(&format!("{BASE}{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn legacy_cipher_detection() {
        assert!(parse("cipher AES-128-CBC\n").0.needs_legacy_ciphers());
        assert!(!parse("cipher AES-256-GCM\n").0.needs_legacy_ciphers());
        assert!(!parse("cipher AES-128-CBC\ndata-ciphers AES-256-GCM:AES-128-CBC\n").0.needs_legacy_ciphers());
        assert!(!parse("").0.needs_legacy_ciphers());
    }

    #[test]
    fn outdated_encryption_is_pointed_out() {
        assert!(parse("cipher BF-CBC\n").1[0].contains("BF-CBC"));
        assert!(parse("cipher des-ede3-cbc\n").1[0].contains("outdated"));
        for fine in ["cipher AES-128-CBC\n", "cipher BF-CBC\ndata-ciphers AES-256-GCM:BF-CBC\n", ""] {
            assert!(parse(fine).1.is_empty(), "{fine}");
        }
    }

    #[test]
    fn a_connection_block_holds_less_than_the_profile() {
        let block = |inside: &str| parse(&format!("<connection>\nremote two.example 443\n{inside}</connection>\n"));
        for (line, name) in [
            ("auth-user-pass /etc/shadow\n", "auth-user-pass"),
            ("auth-user-pass\n", "auth-user-pass"),
            ("route 10.0.0.0 255.0.0.0\n", "route"),
            ("verify-x509-name /etc/x name\n", "verify-x509-name"),
            ("float /etc/shadow\n", "float"),
            ("proto C:\\\\x\n", "proto"),
        ] {
            let (profile, warnings) = block(line);
            assert!(!profile.render().contains(line.trim()) && !profile.render().contains("/etc"), "{line}");
            assert_eq!(warnings, [format!("ignored: {name} in <connection>")], "{line}");
        }
        // A key in a block of its own is not read line by line into warnings.
        let (profile, warnings) = block(
            "<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\n0a1b\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n",
        );
        assert!(!profile.render().contains("0a1b"));
        assert_eq!(warnings, ["ignored: <tls-crypt>"]);
        assert!(Profile::parse(&format!("{BASE}<connection>\n<secret>\n</secret>\n</connection>\n")).is_err());
        let all = "proto tcp\nrport 443\nconnect-timeout 5\nmssfix 1400\nnobind\nfloat\n";
        let (profile, warnings) = block(all);
        assert!(warnings.is_empty() && profile.render().contains(all), "{warnings:?}");
    }

    #[test]
    fn what_turns_protection_off_needs_to_be_allowed() {
        for weak in ["cipher none\n", "data-ciphers AES-256-GCM:none\n", "auth none\n", "tls-cert-profile insecure\n"] {
            let (profile, _) = parse(weak);
            let error = profile.check_security(Security::Standard).unwrap_err().0;
            assert!(error.contains("--security allow-weak"), "{error}");
            assert!(profile.check_security(Security::Strict).is_err(), "{weak}");
            assert!(profile.check_security(Security::AllowWeak).is_ok());
        }
        // What is only worth a warning connects.
        for fine in ["", "tls-version-min 1.0\n", "cipher AES-128-CBC\n", "http-proxy p.example 80 basic\n"] {
            assert!(parse(fine).0.check_security(Security::Standard).is_ok(), "{fine}");
        }
    }

    #[test]
    fn an_allowed_profile_asks_the_core_for_nothing_it_lacks() {
        let (mut profile, _) = parse("tls-cert-profile insecure\n");
        assert!(profile.admit(Security::Standard).is_err());
        profile.admit(Security::AllowWeak).unwrap();
        assert!(profile.render().contains("tls-cert-profile legacy\n"));
    }

    #[test]
    fn strict_leaves_nothing_weak() {
        let weak = "tls-version-min 1.0\ncipher BF-CBC\ntls-cipher DEFAULT\ntls-cert-profile insecure\n\
                    http-proxy p.example 80 basic\nremote vpn.example.com 443 tcp\n";
        let (mut profile, _) = parse(weak);
        let strict = ProfileOptions { security: Security::Strict, ..Default::default() };
        profile.apply(&strict).unwrap();
        let rendered = profile.render();
        for line in ["tls-version-min 1.2\n", "tls-cert-profile preferred\n", "remote-cert-tls server\n", " auto-nct\n"]
        {
            assert!(rendered.contains(line), "{rendered}");
        }
        assert!(!rendered.contains("cipher") && !profile.needs_legacy_ciphers(), "{rendered}");
        assert!(profile.weaknesses().is_empty() && profile.check_security(Security::Strict).is_ok());
        // A check of the name alone does not say that it is a server's certificate.
        for check in ["verify-x509-name server name\n", "remote-cert-tls client\n"] {
            let (mut profile, _) = parse(check);
            profile.apply(&strict).unwrap();
            assert_eq!(profile.value("remote-cert-tls"), Some("server"), "{check}");
        }
        // Nothing that the profile asks for is lowered.
        let (mut profile, _) = parse("tls-version-min 1.3\ntls-cert-profile suiteb\n");
        profile.apply(&strict).unwrap();
        assert!(profile.render().contains("tls-version-min 1.3\ntls-cert-profile suiteb\n"));
    }

    #[test]
    fn a_proxy_password_sent_as_it_is_is_pointed_out() {
        for (how, warned) in [("basic", true), ("auto", true), ("auto-nct", false), ("ntlm", false), ("", false)] {
            let weak = parse(&format!("http-proxy p.example 80 {how}\n")).0.weaknesses();
            assert_eq!(weak.iter().any(|w| w.contains("Basic")), warned, "{how}: {weak:?}");
        }
    }

    #[test]
    fn says_everything_that_it_asks_for() {
        assert!(parse("").0.requests().is_empty());
        let text = "http-proxy p.example 3128 auto\ndhcp-option DNS 192.0.2.53\ndhcp-option DOMAIN corp.example\n\
                    dns search-domains a.example\nredirect-gateway def1\nroute 10.0.0.0 255.0.0.0\n\
                    route-ipv6 2001:db8::/32\nroute-nopull\nremote-random\npull-filter ignore dns\n";
        assert_eq!(
            parse(text).0.requests(),
            [
                ("Proxy", "p.example:3128 (asks for a sign-in)"),
                ("DNS", "DNS 192.0.2.53; DOMAIN corp.example; search-domains a.example"),
                ("Routes", "redirect-gateway def1; route 10.0.0.0 255.0.0.0; route-ipv6 2001:db8::/32; route-nopull"),
                ("Server's settings", "ignore dns"),
                ("Order of servers", "random (remote-random)"),
            ]
            .map(|(label, value)| (label, value.to_owned()))
        );
    }

    #[test]
    fn detects_what_to_ask_for() {
        let (p, _) = parse(
            "auth-user-pass\n<key>\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nQUJD\n-----END ENCRYPTED PRIVATE KEY-----\n</key>\n",
        );
        assert!(p.needs_credentials() && p.needs_key_passphrase());
        assert!(!parse("").0.needs_credentials());
    }
}

#[cfg(test)]
#[path = "profile_properties.rs"]
mod properties;
