//! Take what identifies a person or their network out of text that leaves the
//! computer: addresses, host, user and profile names, home directories.
//!
//! The same value gets the same placeholder, so that a reader can still follow
//! it. It errs on the side of removing: text that no rule knows, such as the
//! name of a network share in an error message, can still slip through, so the
//! user should read the file before sharing it.

use crate::ProfileInfo;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What follows these, up to one of the given characters, names somebody.
const AFTER: &[(&str, &str, &str)] = &[
    ("session user: ", "", "user"),
    ("username: ", "", "user"),
    ("profile \"", "\"", "profile"),
    ("settings of \"", "\"", "profile"),
    ("connecting to \"", "\"", "profile"),
    ("cn=", ",/]\"", "name"),
    ("o=", ",/]\"", "name"),
    ("ou=", ",/]\"", "name"),
    ("l=", ",/]\"", "name"),
    ("st=", ",/]\"", "name"),
    ("emailaddress=", ",/]\"", "name"),
    ("[domain] [", "]", "domain"),
    ("[domain-search] [", "]", "domain"),
    ("[adapter_domain_suffix] [", "]", "domain"),
    ("dhcp-option domain ", " ]\"", "domain"),
    ("dhcp-option domain-search ", "]\"", "domain"),
];

/// Lines that start with these, as in resolv.conf and `ipconfig`, continue with
/// names of the local network.
const LINES: &[(&str, &str)] = &[("search ", "domain"), ("domain ", "domain")];
const LABELLED: &[(&str, &str)] =
    &[("dns suffix", "domain"), ("dns domain", "domain"), ("host name", "host"), ("search list", "domain")];

/// Endings of file and unit names, which look like host names.
const EXTENSIONS: &[&str] = &[
    "c", "conf", "cpp", "crt", "dll", "exe", "h", "hpp", "inf", "json", "key", "lock", "log", "md", "mount", "ovpn",
    "p12", "pem", "rs", "service", "slice", "so", "sock", "socket", "sys", "target", "timer", "toml", "txt",
];

/// Of those, the ones under which a country also gives out names: with three
/// parts or more, such a word is taken for a host.
const COUNTRIES: &[&str] = &["md", "rs", "so"];

#[derive(Default)]
pub struct Redactor {
    /// Names to look for, in lower case, with what kind of name each is.
    known: Vec<(String, &'static str)>,
    placeholders: HashMap<String, String>,
    counts: HashMap<&'static str, usize>,
}

impl Redactor {
    /// One that already knows the names of this user and computer.
    pub fn for_this_computer() -> Self {
        let mut redactor = Self::default();
        for variable in ["USER", "USERNAME", "SUDO_USER", "LOGNAME"] {
            if let Ok(name) = std::env::var(variable) {
                redactor.know(&name, "user");
            }
        }
        let file = std::fs::read_to_string("/etc/hostname").ok();
        let names = ["COMPUTERNAME", "HOSTNAME", "USERDOMAIN", "USERDNSDOMAIN"];
        for name in names.iter().filter_map(|v| std::env::var(v).ok()).chain(file) {
            redactor.know(&name, "host");
        }
        redactor
    }

    /// Replace `name` wherever it stands as a word of its own.
    pub fn know(&mut self, name: &str, kind: &'static str) {
        let name = name.trim().to_lowercase();
        // Too short, or a name that everybody has.
        let common = ["root", "system", "localhost", "vpnsuite", "workgroup"].contains(&name.as_str());
        if name.chars().count() < 2 || common || self.known.iter().any(|(n, _)| *n == name) {
            return;
        }
        self.known.push((name, kind));
        // Longest first, so that a name inside another one does not split it.
        self.known.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
    }

    /// The names of a profile and its server, as listed by the daemon.
    pub fn profile(&mut self, name: &str, server: &str) {
        self.know(name, "profile");
        let host = server.rsplit_once(':').map_or(server, |(host, _)| host).trim_matches(['[', ']']);
        if host.parse::<IpAddr>().is_err() {
            self.know(host, "host");
        }
    }

    /// Everything about a listed profile that names somebody.
    pub fn listed(&mut self, profile: &ProfileInfo) {
        self.profile(&profile.name, &profile.server);
        // The user's own settings may name a proxy or another server.
        for address in [&profile.options.proxy, &profile.options.server].into_iter().flatten() {
            let host = crate::options::host_port(address).map_or(address.as_str(), |(host, _)| host);
            if host.parse::<IpAddr>().is_err() {
                self.know(host, "host");
            }
        }
    }

    pub fn redact(&mut self, text: &str) -> String {
        let mut out: String = text.split_inclusive('\n').map(|line| self.line(line)).collect();
        if !text.ends_with('\n') && out.ends_with('\n') {
            out.pop();
        }
        out
    }

    fn placeholder(&mut self, kind: &'static str, value: &str) -> String {
        if let Some(found) = self.placeholders.get(&value.to_lowercase()) {
            return found.clone();
        }
        let count = self.counts.entry(kind).or_default();
        *count += 1;
        let placeholder = format!("<{kind}-{count}>");
        self.placeholders.insert(value.to_lowercase(), placeholder.clone());
        placeholder
    }

    fn line(&mut self, line: &str) -> String {
        let mut line = line.to_owned();
        for marker in ["/home/", "\\users\\", "/users/", "\\\\users\\\\"] {
            self.after(&mut line, marker, "/\\\"':", "user", false);
        }
        for &(marker, ends, kind) in AFTER {
            self.after(&mut line, marker, ends, kind, true);
        }
        let lower = line.to_ascii_lowercase();
        let start = LINES.iter().find(|(word, _)| lower.starts_with(word)).map(|&(word, kind)| (word.len(), kind));
        let label = || {
            let (_, kind) = LABELLED.iter().find(|(word, _)| lower.contains(word))?;
            Some((lower.find(": ")? + 2, *kind))
        };
        if let Some((from, kind)) = start.or_else(label) {
            let rest = line.split_off(from);
            let words: Vec<String> = rest.split_whitespace().map(|w| self.placeholder(kind, w)).collect();
            line.push_str(&words.join(" "));
            line.push_str(&rest[rest.trim_end().len()..]);
        }
        for (name, kind) in self.known.clone() {
            self.word(&mut line, &name, kind);
        }
        self.tokens(&line)
    }

    /// Replace what follows each `marker`, up to one of `ends` or the line's end.
    fn after(&mut self, line: &mut String, marker: &str, ends: &str, kind: &'static str, whole_word: bool) {
        let mut from = 0;
        // Lower-casing ASCII only keeps every position.
        while let Some(at) = line.to_ascii_lowercase()[from..].find(marker).map(|i| i + from) {
            let start = at + marker.len();
            from = start;
            // "o=" must not be found inside "proto=".
            if whole_word && line[..at].chars().next_back().is_some_and(char::is_alphanumeric) {
                continue;
            }
            let end =
                line[start..].find(|c| c == '\r' || c == '\n' || ends.contains(c)).map_or(line.len(), |i| i + start);
            let value = line[start..end].trim_end();
            if value.is_empty() || value.starts_with('<') {
                continue;
            }
            let end = start + value.len();
            let placeholder = self.placeholder(kind, &line[start..end]);
            line.replace_range(start..end, &placeholder);
            from = start + placeholder.len();
        }
    }

    /// Replace `name` where no letter or digit touches it, whatever its case.
    fn word(&mut self, line: &mut String, name: &str, kind: &'static str) {
        let mut from = 0;
        while let Some((start, end)) = find_ignoring_case(line, name, from) {
            let touches = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
            if touches(line[..start].chars().next_back()) || touches(line[end..].chars().next()) {
                from = start + line[start..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            let placeholder = self.placeholder(kind, name);
            line.replace_range(start..end, &placeholder);
            from = start + placeholder.len();
        }
    }

    /// Addresses and host names, which need no list.
    fn tokens(&mut self, line: &str) -> String {
        let part = |c: char| c.is_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '%' | '@');
        let mut out = String::with_capacity(line.len());
        let mut rest = line;
        while let Some(start) = rest.find(part) {
            out.push_str(&rest[..start]);
            rest = &rest[start..];
            let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
            let (token, after) = rest.split_at(end);
            rest = after;
            // Punctuation around a word, but "::" belongs to IPv6 addresses.
            let mut core = token.trim_end_matches(['.', '-']);
            if core.ends_with(':') && !core.ends_with("::") {
                core = &core[..core.len() - 1];
            }
            let replaced = self.token(core);
            out.push_str(replaced.as_deref().unwrap_or(core));
            out.push_str(&token[core.len()..]);
        }
        out.push_str(rest);
        out
    }

    fn token(&mut self, token: &str) -> Option<String> {
        if let Some(replaced) = self.address(token) {
            return Some(replaced);
        }
        // A range of addresses, as the packet filter prints them.
        if let Some((from, to)) = token.split_once('-')
            && from.parse::<IpAddr>().is_ok()
            && to.parse::<IpAddr>().is_ok()
        {
            let from = self.address(from).unwrap_or_else(|| from.to_owned());
            let to = self.address(to).unwrap_or_else(|| to.to_owned());
            return Some(format!("{from}-{to}"));
        }
        // "address:port", and "key:value" as in "remote:host".
        if token.contains(':') {
            let mut changed = false;
            let parts: Vec<String> = token
                .split(':')
                .map(|p| {
                    let new = self.address(p).or_else(|| self.name(p));
                    changed |= new.is_some();
                    new.unwrap_or_else(|| p.to_owned())
                })
                .collect();
            return changed.then(|| parts.join(":"));
        }
        self.name(token)
    }

    fn address(&mut self, token: &str) -> Option<String> {
        let (address, zone) = token.split_once('%').map_or((token, ""), |(a, z)| (a, z));
        if let Ok(ip) = address.parse::<IpAddr>() {
            let kind = kind_of(ip)?;
            let zone = if zone.is_empty() { String::new() } else { format!("%{zone}") };
            return Some(self.placeholder(kind, address) + &zone);
        }
        // Hardware addresses, and longer runs of the same shape: identifiers
        // that contain one, and certificate fingerprints.
        let separator = if token.contains(':') { ':' } else { '-' };
        let pairs = token.split(separator);
        let hex = |p: &str| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit());
        if pairs.clone().count() >= 6 && pairs.clone().all(hex) {
            return Some(self.placeholder("hardware-address", token));
        }
        // Linux names some interfaces after their hardware address.
        for prefix in ["wlx", "enx"] {
            if let Some(mac) = token.strip_prefix(prefix)
                && mac.len() == 12
                && mac.chars().all(|c| c.is_ascii_hexdigit())
            {
                return Some(format!("{prefix}{}", self.placeholder("hardware-address", mac)));
            }
        }
        None
    }

    fn name(&mut self, token: &str) -> Option<String> {
        if token.contains('@') {
            return Some(self.placeholder("address", token));
        }
        let labels: Vec<&str> = token.split('.').collect();
        let last = labels.last()?;
        let label = |l: &&str| !l.is_empty() && l.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'));
        let top = last.chars().count() >= 2 && (last.chars().all(char::is_alphabetic) || last.starts_with("xn--"));
        let host = labels.len() >= 2 && labels.iter().all(label) && top;
        let ending = last.to_ascii_lowercase();
        let file =
            EXTENSIONS.contains(&ending.as_str()) && (labels.len() == 2 || !COUNTRIES.contains(&ending.as_str()));
        (host && !file).then(|| self.placeholder("host", token))
    }
}

/// `None` for addresses that say nothing about anybody: unspecified, loopback,
/// multicast, netmasks and the halves of "everything".
fn kind_of(ip: IpAddr) -> Option<&'static str> {
    let (plain, private) = match ip {
        IpAddr::V4(ip) => {
            let mask = u32::from(ip).leading_ones() + u32::from(ip).trailing_zeros() == 32;
            let plain =
                mask || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST;
            (
                plain,
                ip.is_private() || ip.is_link_local() || ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]),
            )
        }
        IpAddr::V6(ip) => {
            let half = ip == Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0);
            let plain = half || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast();
            (plain, ip.is_unique_local() || ip.is_unicast_link_local())
        }
    };
    (!plain).then_some(if private { "private-ip" } else { "public-ip" })
}

/// Byte range of `lowercase` in `text` from `from` on, ignoring case.
fn find_ignoring_case(text: &str, lowercase: &str, from: usize) -> Option<(usize, usize)> {
    text[from..].char_indices().find_map(|(i, _)| {
        let start = from + i;
        let mut wanted = lowercase.chars().peekable();
        for (j, c) in text[start..].char_indices() {
            for lower in c.to_lowercase() {
                if wanted.next() != Some(lower) {
                    return None;
                }
            }
            if wanted.peek().is_none() {
                return Some((start, start + j + c.len_utf8()));
            }
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor() -> Redactor {
        let mut r = Redactor::default();
        r.know("alice", "user");
        r.know("ALICE-PC", "host");
        r.profile("Acme Office", "vpn.acme-corp.example:1194");
        r
    }

    #[test]
    fn what_identifies_is_replaced() {
        let secrets = [
            "alice",
            "Alice",
            "ALICE",
            "Acme",
            "acme",
            "vpn.",
            "203.0.113.7",
            "192.168.1.20",
            "2001:db8",
            "fe80::1",
            "00:1a:2b",
            "00-1A-2B",
            "001a2b3c4d5e",
            "bob",
            "carol",
            "corp",
            "Springfield",
            "Initech",
            "dave",
        ];
        let log = "\
Connecting to \"Acme Office\" (vpn.acme-corp.example:1194)
Imported profile \"Acme Old\"
Session user: bob
Connected to 203.0.113.7:1194
Server [2001:db8::17]:443 and fe80::1%eth0, via 192.168.1.20/24.
0 [dhcp-option] [DOMAIN] [corp]
1 [dhcp-option] [DNS] [192.168.1.20]
peer certificate: CN=carol, O=Initech, L=Springfield, key
IV_HWADDR=00:1a:2b:3c:4d:5e
DUID 00-01-00-01-00-1A-2B-3C-4D-5E on wlx001a2b3c4d5e
/home/alice/vpn/office.ovpn and C:\\Users\\Alice Smith\\Downloads, /home/dave
search corp.internal lan
   Connection-specific DNS Suffix  . : corp
mail alice@acme-corp.example from ALICE-PC
";
        let out = redactor().redact(log);
        for secret in secrets {
            assert!(!out.contains(secret), "{secret} is left in:\n{out}");
        }
        assert!(!out.contains("Smith"), "{out}");
        // The same value keeps its name, and lines stay readable.
        assert!(out.starts_with("Connecting to \"<profile-1>\" (<host-"), "{out}");
        assert!(out.contains("Connected to <public-ip-1>:1194\n"), "{out}");
        assert_eq!(out.matches("<private-ip-2>").count() + out.matches("<private-ip-1>").count(), 3, "{out}");
        assert!(out.contains("/home/<user-") && out.contains("/vpn/office.ovpn"), "{out}");
        assert_eq!(out.lines().count(), log.lines().count());
    }

    #[test]
    fn what_a_profile_and_its_settings_name_is_replaced() {
        let profile: ProfileInfo = serde_json::from_value(serde_json::json!({
            "id": "1", "name": "Initech", "server": "gateway:1194", "transport": "TCP",
            "needs_credentials": false, "needs_key_passphrase": false,
            "options": { "proxy": "squid:3128", "server": "backup:443" },
        }))
        .unwrap();
        let mut r = Redactor::default();
        r.listed(&profile);
        let log = "Changed the settings of \"Old Name\"\n2027-03-01T14:05:09+01:00 via squid, gateway, backup\n";
        let out = r.redact(log);
        for secret in ["Old Name", "squid", "gateway", "backup"] {
            assert!(!out.contains(secret), "{secret} is left in:\n{out}");
        }
        assert!(out.contains("2027-03-01T14:05:09+01:00"), "{out}");
    }

    #[test]
    fn country_endings_and_address_ranges_are_not_overlooked() {
        let out = Redactor::default().redact("vpn.initech.rs gw.initech.md elements { 203.0.113.1-203.0.113.9 }");
        assert_eq!(out, "<host-1> <host-2> elements { <public-ip-1>-<public-ip-2> }");
    }

    #[test]
    fn what_helps_to_find_a_fault_stays() {
        let text = "vpnsuite.service: 0.0.0.0/0 ::/0 127.0.0.1 255.255.255.0 128.0.0.0/1 12:34:56 \
                    2026-01-01T12:00:00+0000 OpenVPN core 3.11.1 linux x86_64 AES-256-GCM TLSv1.3 journal.json \
                    std::io::Error cliproto.hpp:617 proto=udp dev vpnsuite0 metric 57";
        assert_eq!(redactor().redact(text), text);
        let mut r = Redactor::default();
        r.know("root", "user");
        r.know("a", "user");
        assert_eq!(r.redact("root a\n\n"), "root a\n\n");
    }
}
