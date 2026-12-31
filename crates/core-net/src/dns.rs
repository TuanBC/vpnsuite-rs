//! A small DNS client, for looking up a VPN server's name while the system's own
//! lookups cannot reach anybody: they would go into a tunnel that is down.
//!
//! What the hosts file names needs no question. Otherwise
//! it asks for A and AAAA records over UDP and nothing else. Whoever answers can
//! only choose an address, and only the VPN's programs may reach that one, on the
//! profile's ports.

use anyhow::{Result, bail};
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const A: u16 = 1;
const AAAA: u16 = 28;
/// For one name server, and for all of them together.
const WAIT: Duration = Duration::from_millis(1500);
const TOTAL: Duration = Duration::from_secs(3);
/// More than a server name usually has.
const MAX_ADDRESSES: usize = 16;

/// What the hosts file at `path` says about `host`, IPv4 first.
pub fn from_hosts_file(path: &std::path::Path, host: &str) -> Vec<IpAddr> {
    hosts(&std::fs::read_to_string(path).unwrap_or_default(), host)
}

fn hosts(text: &str, host: &str) -> Vec<IpAddr> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let named = |line: &str| {
        let mut words = line.split('#').next()?.split_whitespace();
        let address = words.next()?.parse::<IpAddr>().ok()?;
        words.any(|name| name.eq_ignore_ascii_case(host)).then_some(address)
    };
    let mut found: Vec<IpAddr> = text.lines().filter_map(named).collect();
    found.sort_by_key(IpAddr::is_ipv6);
    found.dedup();
    found.truncate(MAX_ADDRESSES);
    found
}

/// The names to ask name servers about for `host`: a single word is completed
/// with the search domains. None for names that only multicast knows.
pub fn candidates(host: &str, search: &[String]) -> Vec<String> {
    /// Each name can take a few seconds, during which nothing else happens.
    const MOST: usize = 3;
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.rsplit('.').next().is_some_and(|last| last.eq_ignore_ascii_case("local")) {
        return Vec::new();
    }
    if host.contains('.') {
        return vec![host.to_owned()];
    }
    let completed = search.iter().take(MOST - 1).map(|domain| format!("{name}.{}", domain.trim_matches('.')));
    completed.chain([name.to_owned()]).collect()
}

/// The addresses of `host`, IPv4 first, from the first of `servers` that has any.
/// `prepare` is applied to each socket before it sends.
pub fn lookup(
    host: &str,
    servers: &[IpAddr],
    prepare: impl Fn(&UdpSocket) -> std::io::Result<()>,
) -> Result<Vec<IpAddr>> {
    lookup_at(host, &servers.iter().map(|ip| SocketAddr::new(*ip, 53)).collect::<Vec<_>>(), prepare)
}

fn lookup_at(
    host: &str,
    servers: &[SocketAddr],
    prepare: impl Fn(&UdpSocket) -> std::io::Result<()>,
) -> Result<Vec<IpAddr>> {
    let name = encode(host)?;
    let end = Instant::now() + TOTAL;
    let mut problem = "no name server answered".to_owned();
    for server in servers {
        let until = end.min(Instant::now() + WAIT);
        match ask(&name, *server, until, &prepare) {
            Ok(mut found) if !found.is_empty() => {
                found.sort_by_key(IpAddr::is_ipv6);
                found.dedup();
                found.truncate(MAX_ADDRESSES);
                return Ok(found);
            }
            Ok(_) => problem = "the name has no address".into(),
            Err(e) => problem = e.to_string(),
        }
    }
    bail!("cannot look up {host}: {problem}")
}

/// Both kinds of address from one server, as far as it answers in time.
fn ask(
    name: &[u8],
    server: SocketAddr,
    until: Instant,
    prepare: &impl Fn(&UdpSocket) -> std::io::Result<()>,
) -> std::io::Result<Vec<IpAddr>> {
    let socket = UdpSocket::bind(match server {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    })?;
    prepare(&socket)?;
    // Connected, so that only this server's packets arrive.
    socket.connect(server)?;
    let random = std::collections::hash_map::RandomState::new().build_hasher().finish() as u16;
    let mut waiting = vec![(random, A), (random.wrapping_add(1), AAAA)];
    for &(id, kind) in &waiting {
        socket.send(&query(id, name, kind))?;
    }
    let mut found = Vec::new();
    let mut buffer = [0; 1500];
    while !waiting.is_empty() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(left))?;
        let length = match socket.recv(&mut buffer) {
            Ok(length) => length,
            // Keep what one of the two questions has brought.
            Err(_) if !found.is_empty() => break,
            Err(e) => return Err(e),
        };
        let answered = waiting
            .iter()
            .enumerate()
            .find_map(|(i, &(id, kind))| answers(&buffer[..length], id, name, kind).map(|addresses| (i, addresses)));
        if let Some((i, addresses)) = answered {
            waiting.swap_remove(i);
            found.extend(addresses);
        }
    }
    Ok(found)
}

/// A host name in the form that messages carry.
fn encode(host: &str) -> Result<Vec<u8>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let mut name = Vec::new();
    for label in host.split('.') {
        let plain = label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !(1..=63).contains(&label.len()) || !plain {
            bail!("not a host name");
        }
        name.push(label.len() as u8);
        name.extend(label.bytes());
    }
    name.push(0);
    if name.len() > 255 {
        bail!("not a host name");
    }
    Ok(name)
}

fn query(id: u16, name: &[u8], kind: u16) -> Vec<u8> {
    let mut message = id.to_be_bytes().to_vec();
    message.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // recursion wanted, one question
    message.extend(name);
    message.extend(kind.to_be_bytes());
    message.extend([0, 1]); // class IN
    message
}

/// The addresses in a reply to exactly this question; `None` if it is not one.
fn answers(message: &[u8], id: u16, name: &[u8], kind: u16) -> Option<Vec<IpAddr>> {
    let word = |at: usize| Some(u16::from_be_bytes([*message.get(at)?, *message.get(at + 1)?]));
    let question_end = 12 + name.len() + 4;
    let asked = message.get(12..12 + name.len())?;
    if word(0)? != id || message.get(2)? & 0xf8 != 0x80 || word(4)? != 1 || !asked.eq_ignore_ascii_case(name) {
        return None;
    }
    if word(12 + name.len())? != kind || word(12 + name.len() + 2)? != 1 {
        return None;
    }
    let mut found = Vec::new();
    if message.get(3)? & 0x0f != 0 {
        return Some(found); // an error, such as "no such name"
    }
    let mut at = question_end;
    for _ in 0..word(6)?.min(64) {
        // Skip the owner's name, which ends with an empty label or a pointer.
        loop {
            let length = usize::from(*message.get(at)?);
            if length & 0xc0 == 0xc0 {
                at += 2;
                break;
            }
            at += 1 + length;
            if length == 0 {
                break;
            }
        }
        let (record, class, length) = (word(at)?, word(at + 2)?, usize::from(word(at + 8)?));
        let data = message.get(at + 10..at + 10 + length)?;
        if record == kind && class == 1 {
            match kind {
                A => found.extend(<[u8; 4]>::try_from(data).ok().map(IpAddr::from)),
                _ => found.extend(<[u8; 16]>::try_from(data).ok().map(IpAddr::from)),
            }
        }
        at += 10 + length;
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reply to `question` with these records, names given as pointers.
    fn reply(question: &[u8], rcode: u8, records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut message = question.to_vec();
        message[2] = 0x81;
        message[3] = 0x80 | rcode;
        message[7] = records.len() as u8;
        for (kind, data) in records {
            message.extend([0xc0, 12]);
            message.extend(kind.to_be_bytes());
            message.extend([0, 1, 0, 0, 0, 60]);
            message.extend((data.len() as u16).to_be_bytes());
            message.extend(*data);
        }
        message
    }

    #[test]
    fn reads_only_the_answer_to_its_own_question() {
        let name = encode("vpn.example.").unwrap();
        assert_eq!(name, b"\x03vpn\x07example\x00");
        let question = query(7, &name, A);
        let good = reply(&question, 0, &[(5, &[0]), (A, &[192, 0, 2, 1]), (AAAA, &[1; 16]), (A, &[1, 2])]);
        let found = answers(&good, 7, &name, A).unwrap();
        assert_eq!(found, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(answers(&good, 8, &name, A), None, "another question's");
        assert_eq!(answers(&good, 7, &encode("evil.example").unwrap(), A), None);
        assert_eq!(answers(&good, 7, &name, AAAA), None);
        assert_eq!(answers(&question, 7, &name, A), None, "not a reply");
        assert_eq!(answers(&reply(&question, 3, &[]), 7, &name, A), Some(vec![]));
        // Cut off anywhere, it is refused or read in part, without a panic.
        for length in 0..good.len() {
            let _ = answers(&good[..length], 7, &name, A);
        }
    }

    #[test]
    fn reads_the_hosts_file() {
        let text = "127.0.0.1 localhost\n::1 VPN.example # v6\n192.0.2.7\tbox vpn.example\n# 1.2.3.4 vpn.example\nx vpn.example\n";
        let found = |name| hosts(text, name).iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(found("vpn.example."), ["192.0.2.7", "::1"]);
        assert_eq!(found("box"), ["192.0.2.7"]);
        assert!(found("example").is_empty() && found("v6").is_empty());
    }

    #[test]
    fn completes_single_words_and_leaves_multicast_names_to_the_system() {
        let search = ["lan".to_owned(), "corp.example.".to_owned(), "third".to_owned()];
        assert_eq!(candidates("vpn", &search), ["vpn.lan", "vpn.corp.example", "vpn"]);
        assert_eq!(candidates("vpn.example", &search), ["vpn.example"]);
        assert!(candidates("box.local", &search).is_empty() && candidates("Box.LOCAL.", &search).is_empty());
    }

    #[test]
    fn refuses_what_is_not_a_name() {
        for bad in ["", "a..b", "a b", "a\0", &"x".repeat(64), &"abcdefg.".repeat(40)] {
            assert!(encode(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn asks_a_server_and_gives_up_on_a_silent_one() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let servers = [silent.local_addr().unwrap(), server.local_addr().unwrap()];
        let answering = std::thread::spawn(move || {
            let mut buffer = [0; 512];
            for _ in 0..2 {
                let (length, from) = server.recv_from(&mut buffer).unwrap();
                let question = &buffer[..length];
                let kind = u16::from_be_bytes([question[length - 4], question[length - 3]]);
                let data: &[u8] = if kind == A { &[192, 0, 2, 9] } else { &[0x20; 16] };
                server.send_to(&reply(question, 0, &[(kind, data)]), from).unwrap();
            }
        });
        let started = Instant::now();
        let found = lookup_at("vpn.example", &servers, |_| Ok(())).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], "192.0.2.9".parse::<IpAddr>().unwrap());
        assert!(started.elapsed() < TOTAL);
        answering.join().unwrap();
        assert!(lookup_at("vpn.example", &servers[..1], |_| Ok(())).is_err());
    }
}
