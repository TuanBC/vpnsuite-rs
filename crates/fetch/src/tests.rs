//! Against a server in this process, with a certificate made for the run.

use super::*;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use ureq::tls::Certificate;

/// With a certificate that is made when the test runs.
fn profile(ca: &str) -> String {
    format!("client\nremote vpn.example 1194 udp\n<ca>\n{ca}</ca>\n")
}

struct Server {
    base: String,
    roots: RootCerts,
    /// What `/dir/office.ovpn` holds.
    profile: String,
}

/// What the server answers for a path.
fn answer(path: &str, base: &str, profile: &str) -> Option<Vec<u8>> {
    let reply = |status: &str, headers: &str, body: &[u8]| {
        let mut all = format!("HTTP/1.1 {status}\r\n{headers}Connection: close\r\n\r\n").into_bytes();
        all.extend_from_slice(body);
        Some(all)
    };
    let ok = |body: &[u8]| reply("200 OK", &format!("Content-Length: {}\r\n", body.len()), body);
    let to = |location: &str| reply("302 Found", &format!("Location: {location}\r\nContent-Length: 0\r\n"), b"");
    match path {
        "/dir/office.ovpn" => ok(profile.as_bytes()),
        "/moved" => to(&format!("{base}/dir/office.ovpn")),
        // A name before the host that looks like another one.
        "/disguised" => to(&format!("{}/dir/office.ovpn", base.replace("//", "//vpn.company.example@"))),
        "/two.conf" => ok(b"[Interface]\n[Peer]\nEndpoint = decoy.example:1\nendpoint = vpn.example:51820\n[Peer]\nEndpoint=b.example:2\n"),
        "/plain" => to("http://127.0.0.1:1/dir/office.ovpn"),
        "/loop" => to("/loop"),
        "/big" => ok(&vec![b'#'; MAX_PROFILE_BYTES + 1]),
        // No length given: the limit must hold all the same.
        "/endless" => reply("200 OK", "", &vec![b'#'; 4 * MAX_PROFILE_BYTES]),
        "/page" => ok(b"<html>Sign in</html>\n"),
        "/binary" => ok(&[0xff, 0xfe, 0]),
        "/files" => ok(b"client\nremote vpn.example\nca /etc/hostname\n"),
        "/script" => ok(b"client\nremote vpn.example\nup /bin/sh\n<ca>\n</ca>\n"),
        "/many" => {
            let remotes: String = (1..=9).map(|n| format!("remote s{n}.example 1194\n")).collect();
            ok(format!("client\n{remotes}http-proxy proxy.example 3128\nroute 10.0.0.0 255.0.0.0\n<ca>\n\
                        -----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n</ca>\n").as_bytes())
        }
        "/wg.conf" => ok(b"[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nEndpoint = vpn.example:51820 # a\n"),
        "/slow" => None,
        _ => reply("404 Not Found", "Content-Length: 0\r\n", b""),
    }
}

fn serve(stream: TcpStream, config: Arc<ServerConfig>, base: String, profile: String) {
    let Ok(connection) = ServerConnection::new(config) else { return };
    let mut tls = BufReader::new(StreamOwned::new(connection, stream));
    let mut first = String::new();
    if tls.read_line(&mut first).is_err() {
        return;
    }
    let mut line = String::new();
    while tls.read_line(&mut line).is_ok_and(|n| n > 2) {
        line.clear();
    }
    let path = first.split(' ').nth(1).unwrap_or_default();
    match answer(path.split('?').next().unwrap_or_default(), &base, &profile) {
        Some(all) => {
            let tls = tls.get_mut();
            let _ = tls.write_all(&all);
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
        None => std::thread::sleep(Duration::from_secs(5)),
    }
}

impl Server {
    fn start() -> Self {
        let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let der = made.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
        let config = ServerConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let own = base.clone();
        let text = profile(&made.cert.pem());
        let served = text.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (config, base, profile) = (config.clone(), own.clone(), served.clone());
                std::thread::spawn(move || serve(stream, config, base, profile));
            }
        });
        let root = Certificate::from_der(&der).to_owned();
        Self { base, roots: RootCerts::Specific(Arc::new(vec![root])), profile: text }
    }

    fn get(&self, path: &str) -> Result<Downloaded> {
        get(
            &format!("{}{path}", self.base),
            agent(self.roots.clone(), Duration::from_secs(2)).proxy(None).build().into(),
        )
    }

    fn refused(&self, path: &str, why: &str) {
        let error = self.get(path).unwrap_err().to_string();
        assert!(error.contains(why), "{path}: {error}");
        assert!(!error.contains("https://"), "the address is not repeated: {error}");
    }
}

#[test]
fn a_profile_is_downloaded_and_described() {
    let server = Server::start();
    let found = server.get("/dir/office.ovpn?token=1").unwrap();
    assert_eq!(found.config.0, server.profile);
    assert_eq!(found.name, "office");
    assert_eq!(found.servers, ["vpn.example:1194"]);
    assert!(server.base.ends_with(&found.from));
    assert!(!format!("{found:?}").contains("<ca>"), "the file is not shown");
    assert_eq!(server.get("/moved").unwrap().name, "office");
    assert_eq!(server.get("/wg.conf").unwrap().servers, ["vpn.example:51820"]);
}

#[test]
fn what_is_not_safe_or_not_a_profile_is_refused() {
    let server = Server::start();
    server.refused("/plain", "not https");
    server.refused("/loop", "too many times");
    server.refused("/big", "too large");
    server.refused("/endless", "too large");
    server.refused("/slow", "too long");
    server.refused("/missing", "status 404");
    server.refused("/page", "not a usable profile");
    server.refused("/binary", "not a text file");
    // A downloaded profile cannot have files of this computer put into it.
    server.refused("/files", "not a usable profile");
    server.refused("/script", "not a usable profile");
}

#[test]
fn only_a_trusted_certificate_is_accepted() {
    let server = Server::start();
    let other = Server::start();
    let wrong = agent(other.roots.clone(), Duration::from_secs(2)).proxy(None).build().into();
    assert!(get(&format!("{}/dir/office.ovpn", server.base), wrong).is_err());
    // Nor does the system trust it.
    let system = agent(RootCerts::PlatformVerifier, Duration::from_secs(2)).proxy(None).build().into();
    assert!(get(&format!("{}/dir/office.ovpn", server.base), system).is_err());
}

#[test]
fn every_server_and_the_proxy_are_shown() {
    let found = Server::start().get("/many").unwrap();
    assert_eq!(found.servers.len(), 9);
    assert_eq!(found.servers[8], "s9.example:1194");
    let want = [("Proxy", "proxy.example:3128"), ("Routes", "route 10.0.0.0 255.0.0.0")];
    assert_eq!(found.details, want.map(|(label, value)| (label, value.to_owned())));
    let wireguard = wireguard_details("[Interface]\nDNS = 10.0.0.1\n[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0 # all\n");
    assert_eq!(wireguard, [("DNS", "10.0.0.1".to_owned()), ("Routes", "0.0.0.0/0, ::/0".to_owned())]);
}

#[test]
fn the_host_shown_is_the_one_that_sent_the_file() {
    let server = Server::start();
    let found = server.get("/disguised").unwrap();
    assert_eq!(format!("https://{}", found.from), server.base);
}

#[test]
fn the_servers_shown_are_the_ones_used() {
    // Of two in one peer, the service takes the later one.
    assert_eq!(Server::start().get("/two.conf").unwrap().servers, ["vpn.example:51820", "b.example:2"]);
}

#[test]
fn only_https_addresses() {
    for url in ["http://127.0.0.1/a", "ftp://h/a", "file:///etc/passwd", "https://user:pw@h/a", "https://h/a b", "a"] {
        assert!(download(url).is_err(), "{url}");
    }
    assert!(is_url("HTTPS://h") && is_url("http://h") && !is_url("profile.ovpn") && !is_url("é"));
}
