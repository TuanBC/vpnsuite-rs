//! Checks against a real Windows machine. They change its network settings for a
//! moment and put them back, so nothing runs unless asked for. In a terminal
//! opened with "Run as administrator":
//!
//! ```text
//! cargo test -p vpnsuite-core-net --test windows_live -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! Do not run them while VPN Suite or another VPN is connected, or over a remote
//! session that you cannot afford to lose. The addresses belong to the ranges
//! reserved for documentation, so no real traffic is affected.
//!
//! `full_tunnel_on_a_spare_adapter` needs the name of an adapter that nothing uses,
//! such as the "Microsoft KM-TEST Loopback Adapter" from "Add legacy hardware", in
//! `VPNSUITE_TEST_ADAPTER`. It changes that adapter's addresses, MTU and metric for
//! good; remove the adapter afterwards.
//!
//! On a machine with DNS rules from Group Policy, the DNS tests need the system
//! account (`psexec -s`), because only that may announce a change of policy.
#![cfg(windows)]

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use vpnsuite_core_net::{
    Backend, DnsBackup, DnsConfig, Egress, KernelRoute, NetManager, NetworkChange, ProcessRef, Route, SystemBackend,
    Target, TunnelConfig,
};

const RULES: [&str; 2] = [
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
];
const OUR_RULES: &str = "6b1f7c52-93de-4c0a-8f64-2d5ac07e91";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// Everything but the metrics, which Windows adjusts on its own.
fn routes(backend: &SystemBackend) -> Vec<(String, String, Option<IpAddr>, bool)> {
    let all = [false, true].map(|v6| backend.routes(v6).unwrap()).concat();
    let mut all: Vec<_> = all.into_iter().map(|r| (r.dest.to_string(), r.dev, r.gateway, r.ours)).collect();
    all.sort();
    all
}

fn to(backend: &SystemBackend, dest: &str) -> Vec<KernelRoute> {
    let dest: ipnet::IpNet = dest.parse().unwrap();
    let all = backend.routes(dest.addr().is_ipv6()).unwrap();
    all.into_iter().filter(|r| r.dest == dest).collect()
}

/// The adapter that carries the internet connection.
fn uplink(backend: &SystemBackend) -> (String, Option<IpAddr>) {
    let all = backend.routes(false).unwrap();
    let default = all.into_iter().filter(|r| r.dest.prefix_len() == 0).min_by_key(|r| r.metric);
    let default = default.expect("this test needs a network connection");
    (default.dev, default.gateway)
}

/// Both rule tables as text; a missing table is an empty text.
fn rules() -> [String; 2] {
    RULES.map(|key| {
        let out = Command::new("reg").args(["query", key, "/s"]).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    })
}

fn journal() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.json");
    (dir, path)
}

fn powershell(script: &str) -> String {
    let script = format!("{script} | Out-String -Width 300");
    let out = Command::new("powershell").args(["-NoProfile", "-Command", &script]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Undoes a test's changes even if it fails half-way.
struct Undo<F: FnMut()>(F);

impl<F: FnMut()> Drop for Undo<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

fn undo_route(route: &Route) -> Undo<impl FnMut() + use<>> {
    let route = route.clone();
    Undo(move || println!("cleanup: {:?}", SystemBackend::default().del_route(&route)))
}

#[test]
#[ignore = "changes the routing table of this computer"]
fn a_route_can_be_added_listed_and_deleted() {
    const DEST: &str = "192.0.2.77/32";
    let mut b = SystemBackend::default();
    let before = routes(&b);
    assert!(before.iter().all(|r| !r.3), "a route that looks like ours is already here: {before:?}");
    let (dev, gateway) = uplink(&b);
    let via = |gateway| Route { dest: DEST.parse().unwrap(), target: Target::Dev { dev: dev.clone(), gateway } };
    let route = via(gateway);
    let _undo = undo_route(&route);

    b.put_route(&route).unwrap();
    b.put_route(&route).unwrap(); // repeating is harmless
    let now = to(&b, DEST);
    println!("{now:?}");
    assert_eq!(now.len(), 1);
    assert!(now[0].ours, "Windows did not keep our metric and protocol");
    assert_eq!((&now[0].dev, now[0].gateway), (&dev, gateway));
    assert_eq!(b.egress(ip("192.0.2.77")).unwrap(), Egress::Dev(dev.clone()));

    b.put_route(&via(None)).unwrap();
    let now = to(&b, DEST);
    assert_eq!((now.len(), now[0].gateway), (1, None), "the new route must replace the old one: {now:?}");

    b.del_route(&route).unwrap();
    b.del_route(&route).unwrap();
    assert_eq!(routes(&b), before);
}

/// The guard that stops IPv6 from leaking out of an IPv4-only tunnel.
#[test]
#[ignore = "changes the routing table of this computer"]
fn unreachable_ipv6_does_not_leave_the_computer() {
    let mut b = SystemBackend::default();
    assert!(b.ipv6_available(), "this test needs IPv6 enabled on an adapter");
    let before = routes(&b);
    let guard = Route { dest: "2001:db8:77::/48".parse().unwrap(), target: Target::Unreachable };
    let _undo = undo_route(&guard);

    b.put_route(&guard).unwrap();
    assert!(to(&b, "2001:db8:77::/48")[0].ours);
    assert_eq!(b.egress(ip("2001:db8:77::1")).unwrap(), Egress::Unreachable);
    let started = std::time::Instant::now();
    let result = TcpStream::connect_timeout(&SocketAddr::new(ip("2001:db8:77::1"), 443), Duration::from_secs(5));
    println!("connecting took {:?} and gave {result:?}", started.elapsed());
    assert!(result.is_err());

    b.del_route(&guard).unwrap();
    assert_eq!(routes(&b), before);
}

#[test]
#[ignore = "changes the DNS settings of this computer"]
fn dns_rules_come_and_go_without_a_trace() {
    let mut b = SystemBackend::default();
    let before = (rules(), b.dns_servers());
    assert!(!before.0.concat().to_lowercase().contains(OUR_RULES), "rules of ours are already here");
    let (dev, _) = uplink(&b);
    let backup = b.dns_backup(&dev).unwrap();
    let stored = serde_json::to_string(&backup).unwrap();
    println!("{stored}");
    let saved = backup.clone();
    let _undo = Undo(move || println!("cleanup: {:?}", SystemBackend::default().dns_revert(&saved)));

    // First for one domain, then for everything.
    let split = vec!["vpnsuite.test".into()];
    let dns = DnsConfig { servers: vec![ip("192.0.2.53")], split_domains: split, ..Default::default() };
    b.dns_apply(&backup, &dns, false).unwrap();
    assert!(b.dns_intact(&backup));
    let effective = powershell("(Get-DnsClientNrptPolicy).Namespace");
    assert!(effective.contains(".vpnsuite.test"), "the DNS client does not know the rule: {effective}");
    assert_eq!(b.dns_servers(), before.1, "other names must keep their servers");

    b.dns_apply(&backup, &dns, true).unwrap();
    assert!(b.dns_intact(&backup));
    assert_eq!(b.dns_backup(&dev).unwrap(), backup, "our own settings must never become the original");
    let servers: Vec<IpAddr> = b.dns_servers().into_iter().map(|s| s.address).collect();
    assert_eq!(servers, [ip("192.0.2.53")]);
    let lookup = powershell("Resolve-DnsName -Name www.microsoft.com -Type A -DnsOnly -QuickTimeout");
    assert!(!lookup.contains("microsoft"), "a query went elsewhere: {lookup}");

    // As after a crash: another process, which knows only the journal.
    let from_journal: DnsBackup = serde_json::from_str(&stored).unwrap();
    let mut next = SystemBackend::default();
    next.dns_revert(&from_journal).unwrap();
    next.dns_revert(&from_journal).unwrap();
    assert_eq!((rules(), next.dns_servers()), before);
    assert!(!b.dns_intact(&backup));
    let lookup = powershell("Resolve-DnsName -Name www.microsoft.com -Type A -DnsOnly");
    assert!(lookup.contains("microsoft"), "names no longer resolve");
}

#[test]
#[ignore = "changes the routing table of this computer"]
fn a_crash_is_cleaned_up_from_the_journal() {
    let b = SystemBackend::default();
    let before = routes(&b);
    let (_dir, path) = journal();
    let manager = || NetManager::new(SystemBackend::default(), path.clone(), "vpnsuite-test").unwrap();
    let mut m = manager();
    m.protect(ip("192.0.2.77")).unwrap();
    assert!(to(&b, "192.0.2.77/32")[0].ours);
    drop(m); // no cleanup, as if the process had been killed

    let mut next = manager();
    assert!(next.recover().unwrap());
    assert!(!next.recover().unwrap());
    assert_eq!(routes(&b), before);
}

#[test]
#[ignore = "takes over the network connection of this computer for a moment"]
fn full_tunnel_on_a_spare_adapter() {
    let dev = std::env::var("VPNSUITE_TEST_ADAPTER").expect("set VPNSUITE_TEST_ADAPTER; see the top of this file");
    let b = SystemBackend::default();
    let others = || routes(&b).into_iter().filter(|r| r.1 != dev).collect::<Vec<_>>();
    let before = (rules(), others());
    let (_dir, path) = journal();
    let manager = || NetManager::new(SystemBackend::default(), path.clone(), &dev).unwrap();
    let _undo = Undo(|| println!("cleanup: {:?}", manager().recover()));
    let config = TunnelConfig {
        dev: dev.clone(),
        addresses: vec!["198.51.100.2/24".parse().unwrap()],
        gateways: vec![ip("198.51.100.1")],
        mtu: Some(1400),
        full_ipv4: true,
        dns: DnsConfig { servers: vec![ip("198.51.100.1")], ..Default::default() },
        ..Default::default()
    };
    let mut m = manager();
    m.protect(ip("192.0.2.77")).unwrap();
    m.activate(&config).unwrap();
    println!("{:#?}", routes(&b));
    assert_eq!(m.egress(ip("203.0.113.1")).unwrap(), None, "IPv4 must enter the tunnel");
    assert!(matches!(m.egress(ip("192.0.2.77")).unwrap(), Some(Egress::Dev(_))), "the server must stay outside");
    if b.ipv6_available() {
        assert_eq!(m.egress(ip("2001:db8::1")).unwrap(), Some(Egress::Unreachable));
    }
    assert_eq!(m.dns_egress().unwrap(), [(ip("198.51.100.1"), None)]);
    assert_eq!(m.check_network().unwrap(), NetworkChange::None);
    m.activate(&config).unwrap();

    m.deactivate().unwrap();
    assert!(m.egress(ip("203.0.113.1")).unwrap().is_some(), "a pause must open direct access");
    assert_eq!(rules(), before.0);
    m.activate(&config).unwrap();
    drop(m); // crash while connected

    assert!(manager().recover().unwrap());
    assert_eq!((rules(), others()), before);
}

/// Needs no administrator, but belongs to recovery.
#[test]
#[ignore = "starts and stops processes"]
fn only_the_recorded_engine_is_killed() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("ovpn3-engine.exe");
    let ping = PathBuf::from(std::env::var("SystemRoot").unwrap()).join(r"System32\ping.exe");
    std::fs::copy(&ping, &engine).unwrap();
    let start = |program: &PathBuf| {
        Command::new(program).args(["-n", "60", "127.0.0.1"]).stdout(Stdio::null()).spawn().unwrap()
    };
    let (mut other, mut child) = (start(&ping), start(&engine));
    let mut b = SystemBackend::default();

    b.kill(&ProcessRef::of(other.id()).unwrap()).unwrap();
    let recorded = ProcessRef::of(child.id()).unwrap();
    b.kill(&ProcessRef { started: recorded.started + 1, ..recorded.clone() }).unwrap();
    assert!(other.try_wait().unwrap().is_none() && child.try_wait().unwrap().is_none(), "nothing may be killed yet");
    b.kill(&recorded).unwrap();
    assert!(child.try_wait().unwrap().is_some());
    b.kill(&recorded).unwrap(); // already gone, although `child` still holds it
    other.kill().unwrap();
    other.wait().unwrap();
}
