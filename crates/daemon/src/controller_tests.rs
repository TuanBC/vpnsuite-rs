//! The state machine against a fake network and fake sessions.

use super::*;
use std::net::Ipv4Addr;
use std::sync::{Mutex, MutexGuard};
use vpnsuite_backend::{BackendEvent, Failure};
use vpnsuite_core_net::{
    DnsBackup, DnsConfig, DnsServer, Egress as Way, FileState, Firewall, Intrusion, IpNet, KernelRoute, ProcessRef,
    Route, Target,
};

/// What the fake network holds, and what it is told to fail at.
#[derive(Default)]
struct World {
    routes: Vec<KernelRoute>,
    dns: Vec<IpAddr>,
    interface: Option<String>,
    fail_configure: bool,
    portal: bool,
    /// The interfaces that were configured.
    configured: Vec<String>,
    fail_dns: bool,
    fail_revert: bool,
    /// Routes can be added only if they refuse the two halves of everything.
    fail_put: bool,
    /// Fail the next removal of the server's route.
    fail_unpin: bool,
    /// The system's DNS settings are no longer ours.
    dns_lost: bool,
    firewall: Option<Firewall>,
    /// As on Windows: a service that ends restores the normal network.
    forgets: bool,
}

#[derive(Clone)]
struct Net(Arc<Mutex<World>>);

impl Net {
    fn world(&self) -> MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }

    /// Our routes, one per line: destination and device, or "block".
    fn ours(&self) -> Vec<String> {
        let mut v: Vec<_> = self
            .world()
            .routes
            .iter()
            .filter(|r| r.ours)
            .map(|r| format!("{} {}", r.dest, if r.unreachable { "block" } else { &r.dev }))
            .collect();
        v.sort();
        v
    }

    /// Whether traffic to `ip` is kept off the normal network, as the kernel
    /// would decide it: longest prefix, then lowest metric.
    fn blocked(&self, ip: &str) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        let world = self.world();
        let best = world
            .routes
            .iter()
            .filter(|r| r.dest.contains(&ip))
            .max_by_key(|r| (r.dest.prefix_len(), std::cmp::Reverse(r.metric)));
        best.is_none_or(|r| r.unreachable || r.dev == "tun")
    }
}

impl Backend for Net {
    fn routes(&self, ipv6: bool) -> Result<Vec<KernelRoute>> {
        Ok(self.world().routes.iter().filter(|r| r.dest.addr().is_ipv6() == ipv6).cloned().collect())
    }
    fn put_routes(&mut self, routes: &[Route]) -> Result<()> {
        let mut w = self.world();
        if w.fail_put && routes.iter().any(|r| r.dest.prefix_len() != 1) {
            bail!("cannot add the route");
        }
        for route in routes {
            let (dev, unreachable, metric) = match &route.target {
                Target::Dev { dev, .. } => (dev.clone(), false, 57),
                Target::Unreachable => ("block".into(), true, 58),
            };
            w.routes.retain(|r| !(r.ours && r.dest == route.dest && r.unreachable == unreachable));
            w.routes.push(KernelRoute { dest: route.dest, dev, gateway: None, metric, unreachable, ours: true });
        }
        Ok(())
    }
    fn del_routes(&mut self, routes: &[Route]) -> Result<()> {
        let mut w = self.world();
        if routes.iter().any(|r| r.dest.prefix_len() == 32) && std::mem::take(&mut w.fail_unpin) {
            bail!("cannot delete the route");
        }
        for route in routes {
            let unreachable = route.target == Target::Unreachable;
            w.routes.retain(|r| !(r.ours && r.dest == route.dest && r.unreachable == unreachable));
        }
        Ok(())
    }
    fn create_wireguard(&mut self, dev: &str) -> Result<()> {
        self.world().interface = Some(dev.to_owned());
        Ok(())
    }
    fn delete_interface(&mut self, _: &str) -> Result<()> {
        self.world().interface = None;
        Ok(())
    }
    fn configure_interface(&mut self, config: &TunnelConfig) -> Result<()> {
        self.world().configured.push(config.dev.clone());
        if self.world().fail_configure {
            bail!("no interface");
        }
        Ok(())
    }
    fn ipv6_available(&self) -> bool {
        true
    }
    fn captive_portal(&self) -> bool {
        self.world().portal
    }
    fn dns_backup(&self, _: &str) -> Result<DnsBackup> {
        let content = self.world().dns.iter().map(|d| format!("nameserver {d}\n")).collect();
        Ok(DnsBackup::ResolvConf { path: "x".into(), original: FileState::Regular { content, mode: 0 } })
    }
    fn dns_apply(&mut self, _: &DnsBackup, dns: &DnsConfig, _: bool) -> Result<()> {
        let mut w = self.world();
        if w.fail_dns {
            bail!("no DNS");
        }
        w.dns = dns.servers.clone();
        Ok(())
    }
    fn dns_intact(&self, _: &DnsBackup) -> bool {
        !self.world().dns_lost
    }
    fn dns_revert(&mut self, _: &DnsBackup) -> Result<()> {
        if self.world().fail_revert {
            bail!("cannot restore DNS");
        }
        self.world().dns = vec![Ipv4Addr::new(192, 168, 1, 1).into()];
        Ok(())
    }
    fn dns_servers(&self) -> Vec<DnsServer> {
        self.world().dns.iter().map(|&address| DnsServer { address, link: None }).collect()
    }
    fn resolve(&self, host: &str, _: &[IpAddr]) -> Result<Vec<IpAddr>> {
        if host != "vpn.example" {
            bail!("no such name");
        }
        Ok(vec![Ipv4Addr::new(5, 5, 5, 9).into()])
    }
    fn egress(&self, ip: IpAddr) -> Result<Way> {
        Ok(if self.blocked(&ip.to_string()) { Way::Unreachable } else { Way::Dev("eth0".into()) })
    }
    fn kill(&mut self, _: &ProcessRef) -> Result<()> {
        Ok(())
    }
    fn local_networks(&self) -> Result<Vec<(IpNet, String)>> {
        Ok(vec![("192.168.1.0/24".parse()?, "eth0".into())])
    }
    fn keeps_protection(&self) -> bool {
        !self.world().forgets
    }
    fn set_firewall(&mut self, firewall: &Firewall) -> Result<()> {
        self.world().firewall = Some(firewall.clone());
        Ok(())
    }
    fn firewall_intact(&self) -> bool {
        self.world().firewall.is_some()
    }
    fn remove_firewall(&mut self) -> Result<()> {
        self.world().firewall = None;
        Ok(())
    }
}

/// What a fake session was asked to do.
#[derive(Default)]
struct Sessions {
    started: usize,
    /// Fail the next start.
    fail_start: bool,
    stopped: usize,
    reconnects: usize,
    acks: Vec<(u64, bool)>,
    resolved: Vec<(u64, Option<Vec<IpAddr>>)>,
    /// The last OpenVPN profile given to the engine.
    profile: String,
}

#[derive(Clone, Default)]
struct Fakes(Arc<Mutex<Sessions>>);

impl Fakes {
    fn get(&self) -> MutexGuard<'_, Sessions> {
        self.0.lock().unwrap()
    }
}

impl Tunnels for Fakes {
    fn helper(&self, _: &Profile) -> Helper {
        Helper { uid: Some(990), program: None }
    }

    fn start(&self, profile: Profile, _: &Credentials, _: EventSink) -> Result<Box<dyn TunnelSession>> {
        let mut s = self.get();
        if let Profile::OpenVpn(profile) = profile {
            s.profile = profile.render();
        }
        if std::mem::take(&mut s.fail_start) {
            bail!("the engine is missing");
        }
        s.started += 1;
        Ok(Box::new(Fake(self.clone())))
    }
}

struct Fake(Fakes);

impl TunnelSession for Fake {
    fn ack(&mut self, id: u64, ok: bool) {
        self.0.get().acks.push((id, ok));
    }
    fn reconnect(&mut self) {
        self.0.get().reconnects += 1;
    }
    fn resolved(&mut self, id: u64, addresses: Option<Vec<IpAddr>>) {
        self.0.get().resolved.push((id, addresses));
    }
    fn stop(&mut self) {
        self.0.get().stopped += 1;
    }
    fn kill(&mut self) {}
}

struct Lab {
    c: Controller<Net>,
    net: Net,
    fakes: Fakes,
    profile: String,
    _dir: tempfile::TempDir,
}

const PROFILE: &str =
    "client\nremote 5.5.5.5 1194 udp\n<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n";

fn real_world() -> World {
    let route = |dest: &str, gateway: Option<&str>| KernelRoute {
        dest: dest.parse().unwrap(),
        dev: "eth0".into(),
        gateway: gateway.map(|g| g.parse().unwrap()),
        metric: 100,
        unreachable: false,
        ours: false,
    };
    World {
        routes: vec![route("0.0.0.0/0", Some("192.168.1.1")), route("192.168.1.0/24", None)],
        dns: vec![Ipv4Addr::new(192, 168, 1, 1).into()],
        ..World::default()
    }
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let net = Net(Arc::new(Mutex::new(real_world())));
        let manager = NetManager::new(net.clone(), dir.path().join("journal.json"), "tun").unwrap();
        let mut store = Store::open(dir.path().join("profiles")).unwrap();
        let (profile, _) = store.import("office", PROFILE).unwrap();
        let fakes = Fakes::default();
        let (tx, _) = mpsc::unbounded_channel();
        let (events, _) = broadcast::channel(16);
        let c = Controller::new(manager, store, Box::new(fakes.clone()), "tun".into(), tx, events);
        Self { c, net, fakes, profile: profile.id, _dir: dir }
    }

    fn connect(&mut self) -> Result<()> {
        self.command(Command::Connect {
            profile_id: self.profile.clone(),
            credentials: Credentials::default(),
            retry: false,
        })
    }

    fn command(&mut self, command: Command) -> Result<()> {
        match self.c.command(command)? {
            Reply::Error(e) => bail!(e),
            _ => Ok(()),
        }
    }

    fn event(&mut self, event: BackendEvent) {
        self.c.backend_event(event);
    }

    /// The service starts again, over the same files and system.
    fn restart(&mut self) {
        let dir = self._dir.path();
        let manager = NetManager::new(self.net.clone(), dir.join("journal.json"), "tun").unwrap();
        let store = Store::open(dir.join("profiles")).unwrap();
        let (tx, _) = mpsc::unbounded_channel();
        let (events, _) = broadcast::channel(16);
        self.c = Controller::new(manager, store, Box::new(self.fakes.clone()), "tun".into(), tx, events);
        self.c.recover();
    }

    /// The server's side of a session that comes up with a full tunnel.
    fn come_up(&mut self) {
        self.event(BackendEvent::Protect { id: 1, ip: "5.5.5.5".parse().unwrap() });
        self.event(BackendEvent::Tunnel { id: 2, config: Box::new(full()) });
        let servers = vec!["5.5.5.5".parse().unwrap()];
        let endpoint = "5.5.5.5:1194".into();
        self.event(BackendEvent::Connected { endpoint, transport: "UDP".into(), servers });
    }

    fn connected(&mut self) {
        self.connect().unwrap();
        self.come_up();
        assert_eq!(self.state(), State::Connected);
    }

    fn exit(&mut self, reason: Option<&str>) {
        self.event(BackendEvent::Exit(reason.map(str::to_owned)));
    }

    /// Connected, and then the session ends by itself.
    fn blocked(&mut self) {
        self.connected();
        self.exit(Some("the engine crashed"));
        assert_eq!(self.state(), State::Blocked);
        assert!(self.net.blocked("9.9.9.9"));
    }

    fn state(&self) -> State {
        self.c.status().state
    }

    fn open(&self) -> bool {
        !self.net.blocked("9.9.9.9")
    }

    fn open_v6(&self) -> bool {
        !self.net.blocked("2606:4700::1111")
    }

    /// Let the timers run as if their time had come.
    fn tick(&mut self) {
        self.c.next_tick = Instant::now();
        self.c.tick();
    }

    fn expire_pause(&mut self) {
        let pause = self.c.session.as_mut().and_then(|s| s.pause.as_mut()).expect("paused");
        pause.until = Some(Duration::ZERO);
        self.tick();
    }
}

fn full() -> TunnelConfig {
    TunnelConfig {
        dev: "tun".into(),
        addresses: vec!["10.8.0.2/24".parse().unwrap()],
        full_ipv4: true,
        dns: DnsConfig { servers: vec!["10.8.0.1".parse().unwrap()], ..Default::default() },
        ..Default::default()
    }
}

fn pause(secs: Option<u64>) -> Command {
    Command::Pause { duration_secs: secs, dormant: false }
}

#[test]
fn a_session_connects_pauses_and_disconnects() {
    let mut lab = Lab::new();
    lab.connected();
    assert!(!lab.open());
    lab.command(pause(None)).unwrap();
    assert!(lab.open() && lab.state() == State::Paused);
    lab.command(Command::Resume).unwrap();
    assert!(!lab.open() && lab.state() == State::Connected);
    lab.command(Command::Disconnect).unwrap();
    assert_eq!(lab.fakes.get().stopped, 1);
    lab.exit(None);
    assert!(lab.open() && lab.state() == State::Disconnected);
    assert!(lab.net.ours().is_empty());
}

#[test]
fn a_fatal_error_while_paused_indefinitely_leaves_traffic_open() {
    let mut lab = Lab::new();
    lab.connected();
    lab.command(pause(None)).unwrap();
    lab.event(BackendEvent::Fatal(Failure { message: "certificate".into(), credentials: false }));
    lab.exit(None);
    assert!(lab.open() && lab.state() == State::Disconnected);
}

#[test]
fn an_exit_while_reconnecting_blocks() {
    let mut lab = Lab::new();
    lab.connected();
    lab.event(BackendEvent::Progress(Progress::Retrying));
    assert_eq!(lab.state(), State::Reconnecting);
    lab.exit(Some("gone"));
    assert!(!lab.open() && lab.state() == State::Blocked);
}

#[test]
fn disconnecting_while_blocked_opens_traffic() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.command(Command::Disconnect).unwrap();
    assert!(lab.open() && lab.state() == State::Disconnected);
    assert!(lab.net.ours().is_empty());
}

fn leaks(lab: &mut Lab) -> Vec<String> {
    match lab.c.command(Command::LeakCheck).unwrap() {
        Reply::LeakCheck(report) => report.problems,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_leak_check_looks_at_ipv6_and_the_filter_while_holding() {
    let mut lab = Lab::new();
    lab.blocked();
    assert_eq!(leaks(&mut lab), Vec::<String>::new());
    lab.net.world().firewall = None;
    assert!(leaks(&mut lab).iter().any(|p| p.contains("packet filter")));
    lab.net.world().routes.retain(|r| !(r.ours && r.dest.addr().is_ipv6()));
    lab.net.world().routes.push(KernelRoute {
        dest: "::/0".parse().unwrap(),
        dev: "eth0".into(),
        gateway: None,
        metric: 100,
        unreachable: false,
        ours: false,
    });
    assert!(leaks(&mut lab).iter().any(|p| p.starts_with("IPv6 traffic should be blocked")));
}

#[test]
fn a_first_connect_that_fails_leaves_the_network_alone() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    assert!(lab.open(), "nothing is protected yet");
    lab.event(BackendEvent::Fatal(Failure { message: "no".into(), credentials: true }));
    lab.exit(None);
    assert!(lab.open() && lab.state() == State::Disconnected);
    assert!(lab.net.ours().is_empty());
}

#[test]
fn a_connect_that_takes_too_long_is_stopped() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    lab.c.session.as_mut().unwrap().started = Instant::now().checked_sub(CONNECT_TIMEOUT * 2).unwrap();
    lab.tick();
    assert_eq!(lab.fakes.get().stopped, 1);
}

#[test]
fn a_flood_of_events_is_bounded() {
    let waiting = Waiting::default();
    let log = BackendEvent::Log("line".into());
    let admitted = (0..20_000).filter(|_| waiting.admit(&log)).count();
    assert_eq!(admitted, MAX_WAITING_LOGS);
    // Other events still get through, up to a limit of their own.
    let protect = BackendEvent::Protect { id: 1, ip: Ipv4Addr::LOCALHOST.into() };
    assert_eq!((0..5000).filter(|_| waiting.admit(&protect)).count(), MAX_WAITING_EVENTS);
    assert!(waiting.admit(&BackendEvent::Exit(None)), "the end of a session is always heard");
    (0..admitted).for_each(|_| waiting.done(&log));
    (0..MAX_WAITING_EVENTS).for_each(|_| waiting.done(&protect));
    waiting.done(&BackendEvent::Exit(None));
    assert_eq!(waiting.logs.bytes.load(Ordering::Relaxed) + waiting.events.bytes.load(Ordering::Relaxed), 0);

    // Long lines run out of bytes before they run out of places.
    let long = BackendEvent::Log("x".repeat(64 * 1024));
    let admitted = (0..MAX_WAITING_LOGS).filter(|_| waiting.admit(&long)).count();
    assert!(admitted * 64 * 1024 <= MAX_WAITING_BYTES && admitted > 10, "{admitted}");

    // So do long sign-in addresses, which a server chooses.
    let waiting = Waiting::default();
    let page = BackendEvent::OpenUrl { url: vpnsuite_protocol::Secret("x".repeat(64 * 1024)) };
    let admitted = (0..MAX_WAITING_EVENTS).filter(|_| waiting.admit(&page)).count();
    assert!(admitted * 64 * 1024 <= MAX_WAITING_BYTES && admitted > 10, "{admitted}");
}

// Connecting again from Blocked must never open traffic.

#[test]
fn connecting_from_blocked_keeps_traffic_held_until_the_new_tunnel_is_up() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.connect().unwrap();
    assert!(!lab.open(), "opened by connecting");
    assert_eq!(lab.state(), State::Connecting);
    lab.come_up();
    assert!(!lab.open() && lab.state() == State::Connected);
    // And from now on the session behaves as any other.
    lab.exit(Some("gone"));
    assert!(!lab.open() && lab.state() == State::Blocked);
}

#[test]
fn a_failed_connect_from_blocked_stays_blocked() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.connect().unwrap();
    lab.event(BackendEvent::Fatal(Failure { message: "wrong password".into(), credentials: true }));
    lab.exit(None);
    assert!(!lab.open(), "opened by a rejected password");
    assert_eq!(lab.state(), State::Blocked);
    assert!(lab.c.status().auth_failed);
    // Again and again.
    lab.connect().unwrap();
    lab.exit(Some("the engine crashed"));
    assert!(!lab.open() && lab.state() == State::Blocked);
}

#[test]
fn a_session_that_cannot_start_from_blocked_stays_blocked() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.fakes.get().fail_start = true;
    assert!(lab.connect().is_err());
    assert!(!lab.open() && lab.state() == State::Blocked);
    lab.tick();
    assert!(!lab.open(), "opened by the timer");
}

#[test]
fn a_tunnel_that_cannot_be_set_up_from_blocked_stays_blocked() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.connect().unwrap();
    lab.net.world().fail_dns = true;
    lab.come_up();
    lab.exit(None);
    assert!(!lab.open() && lab.state() == State::Blocked);
}

#[test]
fn a_timed_out_connect_from_blocked_stays_blocked() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.connect().unwrap();
    lab.c.session.as_mut().unwrap().started = Instant::now().checked_sub(CONNECT_TIMEOUT * 2).unwrap();
    lab.tick();
    lab.exit(None);
    assert!(!lab.open() && lab.state() == State::Blocked);
}

#[test]
fn disconnecting_a_connect_from_blocked_opens_traffic() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.connect().unwrap();
    lab.command(Command::Disconnect).unwrap();
    lab.exit(None);
    assert!(lab.open() && lab.state() == State::Disconnected);
    assert!(lab.net.ours().is_empty());
}

// The server asks during the sign-in.

fn ask(lab: &mut Lab, cookie: Option<&str>) {
    let question = vpnsuite_protocol::Challenge { text: "Code".into(), echo: false };
    let cookie = cookie.map(|c| vpnsuite_protocol::Secret(c.into()));
    lab.event(BackendEvent::Challenge { question, cookie });
}

#[test]
fn cancelling_a_connect_from_blocked_stays_blocked() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.connect().unwrap();
    ask(&mut lab, None);
    assert!(lab.c.status().challenge.is_some());
    lab.command(Command::Cancel).unwrap();
    assert!(!lab.open(), "opened by cancelling");
    assert_eq!(lab.fakes.get().stopped, 1);
    assert!(lab.command(Command::Cancel).is_err(), "it is stopping already");
    lab.exit(None);
    assert!(!lab.open() && lab.state() == State::Blocked);
    let status = lab.c.status();
    assert!(status.challenge.is_none());
    assert_eq!(status.last_error.as_deref(), Some("The sign-in was cancelled"));
}

#[test]
fn cancelling_a_first_connect_leaves_the_network_as_it_was() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    ask(&mut lab, None);
    lab.command(Command::Cancel).unwrap();
    lab.exit(None);
    assert!(lab.open() && lab.state() == State::Disconnected);
    assert!(lab.net.ours().is_empty() && lab.c.status().last_error.is_none());
}

#[test]
fn only_a_connect_can_be_cancelled() {
    let mut lab = Lab::new();
    assert!(lab.command(Command::Cancel).is_err());
    lab.connected();
    assert!(lab.command(Command::Cancel).is_err());
    lab.event(BackendEvent::Progress(Progress::Retrying));
    assert!(lab.command(Command::Cancel).is_err());
    lab.command(pause(None)).unwrap();
    assert!(lab.command(Command::Cancel).is_err());
    assert_eq!(lab.fakes.get().stopped, 0);
    lab.command(Command::Disconnect).unwrap();
    lab.exit(None);
    lab.blocked();
    assert!(lab.command(Command::Cancel).is_err(), "there is nothing to cancel");
    assert!(!lab.open() && lab.state() == State::Blocked);
}

// A window that opens later must learn whom the question was for.
#[test]
fn a_question_that_ended_the_session_names_its_profile() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    ask(&mut lab, Some("CRV1:c"));
    lab.exit(None);
    let status = lab.c.status();
    assert_eq!(status.state, State::Disconnected);
    assert!(status.challenge.is_some());
    assert_eq!(status.profile_id.as_ref(), Some(&lab.profile));
    assert_eq!(status.profile_name.as_deref(), Some("office"));
    // And nobody is asked about a profile that is gone.
    lab.command(Command::RemoveProfile { profile_id: lab.profile.clone() }).unwrap();
    let status = lab.c.status();
    assert!(status.challenge.is_none() && status.profile_id.is_none());
}

// A timed pause is a promise of protection afterwards.

#[test]
fn a_session_that_ends_during_a_timed_pause_blocks() {
    for reason in [Some("the server ended the session"), None] {
        let mut lab = Lab::new();
        lab.connected();
        lab.command(pause(Some(600))).unwrap();
        assert!(lab.open());
        if reason.is_none() {
            lab.event(BackendEvent::Fatal(Failure { message: "certificate".into(), credentials: false }));
        }
        lab.exit(reason);
        assert!(!lab.open(), "left open after {reason:?}");
        assert_eq!(lab.state(), State::Blocked);
        assert!(lab.c.status().last_error.is_some());
        lab.command(Command::Disconnect).unwrap();
        assert!(lab.open() && lab.net.ours().is_empty());
    }
}

#[test]
fn a_pause_that_cannot_resume_blocks() {
    let mut lab = Lab::new();
    lab.connected();
    lab.command(pause(Some(600))).unwrap();
    lab.net.world().fail_configure = true;
    lab.expire_pause();
    assert!(!lab.open(), "open after a failed resume");
    // The session is stopped, and resume is not tried again while it stops.
    assert_eq!(lab.fakes.get().stopped, 1);
    lab.tick();
    lab.tick();
    assert_eq!(lab.fakes.get().stopped, 1);
    lab.exit(None);
    assert!(!lab.open() && lab.state() == State::Blocked);
}

#[test]
fn a_resume_that_fails_while_asked_for_blocks() {
    let mut lab = Lab::new();
    lab.connected();
    lab.command(pause(None)).unwrap();
    lab.net.world().fail_dns = true;
    assert!(lab.command(Command::Resume).is_err());
    assert!(!lab.open(), "open although the user asked to be protected");
    lab.exit(None);
    assert!(!lab.open() && lab.state() == State::Blocked);
}

#[test]
fn disconnecting_during_a_timed_pause_opens_traffic() {
    let mut lab = Lab::new();
    lab.connected();
    lab.command(pause(Some(600))).unwrap();
    lab.command(Command::Disconnect).unwrap();
    lab.exit(None);
    assert!(lab.open() && lab.state() == State::Disconnected);
    assert!(lab.net.ours().is_empty());
}

#[test]
fn a_pause_that_fails_leaves_the_tunnel_in_place() {
    let mut lab = Lab::new();
    lab.connected();
    lab.net.world().fail_revert = true;
    assert!(lab.command(pause(None)).is_err());
    assert!(!lab.open() && lab.state() == State::Connected);
}

#[test]
fn the_filter_is_there_exactly_while_traffic_is_held_or_tunneled() {
    let mut lab = Lab::new();
    let filtered = |lab: &Lab| lab.net.world().firewall.clone();
    lab.connected();
    let filter = filtered(&lab).expect("connected");
    assert!(filter.servers.iter().any(|s| s.ip.to_string() == "5.5.5.5" && s.port == 1194 && !s.tcp));
    assert!(filter.block_dns && filter.helper.uid == Some(990));
    lab.command(pause(None)).unwrap();
    assert_eq!(filtered(&lab), None);
    lab.command(Command::Resume).unwrap();
    assert!(filtered(&lab).is_some());
    lab.exit(Some("gone"));
    let filter = filtered(&lab).expect("blocked");
    assert!(filter.servers.is_empty(), "the server stays reachable: {filter:?}");
    lab.net.world().firewall = None;
    lab.tick();
    assert!(filtered(&lab).is_some(), "not repaired");
    lab.command(Command::Disconnect).unwrap();
    assert_eq!(filtered(&lab), None);

    lab.connected();
    lab.command(pause(Some(600))).unwrap();
    lab.exit(None);
    assert!(filtered(&lab).is_some(), "a timed pause ran out of session");
}

/// Stop the service as a signal does, and let a session end.
fn stop_service(lab: &mut Lab) {
    lab.c.shut_down();
    if lab.c.session.is_some() {
        lab.exit(None);
    }
}

fn dns(lab: &Lab) -> Vec<IpAddr> {
    lab.net.world().dns.clone()
}

#[tokio::test]
async fn shutting_down_while_blocked_keeps_traffic_blocked() {
    let mut lab = Lab::new();
    lab.blocked();
    let (tx, rx) = mpsc::unbounded_channel();
    tx.send(Msg::Shutdown).unwrap();
    let Lab { c, net, .. } = lab;
    c.run(rx).await;
    assert!(net.blocked("9.9.9.9") && net.world().firewall.is_some());
}

#[test]
fn a_stopped_service_holds_traffic_and_holds_it_again_when_it_starts() {
    let mut lab = Lab::new();
    lab.connected();
    stop_service(&mut lab);
    assert!(lab.net.blocked("9.9.9.9") && !lab.open_v6() && lab.net.world().firewall.is_some());
    assert!(lab.net.blocked("5.5.5.5"), "the server's exception stayed");

    lab.restart();
    assert_eq!(lab.state(), State::Blocked);
    let status = lab.c.status();
    assert_eq!(status.profile_id.as_deref(), Some(lab.profile.as_str()));
    assert!(status.held && status.last_error.unwrap().contains("restarted"));
    assert!(lab.net.blocked("9.9.9.9"));
    lab.tick();
    assert!(lab.net.blocked("9.9.9.9"));

    // Connecting again stays held, and disconnecting gets out.
    lab.connected();
    stop_service(&mut lab);
    lab.restart();
    lab.command(Command::Disconnect).unwrap();
    assert_eq!(lab.state(), State::Disconnected);
    assert!(lab.open() && lab.net.ours().is_empty());
    assert_eq!(lab.net.world().firewall, None);
    assert_eq!(dns(&lab), vec![IpAddr::from([192, 168, 1, 1])]);
    lab.restart();
    assert_eq!(lab.state(), State::Disconnected);
    assert!(lab.open());
}

#[test]
fn after_a_crash_or_a_reboot_protected_traffic_is_refused() {
    for rebooted in [false, true] {
        let mut lab = Lab::new();
        lab.connected();
        if rebooted {
            // Routes, filter and interface are gone; the journal is not.
            let mut world = lab.net.world();
            world.routes.retain(|r| !r.ours);
            world.firewall = None;
            world.interface = None;
        }
        lab.restart();
        assert_eq!(lab.state(), State::Blocked, "rebooted: {rebooted}");
        assert!(lab.net.blocked("9.9.9.9") && !lab.open_v6() && lab.net.blocked("5.5.5.5"));
        assert!(lab.net.world().firewall.is_some());
        assert!(!lab.net.blocked("192.168.1.7"), "the local network was allowed");
    }
}

#[test]
fn pause_and_disconnect_are_not_undone_by_a_restart() {
    let mut lab = Lab::new();
    lab.connected();
    lab.command(pause(None)).unwrap();
    lab.restart();
    assert_eq!(lab.state(), State::Disconnected);
    assert!(lab.open() && lab.net.ours().is_empty());

    lab.connected();
    lab.command(pause(None)).unwrap();
    stop_service(&mut lab);
    assert!(lab.open() && lab.net.ours().is_empty());
    lab.restart();
    assert!(lab.open());

    // A first attempt that has no tunnel yet protects nothing.
    lab.connect().unwrap();
    stop_service(&mut lab);
    lab.restart();
    assert_eq!(lab.state(), State::Disconnected);
    assert!(lab.open() && lab.net.ours().is_empty());
}

#[test]
fn a_timed_pause_ends_in_protection_also_across_a_restart() {
    for (crash, extended) in [(false, false), (true, false), (true, true)] {
        let mut lab = Lab::new();
        lab.connected();
        if extended {
            lab.command(pause(None)).unwrap();
        }
        lab.command(pause(Some(600))).unwrap();
        assert!(lab.open(), "a pause is a pause");
        if !crash {
            stop_service(&mut lab);
            assert!(lab.net.blocked("9.9.9.9"));
        }
        lab.restart();
        assert_eq!(lab.state(), State::Blocked, "crash: {crash}, extended: {extended}");
        assert!(lab.net.blocked("9.9.9.9") && !lab.open_v6());
    }
}

#[test]
fn a_service_whose_protection_does_not_outlast_it_restores_the_network() {
    let mut lab = Lab::new();
    lab.net.world().forgets = true;
    lab.connected();
    stop_service(&mut lab);
    assert!(lab.open() && lab.net.ours().is_empty());
    lab.restart();
    lab.blocked();
    stop_service(&mut lab);
    assert!(lab.open() && lab.net.ours().is_empty());
    lab.restart();
    lab.connected();
    lab.restart(); // after a crash
    assert_eq!(lab.state(), State::Disconnected);
    assert!(lab.open() && lab.net.ours().is_empty());
}

#[test]
fn a_block_survives_the_removal_of_its_profile() {
    let mut lab = Lab::new();
    lab.blocked();
    let profile_id = lab.profile.clone();
    lab.command(Command::RemoveProfile { profile_id }).unwrap();
    lab.restart();
    let status = lab.c.status();
    assert_eq!((status.state, status.profile_id), (State::Blocked, None));
    lab.command(Command::Disconnect).unwrap();
    assert!(lab.open() && lab.net.ours().is_empty());
}

#[test]
fn a_full_tunnel_without_a_name_server_warns() {
    let mut lab = Lab::new();
    lab.connected();
    let warnings = |lab: &Lab| lab.c.status().session.unwrap().warnings;
    assert!(warnings(&lab).is_empty());
    let silent = TunnelConfig { dns: DnsConfig::default(), ..full() };
    lab.event(BackendEvent::Tunnel { id: 3, config: Box::new(silent.clone()) });
    lab.event(BackendEvent::Tunnel { id: 4, config: Box::new(silent) });
    assert_eq!(warnings(&lab), [NO_NAME_SERVER]);
    assert_eq!(lab.c.logs.after(0).iter().filter(|l| l.message == NO_NAME_SERVER).count(), 1);
    // Lookups stay refused outside the tunnel all the same.
    assert!(lab.net.world().firewall.as_ref().unwrap().block_dns);

    let split = TunnelConfig { full_ipv4: false, dns: DnsConfig::default(), ..full() };
    lab.event(BackendEvent::Tunnel { id: 5, config: Box::new(split) });
    assert!(warnings(&lab).is_empty());
}

#[test]
fn a_public_ipv6_prefix_on_the_link_is_not_called_a_claim() {
    let found = |net: &str| intrusion(&Intrusion { net: net.parse().unwrap(), dev: "eth0".into(), claimed: true });
    let v6 = found("2001:db8:1::/64");
    assert!(v6.contains("as many networks do") && !v6.contains("claims"), "{v6}");
    assert!(found("192.0.2.0/24").contains("claims the public addresses 192.0.2.0/24"));
}

#[test]
fn a_server_name_that_leads_to_a_private_address_warns() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    let warned = |lab: &Lab| lab.c.logs.after(0).iter().any(|l| l.message.contains("private address"));
    lab.event(BackendEvent::Protect { id: 1, ip: "5.5.5.5".parse().unwrap() });
    assert!(!warned(&lab));
    lab.event(BackendEvent::Protect { id: 2, ip: "192.168.1.66".parse().unwrap() });
    assert!(warned(&lab));
    assert_eq!(lab.fakes.get().acks, [(1, true), (2, true)]);
}

#[test]
fn a_route_past_the_tunnel_is_reported_once() {
    let mut lab = Lab::new();
    lab.connected();
    lab.net.world().routes.push(KernelRoute {
        dest: "8.8.8.0/24".parse().unwrap(),
        dev: "eth0".into(),
        gateway: Some("192.168.1.66".parse().unwrap()),
        metric: 100,
        unreachable: false,
        ours: false,
    });
    for _ in 0..3 {
        lab.c.session.as_mut().unwrap().next_network_check = Instant::now();
        lab.tick();
    }
    let message = "A route to 8.8.8.0/24 through eth0 goes past the tunnel; the firewall refuses that traffic";
    assert_eq!(lab.c.status().session.unwrap().warnings, [message]);
    assert_eq!(lab.c.logs.after(0).iter().filter(|l| l.message == message).count(), 1);
    let report = lab.c.leak_check().unwrap();
    assert!(report.problems.iter().any(|p| p == message), "{:?}", report.problems);

    lab.net.world().routes.retain(|r| r.dest.to_string() != "8.8.8.0/24");
    lab.c.session.as_mut().unwrap().next_network_check = Instant::now();
    lab.tick();
    assert!(lab.c.status().session.unwrap().warnings.is_empty());
}

#[test]
fn a_name_is_looked_up_by_the_daemon_while_traffic_is_held() {
    let mut lab = Lab::new();
    let (named, _) = lab.c.store.import("named", &PROFILE.replace("5.5.5.5", "vpn.example")).unwrap();
    let connect = |lab: &mut Lab| {
        let profile_id = named.id.clone();
        lab.command(Command::Connect { profile_id, credentials: Credentials::default(), retry: false }).unwrap();
    };
    let resolve = |lab: &mut Lab, id| lab.event(BackendEvent::Resolve { id, host: "vpn.example".into() });

    // Nothing is protected: the system's lookups work, and are left to do it.
    connect(&mut lab);
    assert!(lab.fakes.get().profile.contains("remote vpn.example"));
    resolve(&mut lab, 1);
    assert_eq!(lab.fakes.get().resolved.pop(), Some((1, None)));
    lab.come_up();
    lab.command(pause(None)).unwrap();
    resolve(&mut lab, 2);
    assert_eq!(lab.fakes.get().resolved.pop(), Some((2, None)));
    lab.command(Command::Resume).unwrap();

    // Held: the daemon asks, for the session and for the engine's profile.
    let address = vec![IpAddr::from([5, 5, 5, 9])];
    resolve(&mut lab, 3);
    assert_eq!(lab.fakes.get().resolved.pop(), Some((3, Some(address))));
    lab.event(BackendEvent::Resolve { id: 4, host: "other.example".into() });
    assert_eq!(lab.fakes.get().resolved.pop(), Some((4, Some(vec![]))));
    lab.exit(Some("gone"));
    assert_eq!(lab.state(), State::Blocked);
    connect(&mut lab);
    let profile = lab.fakes.get().profile.clone();
    assert!(profile.contains("remote 5.5.5.9") && !profile.contains("vpn.example"), "{profile}");
    assert!(!lab.open());
}

// Blocking must not depend on what the server pushed: a server is hostile input.

/// More routes than are applied, pushed by a reconnect during a pause.
fn too_many_routes(full_ipv4: bool) -> TunnelConfig {
    let routes = (0..1100u32).map(|i| IpNet::from(IpAddr::from([11, (i / 256) as u8, (i % 256) as u8, 1])));
    TunnelConfig { full_ipv4, routes: routes.collect(), ..full() }
}

/// Nothing gets out, by the routes and by the filter.
fn nothing_gets_out(lab: &Lab) {
    assert!(!lab.open(), "traffic is open: {:?}", lab.net.ours());
    assert!(!lab.open_v6(), "IPv6 is open: {:?}", lab.net.ours());
    let filter = lab.net.world().firewall.clone().expect("no packet filter");
    for half in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
        assert!(filter.refused.contains(&half.parse().unwrap()), "the filter lets {half} out: {filter:?}");
    }
}

#[test]
fn a_pause_that_ends_with_routes_that_cannot_be_applied_blocks() {
    for full_ipv4 in [true, false] {
        for expires in [true, false] {
            let mut lab = Lab::new();
            lab.connected();
            lab.command(pause(Some(600))).unwrap();
            lab.event(BackendEvent::Tunnel { id: 3, config: Box::new(too_many_routes(full_ipv4)) });
            match expires {
                true => lab.expire_pause(),
                false => assert!(lab.command(Command::Resume).is_err()),
            }
            nothing_gets_out(&lab);
            lab.exit(None);
            assert_eq!(lab.state(), State::Blocked);
            nothing_gets_out(&lab);
            lab.tick();
            nothing_gets_out(&lab);
            lab.command(Command::Disconnect).unwrap();
            assert!(lab.open() && lab.net.ours().is_empty());
        }
    }
}

#[test]
fn a_session_that_ends_in_a_timed_pause_with_unusable_routes_blocks() {
    let mut lab = Lab::new();
    lab.connected();
    lab.command(pause(Some(600))).unwrap();
    lab.event(BackendEvent::Tunnel { id: 3, config: Box::new(too_many_routes(true)) });
    lab.exit(Some("the server ended the session"));
    assert_eq!(lab.state(), State::Blocked);
    nothing_gets_out(&lab);
}

#[test]
fn a_route_that_cannot_be_added_does_not_keep_the_filter_away() {
    let mut lab = Lab::new();
    lab.connected();
    lab.command(pause(Some(600))).unwrap();
    lab.net.world().fail_put = true;
    lab.expire_pause();
    nothing_gets_out(&lab);
    lab.exit(None);
    assert_eq!(lab.state(), State::Blocked);
    nothing_gets_out(&lab);
    // And the filter comes back although the routes still cannot.
    lab.net.world().firewall = None;
    lab.net.world().routes.retain(|r| r.dest.prefix_len() != 24 || !r.ours);
    lab.net.world().firewall = None;
    lab.tick();
    assert!(lab.net.world().firewall.is_some(), "not repaired");
}

#[test]
fn details_are_logged_only_for_as_long_as_asked() {
    let mut lab = Lab::new();
    let text = |lab: &Lab| lab.c.logs.after(0).iter().map(|l| l.message.clone()).collect::<Vec<_>>().join("\n");
    lab.connected();
    assert!(!text(&lab).contains("Tunnel settings"));
    assert_eq!(lab.c.status().detailed_log_secs, None);

    lab.command(Command::SetLogDetail { duration_secs: 60 }).unwrap();
    assert!(lab.c.status().detailed_log_secs.is_some_and(|s| (59..=60).contains(&s)));
    lab.event(BackendEvent::Progress(Progress::Retrying));
    lab.event(BackendEvent::Note(Severity::Warning, "careful".into()));
    let lines = lab.c.logs.after(0);
    assert!(lines.iter().any(|l| l.severity == Severity::Debug && l.message.contains("Retrying")));
    assert!(lines.iter().any(|l| l.severity == Severity::Warning && l.message == "careful"));

    lab.c.detail_until = Some(Duration::ZERO); // as if the time had passed
    lab.tick();
    assert!(text(&lab).contains("Detailed logging is over"));
    lab.event(BackendEvent::Progress(Progress::Contacting));
    assert!(!text(&lab).contains("Contacting"));

    assert!(lab.command(Command::SetLogDetail { duration_secs: MAX_LOG_DETAIL_SECS + 1 }).is_err());
}

#[tokio::test]
async fn a_reported_network_change_is_acted_on_without_waiting_for_the_next_look() {
    let mut lab = Lab::new();
    lab.connected();
    lab.c.session.as_mut().unwrap().next_network_check = Instant::now() + Duration::from_secs(3600);
    // Something takes our routes away.
    lab.net.world().routes.retain(|r| !r.ours);
    let notify = lab.c.network_changed();
    notify();
    notify();
    lab.c.note_network_change();
    lab.tick();
    assert!(lab.net.ours().is_empty(), "looked before the change had settled");
    lab.c.change_due = Some(Instant::now());
    lab.tick();
    assert!(lab.net.ours().contains(&"0.0.0.0/1 tun".to_owned()), "{:?}", lab.net.ours());
    // The next one is not looked at before the gap is over.
    lab.c.note_network_change();
    assert!(lab.c.change_due.unwrap() >= lab.c.change_seen.unwrap() + CHANGE_GAP);
}

fn sign_in_page(lab: &mut Lab, url: &str) {
    lab.event(BackendEvent::OpenUrl { url: vpnsuite_protocol::Secret(url.into()) });
}

#[test]
fn a_sign_in_page_is_offered_until_the_connection_is_up() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    sign_in_page(&mut lab, "https://sso.example/login?state=abc");
    assert_eq!(lab.c.status().sign_in_url.as_deref(), Some("https://sso.example/login?state=abc"));
    assert!(lab.c.logs.after(0).iter().all(|l| !l.message.contains("state=abc")));
    // Longer than a connection may otherwise take.
    lab.c.session.as_mut().unwrap().started = lab.c.session.as_ref().unwrap().started - CONNECT_TIMEOUT * 2;
    lab.tick();
    assert_eq!(lab.fakes.get().stopped, 0);
    lab.come_up();
    assert_eq!(lab.c.status().sign_in_url, None);
}

#[test]
fn a_server_cannot_extend_a_sign_in_for_ever() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    lab.event(BackendEvent::AuthPending { timeout_secs: Some(u64::MAX) });
    let started = lab.c.session.as_ref().unwrap().started;
    assert!(started <= Instant::now() + MAX_PENDING_TIME);
}

#[test]
fn asking_again_does_not_extend_a_sign_in() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    let begun = Instant::now().checked_sub(Duration::from_secs(8 * 60)).unwrap();
    let session = lab.c.session.as_mut().unwrap();
    (session.begun, session.started) = (begun, begun);
    for _ in 0..3 {
        lab.event(BackendEvent::AuthPending { timeout_secs: Some(600) });
        sign_in_page(&mut lab, "https://sso.example/");
    }
    let started = lab.c.session.as_ref().unwrap().started;
    assert_eq!(started + CONNECT_TIMEOUT, begun + MAX_PENDING_TIME);
}

#[test]
fn a_sign_in_page_that_is_not_a_web_address_ends_the_attempt() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    sign_in_page(&mut lab, "file:///etc/passwd");
    assert_eq!(lab.c.status().sign_in_url, None);
    assert_eq!(lab.fakes.get().stopped, 1);
}

#[test]
fn a_sign_in_page_without_https_needs_to_be_allowed() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    sign_in_page(&mut lab, "http://sso.example/");
    assert_eq!(lab.c.status().sign_in_url, None);
    assert_eq!(lab.fakes.get().stopped, 1);

    let mut lab = Lab::new();
    let options = ProfileOptions { http_sign_in: true, ..Default::default() };
    lab.c.store.set_options(&lab.profile, options).unwrap();
    lab.connect().unwrap();
    sign_in_page(&mut lab, "http://sso.example/");
    assert_eq!(lab.c.status().sign_in_url.as_deref(), Some("http://sso.example/"));
    // Allowing it does not allow an address of this computer.
    sign_in_page(&mut lab, "http://127.0.0.1:8080/");
    assert_eq!(lab.fakes.get().stopped, 1);
}

#[test]
fn a_server_cannot_turn_the_protection_off_unless_allowed() {
    let stopped = |security, data: &str, digest: Option<&str>| {
        let mut lab = Lab::new();
        let options = ProfileOptions { security, ..Default::default() };
        lab.c.store.set_options(&lab.profile, options).unwrap();
        lab.connect().unwrap();
        let (data, digest) = (Some(data.to_owned()), digest.map(str::to_owned));
        lab.event(BackendEvent::Cipher { data, digest, control: None });
        lab.fakes.get().stopped == 1
    };
    for (data, digest) in [("AES-256-CBC", Some("none")), ("none", Some("SHA256"))] {
        assert!(stopped(Security::Standard, data, digest), "{data}");
        assert!(stopped(Security::Strict, data, digest), "{data}");
        assert!(!stopped(Security::AllowWeak, data, digest), "{data}");
    }
    assert!(!stopped(Security::Standard, "AES-256-CBC", Some("SHA1")));
    assert!(stopped(Security::Strict, "AES-256-CBC", Some("SHA256")));
    for aead in ["AES-128-GCM", "CHACHA20-POLY1305"] {
        assert!(!stopped(Security::Strict, aead, None), "{aead}");
    }
}

#[test]
fn a_browser_sign_in_does_not_open_held_traffic() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.connect().unwrap();
    sign_in_page(&mut lab, "https://sso.example/");
    assert_eq!(lab.fakes.get().stopped, 1);
    lab.exit(None);
    assert!(!lab.open() && lab.state() == State::Blocked);
    assert!(lab.c.status().last_error.unwrap().contains("Disconnect"));
}

#[test]
fn the_users_name_servers_and_mtu_reach_a_split_tunnel_through_it() {
    let chosen: IpAddr = "10.99.0.53".parse().unwrap();
    let options = ProfileOptions { dns: vec![chosen], mtu: Some(1350), ..Default::default() };
    let mut config = TunnelConfig {
        addresses: vec!["10.8.0.2/24".parse().unwrap()],
        routes: vec!["10.20.0.0/16".parse().unwrap()],
        excluded: vec!["10.99.0.53/32".parse().unwrap(), "10.0.0.0/8".parse().unwrap()],
        ..full()
    };
    config.full_ipv4 = false;
    adjust(&mut config, &options).unwrap();
    assert_eq!((config.dns.servers.as_slice(), config.mtu), ([chosen].as_slice(), Some(1350)));
    assert!(config.routes.contains(&IpNet::from(chosen)));
    assert_eq!(config.excluded, ["10.0.0.0/8".parse().unwrap()]);
    // Also through a full tunnel: the address may be on the local network.
    let mut config = full();
    let local = ProfileOptions { dns: vec!["192.168.1.2".parse().unwrap()], ..Default::default() };
    adjust(&mut config, &local).unwrap();
    assert!(config.routes.contains(&"192.168.1.2/32".parse().unwrap()));
    // Nothing changes without settings.
    let mut config = full();
    adjust(&mut config, &ProfileOptions::default()).unwrap();
    assert_eq!(config, full());
    let v6 = ProfileOptions { dns: vec!["fd00::53".parse().unwrap()], ..Default::default() };
    assert!(adjust(&mut config, &v6).is_err());
}

#[test]
fn settings_of_a_profile_apply_from_the_next_connect() {
    let mut lab = Lab::new();
    let options = ProfileOptions { dns: vec!["10.8.0.99".parse().unwrap()], keep_trying: true, ..Default::default() };
    lab.command(Command::SetProfileOptions { profile_id: lab.profile.clone(), options }).unwrap();
    lab.connected();
    assert_eq!(lab.net.world().dns, ["10.8.0.99".parse::<IpAddr>().unwrap()]);
    lab.command(Command::Disconnect).unwrap();
    lab.exit(None);
    lab.connect().unwrap();
    lab.c.session.as_mut().unwrap().started = Instant::now().checked_sub(CONNECT_TIMEOUT * 2).unwrap();
    lab.tick();
    assert_eq!(lab.fakes.get().stopped, 1, "keep trying");
}

#[test]
fn behind_a_proxy_the_filter_opens_the_way_to_the_proxy() {
    let mut lab = Lab::new();
    let (p, _) =
        lab.c.store.import("proxied", &PROFILE.replace("1194 udp", "443 tcp\nhttp-proxy 6.6.6.6 3128")).unwrap();
    lab.profile = p.id;
    lab.connect().unwrap();
    lab.event(BackendEvent::Protect { id: 1, ip: "6.6.6.6".parse().unwrap() });
    lab.event(BackendEvent::Tunnel { id: 2, config: Box::new(full()) });
    let firewall = lab.net.world().firewall.clone().unwrap();
    let servers: Vec<_> = firewall.servers.iter().map(|s| (s.ip.to_string(), s.port, s.tcp)).collect();
    assert_eq!(servers, [("6.6.6.6".to_owned(), 3128, true)]);
}

#[test]
fn a_failed_first_connect_behind_a_portal_says_so() {
    let mut lab = Lab::new();
    lab.net.world().portal = true;
    lab.connect().unwrap();
    lab.exit(Some("no answer"));
    let error = lab.c.status().last_error.unwrap();
    assert!(error.starts_with("no answer. This network seems to want a sign-in"), "{error}");
    // Held traffic gets nowhere anyway, and a user who gave up knows why.
    lab.net.world().portal = false;
    lab.blocked();
    lab.net.world().portal = true;
    lab.connect().unwrap();
    lab.exit(Some("no answer"));
    assert_eq!(lab.c.status().last_error.as_deref(), Some("no answer"));
}

#[test]
fn a_split_tunnel_that_takes_over_all_lookups_warns() {
    let warned = |full_ipv4: bool| {
        let mut lab = Lab::new();
        lab.connect().unwrap();
        lab.event(BackendEvent::Tunnel { id: 2, config: Box::new(TunnelConfig { full_ipv4, ..full() }) });
        lab.c.status().session.unwrap().warnings.iter().any(|w| w == ALL_LOOKUPS)
    };
    assert!(warned(false));
    assert!(!warned(true));
}

#[test]
fn the_warning_about_all_lookups_also_follows_a_pause() {
    let mut lab = Lab::new();
    lab.connected();
    lab.command(Command::Pause { duration_secs: None, dormant: false }).unwrap();
    lab.event(BackendEvent::Tunnel { id: 3, config: Box::new(TunnelConfig { full_ipv4: false, ..full() }) });
    lab.command(Command::Resume).unwrap();
    assert!(lab.c.status().session.unwrap().warnings.iter().any(|w| w == ALL_LOOKUPS));
}

/// What a helper that lies could send: another interface, or lists without end.
fn lies() -> [TunnelConfig; 4] {
    let dns = DnsConfig { search: vec!["example".into(); 1000], ..full().dns };
    let addresses = vec!["10.8.0.2/32".parse().unwrap(); 100];
    [
        TunnelConfig { dev: "eth0".into(), ..full() },
        too_many_routes(true),
        TunnelConfig { dns, ..full() },
        TunnelConfig { addresses, ..full() },
    ]
}

#[test]
fn a_session_that_lies_about_its_tunnel_changes_nothing() {
    for config in lies() {
        for bring_up in [false, true] {
            let mut lab = Lab::new();
            lab.connect().unwrap();
            let config = Box::new(config.clone());
            lab.event(match bring_up {
                true => BackendEvent::BringUp { id: 2, config },
                false => BackendEvent::Tunnel { id: 2, config },
            });
            assert_eq!(lab.fakes.get().acks, [(2, false)]);
            assert!(lab.net.world().configured.is_empty(), "an interface was configured");
            assert!(lab.net.ours().is_empty(), "{:?}", lab.net.ours());
            assert_eq!(lab.fakes.get().stopped, 1);
            lab.exit(None);
            assert!(lab.open() && lab.c.status().last_error.is_some());
        }
    }
}

#[test]
fn a_lie_about_the_tunnel_of_a_running_session_keeps_traffic_blocked() {
    for config in lies() {
        for paused in [None, Some(600)] {
            let mut lab = Lab::new();
            lab.connected();
            if paused.is_some() {
                lab.command(pause(paused)).unwrap();
            }
            lab.net.world().configured.clear();
            lab.event(BackendEvent::Tunnel { id: 3, config: Box::new(config.clone()) });
            assert_eq!(lab.fakes.get().acks.last(), Some(&(3, false)));
            assert!(lab.net.world().configured.is_empty(), "an interface was configured");
            lab.exit(None);
            assert!(!lab.open() && lab.state() == State::Blocked);
        }
    }
}

// Changing to another profile never opens traffic.

/// A second profile, and the command that connects it.
fn other(lab: &mut Lab) -> (String, Command) {
    let text = PROFILE.replace("5.5.5.5", "6.6.6.6");
    let id = lab.c.store.import("home", &text).unwrap().0.id;
    (id.clone(), Command::Connect { profile_id: id, credentials: Credentials::default(), retry: false })
}

#[test]
fn switching_profiles_holds_traffic_until_the_new_tunnel_is_up() {
    for paused in [None, Some(None), Some(Some(600))] {
        let mut lab = Lab::new();
        let (id, connect) = other(&mut lab);
        lab.connected();
        if let Some(duration) = paused {
            lab.command(pause(duration)).unwrap();
            assert!(lab.open());
        }
        lab.command(connect).unwrap();
        assert!(!lab.open(), "open while the old session ends ({paused:?})");
        assert_eq!(lab.state(), State::Disconnecting);
        assert_eq!(lab.fakes.get().stopped, 1);
        assert_eq!(lab.fakes.get().started, 1);
        lab.tick();
        assert!(!lab.open());
        lab.exit(None);
        assert!(!lab.open(), "open between the sessions ({paused:?})");
        assert_eq!((lab.state(), lab.fakes.get().started), (State::Connecting, 2));
        assert_eq!(lab.c.status().profile_id, Some(id.clone()));
        lab.come_up();
        assert!(!lab.open() && lab.state() == State::Connected);
        assert!(lab.c.status().last_error.is_none());
    }
}

#[test]
fn a_switch_that_fails_ends_blocked_at_the_new_profile() {
    for start_fails in [true, false] {
        let mut lab = Lab::new();
        let (id, connect) = other(&mut lab);
        lab.connected();
        lab.command(connect).unwrap();
        lab.fakes.get().fail_start = start_fails;
        lab.exit(None);
        if !start_fails {
            lab.exit(Some("the server did not answer"));
        }
        assert!(!lab.open(), "open after a failed switch");
        assert_eq!(lab.state(), State::Blocked);
        let status = lab.c.status();
        assert_eq!(status.profile_id, Some(id));
        assert!(status.last_error.is_some());
        lab.tick();
        assert!(!lab.open());
    }
}

#[test]
fn a_switch_from_blocked_or_from_an_unprotected_attempt() {
    // Not yet connected, and nothing was protected: nothing is afterwards.
    let mut lab = Lab::new();
    let (_, connect) = other(&mut lab);
    lab.connect().unwrap();
    lab.command(connect).unwrap();
    lab.exit(None);
    assert!(lab.open() && lab.state() == State::Connecting);
    lab.exit(Some("no answer"));
    assert!(lab.open() && lab.state() == State::Disconnected);
    // An attempt that holds traffic goes on holding it.
    let mut lab = Lab::new();
    let (_, connect) = other(&mut lab);
    lab.blocked();
    lab.connect().unwrap();
    lab.command(connect).unwrap();
    lab.exit(None);
    assert!(!lab.open() && lab.state() == State::Connecting);
}

#[test]
fn a_switch_that_cannot_work_changes_nothing_and_disconnect_ends_one() {
    let mut lab = Lab::new();
    let (id, connect) = other(&mut lab);
    lab.connected();
    assert!(lab.connect().is_err(), "the same profile again");
    let missing = Command::Connect { profile_id: "gone".into(), credentials: Credentials::default(), retry: false };
    assert!(lab.command(missing).is_err());
    assert_eq!((lab.fakes.get().stopped, lab.state()), (0, State::Connected));
    lab.command(connect).unwrap();
    assert!(lab.command(Command::RemoveProfile { profile_id: id }).is_err());
    lab.command(Command::Disconnect).unwrap();
    lab.exit(None);
    assert!(lab.open() && lab.state() == State::Disconnected);
    assert_eq!(lab.fakes.get().started, 1);
}

// A connect that is to be retried goes on until it is up or given up.

fn connect_and_retry(lab: &mut Lab) {
    let profile_id = lab.profile.clone();
    lab.command(Command::Connect { profile_id, credentials: Credentials::default(), retry: true }).unwrap();
}

/// Let the wait before the next attempt pass.
fn wait_out(lab: &mut Lab) {
    lab.c.retry.as_mut().expect("retrying").due = Some(Instant::now());
    lab.tick();
}

#[test]
fn a_failed_connect_is_retried_with_longer_waits_until_it_is_up() {
    let mut lab = Lab::new();
    connect_and_retry(&mut lab);
    let mut waits = Vec::new();
    for attempt in 1..=8 {
        assert_eq!(lab.fakes.get().started, attempt);
        lab.exit(Some("The server cannot be found or reached"));
        let status = lab.c.status();
        assert_eq!(status.state, State::Connecting);
        assert!(!status.held && lab.open(), "nothing was protected");
        assert!(status.last_error.is_some() && status.profile_id.is_some());
        lab.tick();
        assert_eq!(lab.fakes.get().started, attempt, "tried again at once");
        waits.push(lab.c.retry.as_ref().unwrap().wait.as_secs());
        wait_out(&mut lab);
        assert!(lab.c.status().last_error.is_some(), "the reason is gone");
    }
    assert_eq!(waits, [4, 8, 16, 32, 60, 60, 60, 60]);
    lab.come_up();
    assert_eq!(lab.state(), State::Connected);
    assert!(lab.c.retry.is_none() && lab.c.status().last_error.is_none());
    // A loss after that is an ordinary one.
    lab.exit(Some("gone"));
    assert_eq!(lab.state(), State::Blocked);
}

#[test]
fn a_start_that_fails_on_a_later_attempt_is_retried() {
    let mut lab = Lab::new();
    connect_and_retry(&mut lab);
    lab.exit(Some("no answer"));
    lab.fakes.get().fail_start = true;
    wait_out(&mut lab);
    assert_eq!(lab.state(), State::Connecting);
    wait_out(&mut lab);
    assert_eq!(lab.fakes.get().started, 2);
}

#[test]
fn retrying_ends_when_asked_or_when_it_cannot_help() {
    // Between attempts and during one.
    for command in [Command::Disconnect, Command::Cancel] {
        for during in [false, true] {
            let mut lab = Lab::new();
            connect_and_retry(&mut lab);
            if !during {
                lab.exit(Some("no answer"));
            }
            lab.command(command.clone()).unwrap();
            if during {
                lab.exit(None);
            }
            assert_eq!(lab.state(), State::Disconnected, "{command:?} {during}");
            assert!(lab.c.retry.is_none() && lab.open());
        }
    }
    // A rejected password must not be sent again, nor anything without the user.
    let mut lab = Lab::new();
    connect_and_retry(&mut lab);
    lab.event(BackendEvent::Fatal(Failure { message: "wrong password".into(), credentials: true }));
    lab.exit(None);
    assert!(lab.state() == State::Disconnected && lab.c.retry.is_none());
    let mut lab = Lab::new();
    connect_and_retry(&mut lab);
    ask(&mut lab, Some("CRV1:x"));
    lab.exit(Some("the server asks"));
    assert!(lab.state() == State::Disconnected && lab.c.retry.is_none());
}

#[test]
fn a_retry_from_blocked_keeps_traffic_blocked() {
    let mut lab = Lab::new();
    lab.blocked();
    connect_and_retry(&mut lab);
    lab.exit(Some("no answer"));
    assert!(!lab.open() && lab.c.status().held);
    assert_eq!(lab.state(), State::Connecting);
    lab.tick();
    assert!(!lab.open());
    wait_out(&mut lab);
    assert!(!lab.open() && lab.fakes.get().started == 3);
    lab.exit(Some("no answer"));
    // Giving up the attempt stays blocked; only disconnecting opens.
    lab.command(Command::Cancel).unwrap();
    assert!(!lab.open() && lab.state() == State::Blocked);
    lab.command(Command::Disconnect).unwrap();
    assert!(lab.open() && lab.state() == State::Disconnected);
}

#[test]
fn a_session_that_ends_unasked_always_says_so() {
    // Also where traffic stays open, and the engine gives no reason.
    for paused in [false, true] {
        let mut lab = Lab::new();
        match paused {
            true => {
                lab.connected();
                lab.command(pause(None)).unwrap();
            }
            false => lab.connect().unwrap(),
        }
        lab.exit(None);
        assert_eq!(lab.state(), State::Disconnected);
        assert!(lab.c.status().last_error.is_some(), "paused: {paused}");
    }
    let mut lab = Lab::new();
    lab.connected();
    lab.command(Command::Disconnect).unwrap();
    lab.exit(None);
    assert!(lab.c.status().last_error.is_none());
}

#[test]
fn waking_reconnects_with_protection_in_place() {
    let mut lab = Lab::new();
    lab.connected();
    let ours = lab.net.ours();
    lab.c.woke();
    assert_eq!(lab.fakes.get().reconnects, 1);
    assert_eq!(lab.net.ours(), ours);
    assert!(!lab.open());
}

#[test]
fn waking_during_a_pause_reconnects_only_at_its_end() {
    for expires in [false, true] {
        let mut lab = Lab::new();
        lab.connected();
        lab.command(pause(Some(600))).unwrap();
        lab.c.woke();
        assert_eq!(lab.fakes.get().reconnects, 0, "a pause causes no sign-in");
        match expires {
            true => lab.expire_pause(),
            false => lab.command(Command::Resume).unwrap(),
        }
        assert!(!lab.open());
        assert_eq!(lab.fakes.get().reconnects, 1);
    }
}

#[test]
fn waking_gives_an_attempt_its_time_again_and_hastens_a_retry() {
    let mut lab = Lab::new();
    lab.connect().unwrap();
    lab.c.session.as_mut().unwrap().started = Instant::now().checked_sub(CONNECT_TIMEOUT * 2).unwrap();
    lab.c.woke();
    lab.tick();
    assert_eq!(lab.fakes.get().stopped, 0, "timed out over the time asleep");
    let mut lab = Lab::new();
    connect_and_retry(&mut lab);
    lab.exit(Some("no answer"));
    lab.c.retry.as_mut().unwrap().due = Some(Instant::now() + LONGEST_RETRY);
    lab.c.woke();
    let retry = lab.c.retry.as_ref().unwrap();
    assert!(retry.due.unwrap() <= Instant::now() + WAKE_SETTLE && retry.wait == FIRST_RETRY);
}

#[test]
fn waking_while_blocked_repairs_the_block() {
    let mut lab = Lab::new();
    lab.blocked();
    lab.net.world().firewall = None;
    lab.c.woke();
    assert!(!lab.open() && lab.net.world().firewall.is_some());
}

#[test]
fn switching_while_a_tunnel_is_set_up_but_not_yet_connected_holds_traffic() {
    let mut lab = Lab::new();
    let (_, connect) = other(&mut lab);
    lab.connect().unwrap();
    lab.event(BackendEvent::Protect { id: 1, ip: "5.5.5.5".parse().unwrap() });
    lab.event(BackendEvent::Tunnel { id: 2, config: Box::new(full()) });
    assert!(!lab.open() && lab.state() == State::Connecting);
    lab.command(connect).unwrap();
    lab.exit(None);
    assert!(!lab.open(), "what was protected went direct");
    assert_eq!(lab.state(), State::Connecting);
}

#[test]
fn nothing_is_connected_once_the_service_is_stopping() {
    let mut lab = Lab::new();
    let (_, connect) = other(&mut lab);
    lab.connected();
    lab.c.shutting_down = true;
    lab.command(Command::Disconnect).unwrap();
    assert!(lab.command(connect).is_err());
    lab.exit(None);
    assert_eq!(lab.fakes.get().started, 1);
    assert!(lab.open() && lab.state() == State::Disconnected);
}

fn nets(list: &[&str]) -> Vec<IpNet> {
    list.iter().map(|n| n.parse().unwrap()).collect()
}

#[test]
fn networks_outside_the_vpn_leave_it_but_not_its_name_servers() {
    let mut offered = full();
    offered.routes = nets(&["10.20.5.0/24", "172.16.0.0/12"]);
    offered.dns.servers = vec!["10.20.0.53".parse().unwrap()];
    let options = ProfileOptions { outside_vpn: nets(&["10.20.0.0/16"]), ..Default::default() };
    let mut config = offered.clone();
    adjust(&mut config, &options).unwrap();
    assert!(config.full_ipv4);
    // The server's more specific route would have won.
    assert_eq!(config.routes, nets(&["172.16.0.0/12", "10.20.0.53/32"]));
    assert!(config.excluded.contains(&"10.20.0.0/16".parse().unwrap()));
    let warnings = routing_warnings(&offered, &options);
    assert!(warnings.len() == 1 && warnings[0].contains("10.20.0.0/16") && warnings[0].contains("not protected"));

    // Listed exactly, the name server stays inside all the same.
    let options = ProfileOptions { outside_vpn: nets(&["10.20.0.53/32"]), ..Default::default() };
    let mut config = offered.clone();
    adjust(&mut config, &options).unwrap();
    assert!(config.routes.contains(&"10.20.0.53/32".parse().unwrap()));
    assert!(!config.excluded.contains(&"10.20.0.53/32".parse().unwrap()));
}

#[test]
fn only_the_listed_networks_go_into_the_tunnel() {
    let mut offered = full();
    offered.full_ipv6 = true;
    offered.routes = nets(&["172.16.0.0/12"]);
    offered.excluded = nets(&["198.51.100.0/24"]);
    offered.dns.servers = vec!["10.8.0.1".parse().unwrap()];
    let options = ProfileOptions { only_inside: nets(&["198.51.0.0/16", "2001:db8::/32"]), ..Default::default() };
    let mut config = offered.clone();
    adjust(&mut config, &options).unwrap();
    assert!(!config.full_ipv4 && !config.full_ipv6 && !config.blocks_ipv6());
    // Nothing of what the server excluded is taken out of them.
    assert!(config.excluded.is_empty());
    assert_eq!(config.routes, nets(&["198.51.0.0/16", "2001:db8::/32", "10.8.0.1/32"]));
    // This session has no IPv6 address, which is said.
    let warnings = routing_warnings(&offered, &options);
    assert!(warnings[0].contains("only 198.51.0.0/16, 2001:db8::/32"), "{warnings:?}");
    assert!(warnings[1].contains("no way to 2001:db8::/32"), "{warnings:?}");
}

#[test]
fn the_listed_networks_are_routed_filtered_and_warned_about() {
    let mut lab = Lab::new();
    let options = ProfileOptions { outside_vpn: nets(&["203.0.113.0/24"]), ..Default::default() };
    lab.c.store.set_options(&lab.profile, options).unwrap();
    lab.connect().unwrap();
    lab.come_up();
    let warnings = lab.c.status().session.unwrap().warnings;
    assert!(warnings.iter().any(|w| w.starts_with(ROUTING) && w.contains("203.0.113.0/24")), "{warnings:?}");
    let direct = filter_local(&lab).1;
    assert!(direct.iter().any(|d| d.contains("203.0.113.0/24")), "{direct:?}");
}

/// What the held filter refuses of the local network, and what it lets past.
fn filter_local(lab: &Lab) -> (Vec<String>, Vec<String>) {
    let firewall = lab.net.world().firewall.clone().expect("a filter");
    let local = firewall.local.iter().map(ToString::to_string).collect();
    let direct = firewall.direct.iter().map(|d| format!("{d:?}")).collect();
    (local, direct)
}

/// A second profile, which differs from the first in the local network.
fn second(lab: &mut Lab, block: bool) -> String {
    let (other, _) = lab.c.store.import("other", PROFILE).unwrap();
    let options = ProfileOptions { block_local_network: block, ..Default::default() };
    lab.c.store.set_options(&other.id, options).unwrap();
    other.id
}

/// Blocked after a session that refused the local network.
fn blocked_without_local_network(lab: &mut Lab) {
    let options = ProfileOptions { block_local_network: true, ..Default::default() };
    lab.c.store.set_options(&lab.profile, options).unwrap();
    lab.blocked();
    assert!(filter_local(lab).0.iter().any(|n| n == "192.168.1.0/24"));
}

#[test]
fn a_connect_that_cannot_start_does_not_open_the_local_network() {
    let mut lab = Lab::new();
    blocked_without_local_network(&mut lab);
    let before = filter_local(&lab);
    lab.profile = second(&mut lab, false);
    lab.fakes.get().fail_start = true;
    assert!(lab.connect().is_err());
    assert_eq!(filter_local(&lab), before);
    lab.tick();
    assert_eq!(filter_local(&lab), before);
}

#[test]
fn a_rejected_connect_does_not_open_the_local_network() {
    let mut lab = Lab::new();
    blocked_without_local_network(&mut lab);
    let before = filter_local(&lab);
    lab.profile = second(&mut lab, false);
    lab.connect().unwrap();
    lab.tick();
    assert_eq!(filter_local(&lab), before, "while connecting");
    lab.event(BackendEvent::Fatal(Failure { message: "wrong password".into(), credentials: true }));
    lab.exit(None);
    assert_eq!(lab.state(), State::Blocked);
    assert_eq!(filter_local(&lab), before);
}

#[test]
fn a_new_tunnel_applies_its_own_local_network_setting() {
    let mut lab = Lab::new();
    blocked_without_local_network(&mut lab);
    lab.profile = second(&mut lab, false);
    lab.connect().unwrap();
    lab.come_up();
    assert_eq!(lab.state(), State::Connected);
    assert!(filter_local(&lab).0.is_empty(), "{:?}", filter_local(&lab));
    // And one whose tunnel cannot be set up leaves the stricter one.
    let mut lab = Lab::new();
    blocked_without_local_network(&mut lab);
    lab.profile = second(&mut lab, false);
    lab.connect().unwrap();
    lab.net.world().fail_dns = true;
    lab.come_up();
    lab.exit(None);
    assert!(filter_local(&lab).0.iter().any(|n| n == "192.168.1.0/24"), "{:?}", filter_local(&lab));
}

/// Let the network check of a connected session run.
fn check(lab: &mut Lab) {
    lab.c.session.as_mut().unwrap().next_network_check = Instant::now();
    lab.tick();
}

#[test]
fn a_network_move_is_not_lost_when_the_tunnel_cannot_be_applied_again() {
    let mut lab = Lab::new();
    lab.connected();
    for route in &mut lab.net.world().routes {
        if !route.ours && route.gateway.is_some() {
            route.gateway = Some("192.168.1.254".parse().unwrap());
        }
    }
    lab.net.world().fail_configure = true;
    check(&mut lab);
    assert_eq!(lab.fakes.get().reconnects, 0);
    lab.net.world().fail_configure = false;
    check(&mut lab);
    check(&mut lab);
    assert_eq!(lab.fakes.get().reconnects, 1);
}

#[test]
fn the_filter_comes_back_while_the_tunnel_cannot_be_applied_again() {
    let mut lab = Lab::new();
    lab.connected();
    let mut world = lab.net.world();
    (world.fail_dns, world.dns_lost, world.firewall) = (true, true, None);
    drop(world);
    check(&mut lab);
    assert!(lab.net.world().firewall.is_some());
    assert_eq!(lab.state(), State::Connected);
}

#[test]
fn a_server_exception_that_did_not_close_is_closed_later() {
    let mut lab = Lab::new();
    lab.connected();
    lab.net.world().fail_unpin = true;
    lab.exit(Some("the engine crashed"));
    assert_eq!(lab.state(), State::Blocked);
    let pinned = |lab: &Lab| lab.net.ours().iter().any(|r| r.starts_with("5.5.5.5/32"));
    assert!(pinned(&lab), "the removal was to fail");
    lab.tick();
    assert!(!pinned(&lab), "{:?}", lab.net.ours());
    let firewall = lab.net.world().firewall.clone().expect("a filter");
    assert!(!format!("{firewall:?}").contains("5.5.5.5"), "{firewall:?}");
    assert!(!lab.open());
}

#[test]
fn a_password_is_not_tried_again_at_another_proxy() {
    let mut lab = Lab::new();
    let proxy = |host: &str| ProfileOptions {
        proxy: Some(format!("{host}:3128")),
        proxy_sign_in: true,
        transport: Some(vpnsuite_protocol::Transport::Tcp),
        ..Default::default()
    };
    lab.command(Command::SetProfileOptions { profile_id: lab.profile.clone(), options: proxy("a.example") }).unwrap();
    let credentials = Credentials { proxy_username: "me".into(), ..Default::default() };
    lab.command(Command::Connect { profile_id: lab.profile.clone(), credentials, retry: true }).unwrap();
    lab.exit(Some("no answer"));
    lab.command(Command::SetProfileOptions { profile_id: lab.profile.clone(), options: proxy("b.example") }).unwrap();
    lab.c.retry.as_mut().expect("tried again").due = Some(Instant::now());
    lab.tick();
    assert_eq!(lab.fakes.get().started, 1, "sent to the new proxy");
    assert!(lab.c.retry.is_none() && lab.c.status().last_error.unwrap().contains("proxy"));
}
