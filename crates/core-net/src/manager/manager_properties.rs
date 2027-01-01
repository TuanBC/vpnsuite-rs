// Crash safety for any order of operations, not only the usual one.

use super::*;
use proptest::prelude::*;

#[derive(Debug, Clone)]
enum Op {
    Protect(IpAddr),
    CreateWireGuard,
    Activate(Box<TunnelConfig>),
    Deactivate,
    Hold,
    BlockAll,
    Teardown,
    Suspend,
}

fn config() -> impl Strategy<Value = TunnelConfig> {
    // Networks that overlap each other, the server and what is excluded.
    let nets = || {
        let all = ["172.16.0.0/12", "172.16.1.0/24", "10.0.0.0/8", "192.0.2.0/24", "5.5.5.5/32", "2001:db8::/32"];
        prop::sample::subsequence(all.map(|n| n.parse::<IpNet>().unwrap()).to_vec(), 0..4)
    };
    (any::<bool>(), nets(), nets(), any::<bool>()).prop_map(|(full_ipv4, routes, excluded, dns)| TunnelConfig {
        full_ipv4,
        routes,
        excluded,
        dns: if dns { full().dns } else { DnsConfig::default() },
        ..full()
    })
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => prop::sample::select(&["5.5.5.5", "6.6.6.6", "2001:db8:1::5"][..]).prop_map(|a| Op::Protect(ip(a))),
        1 => Just(Op::CreateWireGuard),
        4 => config().prop_map(|c| Op::Activate(Box::new(c))),
        2 => Just(Op::Deactivate),
        1 => Just(Op::Hold),
        1 => Just(Op::BlockAll),
        1 => Just(Op::Teardown),
        1 => Just(Op::Suspend),
    ]
}

fn apply(m: &mut NetManager<Fake>, op: &Op) -> Result<()> {
    match op {
        Op::Protect(server) => m.protect(*server),
        Op::CreateWireGuard => m.create_wireguard(),
        Op::Activate(config) => m.try_activate(config).map(drop),
        Op::Deactivate => m.deactivate(),
        Op::Hold => m.hold(),
        Op::BlockAll => m.block_all(),
        Op::Teardown => m.teardown(),
        Op::Suspend => m.suspend(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever was done, and wherever the process died, recovery puts the system
    /// back as it was. Operations that fail otherwise must not spoil that.
    #[test]
    fn recovery_restores_the_system_after_any_operations(
        ops in prop::collection::vec(op(), 1..10),
        changes in prop::option::weighted(0.8, 0usize..80),
    ) {
        let s = Setup::new();
        let mut m = s.manager();
        s.fake.0.lock().unwrap().changes_left = changes;
        for op in &ops {
            // After the injected failure the process is as good as gone, but
            // what it still tries must not change anything either.
            let _ = apply(&mut m, op);
        }
        drop(m);
        s.fake.0.lock().unwrap().changes_left = None;

        s.manager().recover().unwrap();
        prop_assert_eq!(s.world(), world());
        prop_assert!(!s.manager().recover().unwrap(), "journal must be empty");
    }

    /// Wherever the process died, a start holds traffic again if it was on
    /// record as protected, and what it was refused is refused; else the system
    /// is as before. Disconnecting then gets out.
    #[test]
    fn a_start_after_any_operations_holds_what_was_protected(
        ops in prop::collection::vec(op(), 1..10),
        changes in prop::option::weighted(0.8, 0usize..80),
        rebooted in any::<bool>(),
    ) {
        let s = Setup::new();
        let mut m = s.manager();
        s.fake.0.lock().unwrap().changes_left = changes;
        for op in &ops {
            let _ = apply(&mut m, op);
        }
        drop(m);
        {
            let mut w = s.fake.0.lock().unwrap();
            w.changes_left = None;
            if rebooted {
                w.routes.retain(|r| !r.ours);
                w.firewall = None;
                w.interface = None;
            }
        }
        let entries = s.manager().journal.entries.clone();
        let mut m = s.manager();
        match m.restore_protection() {
            Some((_, restored)) => {
                restored.unwrap();
                let w = s.world();
                prop_assert!(w.firewall.is_some());
                let refusing = |r: &&Route| r.target == Target::Unreachable;
                let mut refused: Vec<IpNet> = entries.tunnel.iter().filter(refusing).map(|r| r.dest).collect();
                if refused.is_empty() {
                    refused = entries.protect.unwrap().refused;
                }
                // Without a list, everything.
                if refused.is_empty() {
                    refused = vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()];
                }
                for dest in refused {
                    prop_assert!(w.routes.iter().any(|r| r.ours && r.unreachable && r.dest == dest), "{}", dest);
                }
                m.teardown().unwrap();
            }
            None => {
                prop_assert!(entries.protect.is_none());
                m.recover().unwrap();
            }
        }
        prop_assert_eq!(s.world(), world());
        prop_assert!(!s.manager().recover().unwrap(), "journal must be empty");
    }
}
