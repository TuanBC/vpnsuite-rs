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
}
