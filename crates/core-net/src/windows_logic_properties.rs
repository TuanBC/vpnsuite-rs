//! Properties of the route plan and the name rules for any table and any input.

use super::*;
use proptest::prelude::*;

const ETH: u64 = 6 << 48 | 1 << 24;
const TUN: u64 = 53 << 48 | 1 << 24;
const LO: u64 = 24 << 48;

fn key() -> impl Strategy<Value = RouteKey> {
    let dest = prop::sample::select(&["0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/8", "::/1"][..]);
    let luid = prop::sample::select(&[ETH, TUN, LO][..]);
    (luid, dest, 0..2u8).prop_map(|(luid, dest, hop)| {
        let dest: IpNet = dest.parse().unwrap();
        let next_hop = match (dest.addr().is_ipv6(), hop) {
            (v6, 0) => unspecified(v6),
            (false, _) => "10.0.0.1".parse().unwrap(),
            (true, _) => "fe80::1".parse().unwrap(),
        };
        RouteKey { luid, dest, next_hop }
    })
}

/// A table as Windows keeps it: no two routes with one key.
fn table() -> impl Strategy<Value = Vec<Row>> {
    let row =
        (key(), prop::sample::select(&[1u32, METRIC, GUARD_METRIC][..]), prop::sample::select(&[2, PROTOCOL][..]))
            .prop_map(|(key, metric, protocol)| Row { key, metric, protocol });
    prop::collection::vec(row, 0..10).prop_map(|mut rows| {
        let mut seen = Vec::new();
        rows.retain(|r| {
            !seen.contains(&r.key) && {
                seen.push(r.key);
                true
            }
        });
        rows
    })
}

fn interfaces() -> Vec<Interface> {
    [ETH, TUN, LO]
        .into_iter()
        .flat_map(|luid| [false, true].map(|ipv6| Interface { luid, ipv6, metric: 25, connected: true }))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn putting_a_route_touches_only_our_own(rows in table(), want in key()) {
        let interfaces = interfaces();
        let Ok(put) = plan_put(&rows, &interfaces, &want) else { return Ok(()) };
        for &i in &put.stale {
            prop_assert!(rows[i].ours() && rows[i].key.dest == want.dest && rows[i].key != want);
            prop_assert_eq!(rows[i].guard(), is_loopback(want.luid));
        }
        let mut after: Vec<Row> = rows.iter().enumerate().filter(|(i, _)| !put.stale.contains(i)).map(|(_, r)| *r).collect();
        if put.create {
            after.push(Row { key: want, metric: metric_for(&want), protocol: PROTOCOL });
        }
        prop_assert_eq!(after.iter().filter(|r| r.key == want).count(), 1);
        let same_kind = |r: &&Row| r.ours() && r.key.dest == want.dest && r.guard() == is_loopback(want.luid);
        prop_assert!(after.iter().filter(same_kind).all(|r| r.key == want));
        // Again: nothing is left to do.
        let again = plan_put(&after, &interfaces, &want).unwrap();
        prop_assert!(!again.create && again.stale.is_empty() && again.borrowed == put.borrowed);
    }

    #[test]
    fn every_dns_domain_gets_one_rule(domains in prop::collection::vec("[a-z]{1,8}(\\.[a-z]{2,3})?\\.?", 1..120)) {
        let dns = DnsConfig {
            servers: vec!["10.8.0.1".parse().unwrap()],
            split_domains: domains.clone(),
            ..DnsConfig::default()
        };
        let rules = rules_for(&dns, false).unwrap();
        let mut names: Vec<&String> = rules.iter().flat_map(|r| &r.names).collect();
        let all = names.len();
        names.sort();
        names.dedup();
        prop_assert_eq!(names.len(), all, "a name is in two rules");
        for domain in &domains {
            let name = format!(".{}", domain.trim_matches('.'));
            prop_assert!(names.contains(&&name), "{name} is missing");
        }
        prop_assert!(rules.iter().all(|r| is_our_rule(&r.id) && r.names.len() <= NAMES_PER_RULE));
        // A full tunnel sends every name to the VPN, whatever domains there are.
        prop_assert_eq!(&rules_for(&dns, true).unwrap()[0].names, &["."]);
    }
}
