//! Arithmetic on networks.

use super::*;

/// `net` in parts that are all more specific than it, and together cover all of
/// it but the addresses in `keep`.
pub(super) fn around(net: IpNet, keep: &[IpAddr]) -> Vec<IpNet> {
    let mut parts = Vec::new();
    let mut whole = vec![net];
    while let Some(next) = whole.pop() {
        let Ok(halves) = next.subnets(next.prefix_len() + 1) else { continue };
        for half in halves {
            if !keep.iter().any(|ip| half.contains(ip)) {
                parts.push(half);
            } else if half.prefix_len() < half.max_prefix_len() {
                whole.push(half);
            }
        }
    }
    parts.sort();
    parts
}

/// What is in `net` but in none of the `holes`.
pub(super) fn without(net: IpNet, holes: &[IpNet]) -> Vec<IpNet> {
    if holes.iter().any(|hole| hole.contains(&net)) {
        return Vec::new();
    }
    if !holes.iter().any(|hole| net.contains(hole)) {
        return vec![net];
    }
    let halves = net.subnets(net.prefix_len() + 1).into_iter().flatten();
    halves.flat_map(|half| without(half, holes)).collect()
}

/// Two halves that together cover everything, and beat a default route.
pub(super) fn halves(v6: bool) -> [IpNet; 2] {
    let halves = if v6 { ["::/1", "8000::/1"] } else { ["0.0.0.0/1", "128.0.0.0/1"] };
    halves.map(|n| n.parse().expect("constant"))
}
