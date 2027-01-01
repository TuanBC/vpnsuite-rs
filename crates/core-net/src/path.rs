use crate::{KernelRoute, Route, Target};
use ipnet::IpNet;
use std::net::IpAddr;

/// How the system would reach `ip` if the tunnel did not exist: the longest
/// matching prefix, then the lowest metric, among routes that are not ours.
pub fn direct_route(routes: &[KernelRoute], tunnel_dev: &str, ip: IpAddr) -> Option<Route> {
    routes
        .iter()
        .filter(|r| !r.ours && !r.unreachable && r.dev != tunnel_dev && r.dest.contains(&ip))
        .max_by_key(|r| (r.dest.prefix_len(), std::cmp::Reverse(r.metric)))
        .map(|r| Route { dest: IpNet::from(ip), target: Target::Dev { dev: r.dev.clone(), gateway: r.gateway } })
}

/// [`direct_route`] for a whole network: by the route that covers all of it,
/// where there is one, and not one to a part, such as the local link at its start.
pub fn direct_route_to(routes: &[KernelRoute], tunnel_dev: &str, net: IpNet) -> Option<Route> {
    let covering: Vec<KernelRoute> = routes.iter().filter(|r| r.dest.contains(&net)).cloned().collect();
    let found = direct_route(&covering, tunnel_dev, net.network())
        .or_else(|| direct_route(routes, tunnel_dev, net.network()))?;
    Some(Route { dest: net.trunc(), ..found })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(dest: &str, dev: &str, gw: Option<&str>, metric: u32, ours: bool) -> KernelRoute {
        KernelRoute {
            dest: dest.parse().unwrap(),
            dev: dev.into(),
            gateway: gw.map(|g| g.parse().unwrap()),
            metric,
            unreachable: false,
            ours,
        }
    }

    fn dev_of(routes: &[KernelRoute], ip: &str) -> Option<(String, Option<IpAddr>)> {
        direct_route(routes, "tun", ip.parse().unwrap()).map(|r| match r.target {
            Target::Dev { dev, gateway } => (dev, gateway),
            Target::Unreachable => unreachable!(),
        })
    }

    #[test]
    fn picks_what_the_kernel_would_without_the_tunnel() {
        let routes = [
            r("0.0.0.0/0", "wlan0", Some("10.0.0.1"), 600, false),
            r("0.0.0.0/0", "eth0", Some("10.1.0.1"), 100, false),
            r("10.1.0.0/24", "eth0", None, 100, false),
            r("0.0.0.0/1", "tun", None, 57, true),
            r("5.5.5.5/32", "wlan0", Some("10.0.0.1"), 57, true),
            r("10.8.0.0/24", "tun", None, 0, false),
        ];
        assert_eq!(dev_of(&routes, "5.5.5.5"), Some(("eth0".into(), Some("10.1.0.1".parse().unwrap()))));
        assert_eq!(dev_of(&routes, "10.1.0.9"), Some(("eth0".into(), None)));
        assert_eq!(dev_of(&routes, "10.8.0.1").unwrap().0, "eth0");
        assert_eq!(dev_of(&routes, "2001:db8::1"), None);
        assert_eq!(dev_of(&routes[3..], "5.5.5.5"), None);

        // A network wider than the local link that starts where it does.
        let wide = direct_route_to(&routes, "tun", "10.1.0.0/16".parse().unwrap()).unwrap();
        assert_eq!(wide.target, Target::Dev { dev: "eth0".into(), gateway: Some("10.1.0.1".parse().unwrap()) });
        assert_eq!(wide.dest.to_string(), "10.1.0.0/16");
        let own = direct_route_to(&routes, "tun", "10.1.0.0/25".parse().unwrap()).unwrap();
        assert_eq!(own.target, Target::Dev { dev: "eth0".into(), gateway: None });
    }
}
