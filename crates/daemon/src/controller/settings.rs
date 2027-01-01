//! What the user's settings make of a tunnel, and what they should know about it.

use super::*;

/// Give the tunnel the name servers, networks and MTU that the user chose for it.
pub(super) fn adjust(config: &mut TunnelConfig, options: &ProfileOptions) -> Result<()> {
    if let Some(mtu) = options.mtu {
        config.mtu = Some(mtu.into());
    }
    for &server in &options.dns {
        let carried = |v6: bool| config.addresses.iter().any(|a| a.addr().is_ipv6() == v6);
        if !carried(server.is_ipv6()) {
            bail!("the chosen name server {server} cannot be reached: this VPN carries no such addresses");
        }
    }
    if !options.dns.is_empty() {
        config.dns.servers.clone_from(&options.dns);
    }

    let listed = |nets: &[IpNet], net: &IpNet| nets.iter().any(|n| n.contains(net));
    if !options.only_inside.is_empty() {
        // What the server routes or excludes does not count then.
        (config.full_ipv4, config.full_ipv6) = (false, false);
        config.routes.clone_from(&options.only_inside);
        config.excluded.clear();
    }
    if !options.outside_vpn.is_empty() {
        // A route of the server for a part of one would be more specific, and win.
        config.routes.retain(|net| !listed(&options.outside_vpn, net));
        config.excluded.extend_from_slice(&options.outside_vpn);
    }
    // Into the tunnel: the name servers that the user chose, and those of the
    // VPN where the user's networks would send them elsewhere. Also in a full
    // tunnel, where a local or excluded network with this address would
    // otherwise be more specific.
    for &server in &config.dns.servers {
        let host = IpNet::from(server);
        let moved = !options.only_inside.is_empty() || listed(&options.outside_vpn, &host);
        if options.dns.is_empty() && !moved {
            continue;
        }
        if !config.routes.contains(&host) {
            config.routes.push(host);
        }
        config.excluded.retain(|net| net.prefix_len() < host.prefix_len() || !net.contains(&server));
    }
    Ok(())
}

/// What the user should know about the networks they listed. `offered` is what
/// the VPN itself asked for, before [`adjust`].
pub(super) fn routing_warnings(offered: &TunnelConfig, options: &ProfileOptions) -> Vec<String> {
    let list = |nets: &[IpNet]| shown(nets).join(", ");
    let mut warnings = Vec::new();
    if !options.outside_vpn.is_empty() {
        warnings.push(format!(
            "{ROUTING}: {} stay outside the VPN. Traffic there is not protected.",
            list(&options.outside_vpn)
        ));
    }
    if options.only_inside.is_empty() {
        return warnings;
    }
    warnings.push(format!(
        "{ROUTING}: only {} go through the VPN. Everything else goes outside it, not protected; the local network \
         stays direct unless you block it.",
        list(&options.only_inside)
    ));
    let unreachable: Vec<IpNet> = options
        .only_inside
        .iter()
        .filter(|net| {
            let v6 = net.addr().is_ipv6();
            let full = if v6 { offered.full_ipv6 } else { offered.full_ipv4 };
            let carried = offered.addresses.iter().any(|a| a.addr().is_ipv6() == v6);
            !carried || !full && !offered.routes.iter().any(|route| route.contains(*net))
        })
        .copied()
        .collect();
    if !unreachable.is_empty() {
        warnings.push(format!(
            "{ROUTING}: the VPN itself offers no way to {}, which may therefore not be reachable.",
            list(&unreachable)
        ));
    }
    warnings
}

/// Whether a split tunnel's name servers answer for the whole system.
pub(super) fn takes_all_lookups<B: Backend>(net: &NetManager<B>, tunnel: Option<&TunnelConfig>) -> bool {
    tunnel.is_some_and(|t| !t.full_ipv4 && !t.dns.servers.is_empty()) && net.dns_cannot_split()
}

/// Enough to read, and small enough to send with every status.
pub(super) fn shown(nets: &[IpNet]) -> Vec<String> {
    const MOST: usize = 64;
    let mut list: Vec<String> = nets.iter().take(MOST).map(ToString::to_string).collect();
    if nets.len() > MOST {
        list.push(format!("and {} more", nets.len() - MOST));
    }
    list
}

/// Split tunnel on a system whose resolver knows one set of name servers only.
pub(super) const ALL_LOOKUPS: &str = "This system has no systemd-resolved, so all name lookups go to the VPN's name servers, \
    although only some traffic uses the VPN. Their owner can see which names you look up.";

/// The network wants a sign-in first; only a hint, as the system says so.
pub(super) const PORTAL: &str = "This network seems to want a sign-in on a web page first: open any page in your browser, sign \
    in, then connect again";

/// A split tunnel that refuses the local network, where name servers often are.
pub(super) const LOCAL_LOOKUPS: &str = "The local network is blocked, as this profile's settings ask. A name server on it \
    cannot be reached, so names that the VPN does not answer may not resolve.";

/// How the warnings about the networks that the user listed begin.
pub(super) const ROUTING: &str = "By this profile's settings";

/// A full tunnel refuses name lookups outside itself, so it needs a server inside.
pub(super) const NO_NAME_SERVER: &str = "The VPN sent no name server. Name servers on the local network are refused while \
    connected, so names may not resolve. To choose one, set Name servers in the profile's settings (or run \
    \"vpnctl options NAME --dns ADDRESS\"), then connect again.";

pub(super) fn describe(details: &mut SessionDetails, config: &TunnelConfig) {
    let address = |v6: bool| config.addresses.iter().find(|a| a.addr().is_ipv6() == v6).map(ToString::to_string);
    let mut routes = shown(&config.routes);
    if config.full_ipv6 {
        routes.insert(0, "::/0".into());
    }
    if config.full_ipv4 {
        routes.insert(0, "0.0.0.0/0".into());
    }
    *details = SessionDetails {
        interface: config.dev.clone(),
        ipv4: address(false),
        ipv6: address(true),
        gateway: config.gateways.first().map(ToString::to_string),
        dns: config.dns.servers.iter().map(ToString::to_string).collect(),
        search_domains: config.dns.search.iter().chain(&config.dns.split_domains).cloned().collect(),
        mtu: config.mtu,
        excluded: shown(&config.excluded),
        warnings: (config.full_ipv4 && config.dns.servers.is_empty())
            .then(|| NO_NAME_SERVER.into())
            .into_iter()
            .collect(),
        full_tunnel: config.full_ipv4,
        ipv6_mode: match config {
            c if c.full_ipv6 => Ipv6Mode::Tunneled,
            c if c.blocks_ipv6() => Ipv6Mode::Blocked,
            _ => Ipv6Mode::Untouched,
        },
        routes,
        ..std::mem::take(details)
    };
}
