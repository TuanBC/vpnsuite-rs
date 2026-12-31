#!/usr/bin/env bash
# Namespaces, veth links, addresses, routes and sysctls of the lab.
#
#   ovl-client (eth0 10.80.1.2 / eth1 10.80.2.2)
#        |eth0                         |eth1
#   ovl-gw1 (to-client 10.80.1.1)  ovl-gw2 (to-client 10.80.2.1)
#        |to-inet 10.90.1.1            |to-inet 10.90.2.1
#        |                             |
#   ovl-inet: to-gw1 10.90.1.2, to-gw2 10.90.2.2, lo has the service addresses
#
# Client default routes: eth0 metric 100, eth1 metric 200.
# IPv6 parts run only when LAB_IPV6=1 (see lib/common.sh).

uplink_params() {
  case "$1" in
    eth0)
      U_GWNS=$NS_GW1; U_METRIC=100
      U_CLI4=10.80.1.2/24; U_CLI_GW4=10.80.1.1; U_GWSIDE4=10.80.1.1/24
      U_CLI6=fd80:1::2/64; U_CLI_GW6=fd80:1::1; U_GWSIDE6=fd80:1::1/64
      ;;
    eth1)
      U_GWNS=$NS_GW2; U_METRIC=200
      U_CLI4=10.80.2.2/24; U_CLI_GW4=10.80.2.1; U_GWSIDE4=10.80.2.1/24
      U_CLI6=fd80:2::2/64; U_CLI_GW6=fd80:2::1; U_GWSIDE6=fd80:2::1/64
      ;;
    *) die "unknown uplink '$1' (expected eth0 or eth1)" ;;
  esac
}

sysctl_ns() {
  local ns=$1 fwd=$2
  local -a args=(
    net.ipv4.conf.all.rp_filter=0
    net.ipv4.conf.default.rp_filter=0
    net.ipv4.conf.all.forwarding="$fwd"
  )
  if (( LAB_IPV6 )); then
    args+=(
      net.ipv6.conf.all.forwarding="$fwd"
      net.ipv6.conf.all.accept_ra=0
      net.ipv6.conf.default.accept_ra=0
    )
  fi
  ip netns exec "$ns" sysctl -qw "${args[@]}"
}

# Client-side uplink: link up, addresses, default routes. Also restores the
# gateway end of the same veth. Idempotent, so it fixes state after link loss
# (IPv6 addresses and routes disappear when a link goes down).
apply_uplink() {
  local dev=$1
  uplink_params "$dev"
  ip -n "$NS_CLIENT" link set "$dev" up
  ip -n "$NS_CLIENT" addr replace "$U_CLI4" dev "$dev"
  ip -n "$U_GWNS" link set to-client up
  ip -n "$U_GWNS" addr replace "$U_GWSIDE4" dev to-client
  ip -n "$NS_CLIENT" route replace default via "$U_CLI_GW4" dev "$dev" metric "$U_METRIC"
  if (( LAB_IPV6 )); then
    ip -n "$NS_CLIENT" -6 addr replace "$U_CLI6" dev "$dev" nodad
    ip -n "$NS_CLIENT" -6 route replace default via "$U_CLI_GW6" dev "$dev" metric "$U_METRIC"
    ip -n "$U_GWNS" -6 addr replace "$U_GWSIDE6" dev to-client nodad
  fi
}

uplink_cmd() {
  local dev=$1 state=$2
  case "$state" in
    up) apply_uplink "$dev" ;;
    down) ip -n "$NS_CLIENT" link set "$dev" down ;;
    *) die "uplink state must be up or down" ;;
  esac
}

build_topology() {
  local ns
  for ns in "${NS_ALL[@]}"; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
  done

  sysctl_ns "$NS_CLIENT" 0
  sysctl_ns "$NS_GW1" 1
  sysctl_ns "$NS_GW2" 1
  sysctl_ns "$NS_INET" 1

  # Veths: created from the client/gateway side, peer moved into the other ns.
  ip -n "$NS_CLIENT" link add eth0 type veth peer name to-client netns "$NS_GW1"
  ip -n "$NS_CLIENT" link add eth1 type veth peer name to-client netns "$NS_GW2"
  ip -n "$NS_GW1" link add to-inet type veth peer name to-gw1 netns "$NS_INET"
  ip -n "$NS_GW2" link add to-inet type veth peer name to-gw2 netns "$NS_INET"

  # Gateways: default route toward inet.
  ip -n "$NS_GW1" link set to-inet up
  ip -n "$NS_GW2" link set to-inet up
  ip -n "$NS_GW1" addr replace 10.90.1.1/24 dev to-inet
  ip -n "$NS_GW2" addr replace 10.90.2.1/24 dev to-inet
  ip -n "$NS_GW1" route replace default via 10.90.1.2 dev to-inet
  ip -n "$NS_GW2" route replace default via 10.90.2.2 dev to-inet

  # Inet: links to both gateways, service addresses on lo, return routes.
  ip -n "$NS_INET" link set to-gw1 up
  ip -n "$NS_INET" link set to-gw2 up
  ip -n "$NS_INET" addr replace 10.90.1.2/24 dev to-gw1
  ip -n "$NS_INET" addr replace 10.90.2.2/24 dev to-gw2
  ip -n "$NS_INET" addr replace 198.51.100.10/32 dev lo
  ip -n "$NS_INET" addr replace 198.51.100.11/32 dev lo
  ip -n "$NS_INET" addr replace "$WEB_V4/32" dev lo
  ip -n "$NS_INET" addr replace "$DNS_PUBLIC/32" dev lo
  ip -n "$NS_INET" route replace 10.80.1.0/24 via 10.90.1.1
  ip -n "$NS_INET" route replace 10.80.2.0/24 via 10.90.2.1

  if (( LAB_IPV6 )); then
    ip -n "$NS_GW1" -6 addr replace 2001:db8:90:1::1/64 dev to-inet nodad
    ip -n "$NS_GW2" -6 addr replace 2001:db8:90:2::1/64 dev to-inet nodad
    ip -n "$NS_GW1" -6 route replace default via 2001:db8:90:1::2 dev to-inet
    ip -n "$NS_GW2" -6 route replace default via 2001:db8:90:2::2 dev to-inet
    ip -n "$NS_INET" -6 addr replace 2001:db8:90:1::2/64 dev to-gw1 nodad
    ip -n "$NS_INET" -6 addr replace 2001:db8:90:2::2/64 dev to-gw2 nodad
    ip -n "$NS_INET" -6 addr replace "$WEB_V6/128" dev lo nodad
    ip -n "$NS_INET" -6 route replace fd80:1::/64 via 2001:db8:90:1::1
    ip -n "$NS_INET" -6 route replace fd80:2::/64 via 2001:db8:90:2::1
  else
    warn "IPv6 unsupported by this kernel (ipv6.disable=1?): IPv6 lab parts skipped"
  fi

  apply_uplink eth0
  apply_uplink eth1

  # Per-namespace resolver for the client (used by ip netns exec).
  install -d -m 0755 /etc/netns/"$NS_CLIENT"
  printf 'nameserver %s\noptions timeout:2 attempts:1\n' "$DNS_PUBLIC" \
    >/etc/netns/"$NS_CLIENT"/resolv.conf
}

teardown_topology() {
  local ns pids
  for ns in "${NS_ALL[@]}"; do
    if ns_exists "$ns"; then
      pids=$(ip netns pids "$ns" 2>/dev/null || true)
      if [[ -n $pids ]]; then
        warn "$ns still has processes not in our pid files: $pids (left alone)"
      fi
      ip netns del "$ns"
      log "removed namespace $ns"
    fi
  done
  rm -f /etc/netns/"$NS_CLIENT"/resolv.conf
  rmdir /etc/netns/"$NS_CLIENT" 2>/dev/null || true
  rmdir /etc/netns 2>/dev/null || true
}
