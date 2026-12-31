#!/usr/bin/env bash
# Offline VPN integration lab: network namespaces + real OpenVPN 2.6 servers.
#
# Usage: lab.sh COMMAND [ARGS]
#   up                         build namespaces, servers, website, DNS, profiles
#   down                       stop everything the lab started; remove namespaces
#   status                     show what is running
#   restart-server NAME        stop then start one server (full|legacy|split|six|wg)
#   stop-server NAME           stop one server
#   start-server NAME          start one server
#   uplink eth0|eth1 up|down   bring a client uplink down or back (restores addrs/routes)
#
# LAB_DIR (default /run/ovpn-lab) holds all generated state.
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$LAB_ROOT/lib/common.sh"
# shellcheck source=lib/topology.sh
source "$LAB_ROOT/lib/topology.sh"
# shellcheck source=lib/pki.sh
source "$LAB_ROOT/lib/pki.sh"
# shellcheck source=lib/servers.sh
source "$LAB_ROOT/lib/servers.sh"
# shellcheck source=lib/wireguard.sh
source "$LAB_ROOT/lib/wireguard.sh"

# "wg" is the WireGuard server, every other name an OpenVPN server.
start_named() { if [[ $1 == wg ]]; then wg_start; else start_server "$1"; fi; }
stop_named() { if [[ $1 == wg ]]; then wg_stop; else stop_server "$1"; fi; }

usage() {
  sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

check_prereqs() {
  need_cmd ip openvpn openssl python3 dig awk
  [[ -c /dev/net/tun ]] || die "/dev/net/tun is missing"
}

cmd_down() {
  require_root
  log "stopping lab processes"
  if [[ -d $LAB_DIR/pids ]]; then
    wg_stop
    stop_all_procs
  fi
  teardown_topology
  log "down"
}

cmd_up() {
  require_root
  check_prereqs
  cmd_down
  lab_init_dirs
  rm -f "$LAB_DIR"/logs/*
  log "generating PKI"
  generate_pki
  log "building topology"
  build_topology
  log "starting website and public DNS"
  start_inet_services
  write_profiles
  local n
  for n in "${SERVER_NAMES[@]}"; do
    start_server "$n"
  done
  if command -v wg >/dev/null; then
    wg_write_config
    wg_start || rm -f "$LAB_DIR/profiles/wg.conf"
  else
    log "wireguard-tools is not installed: no WireGuard server"
  fi
  log "up: profiles in $LAB_DIR/profiles, logs in $LAB_DIR/logs"
}

cmd_status() {
  local n dev state
  echo "namespaces:"
  for n in "${NS_ALL[@]}"; do
    if ns_exists "$n"; then echo "  $n: present"; else echo "  $n: absent"; fi
  done
  if ns_exists "$NS_CLIENT"; then
    echo "uplinks:"
    for dev in eth0 eth1; do
      state=$(ip -n "$NS_CLIENT" -o link show dev "$dev" 2>/dev/null | sed -n 's/.*state \([A-Z]*\).*/\1/p')
      echo "  $dev: ${state:-missing}"
    done
  fi
  echo "services:"
  for n in web-v4 web-v6 dns-public dns-tunnel; do
    if [[ $n == web-v6 ]] && (( ! LAB_IPV6 )); then echo "  $n: skipped (no IPv6 in kernel)"; continue; fi
    if pid_running "$n"; then echo "  $n: running"; else echo "  $n: stopped"; fi
  done
  for n in "${SERVER_NAMES[@]}"; do
    if pid_running "server-$n"; then echo "  server $n: running"; else echo "  server $n: stopped"; fi
  done
  for n in "${SERVER_NAMES[@]}"; do
    if pid_running "client-$n"; then echo "  client $n: running"; fi
  done
}

main() {
  local cmd=${1:-}
  shift || true
  case "$cmd" in
    up) cmd_up ;;
    down) cmd_down ;;
    status) cmd_status ;;
    restart-server)
      require_root; [[ $# -eq 1 ]] || die "usage: restart-server NAME"
      stop_named "$1"; start_named "$1" ;;
    stop-server)
      require_root; [[ $# -eq 1 ]] || die "usage: stop-server NAME"
      stop_named "$1" ;;
    start-server)
      require_root; [[ $# -eq 1 ]] || die "usage: start-server NAME"
      start_named "$1" ;;
    uplink)
      require_root; [[ $# -eq 2 ]] || die "usage: uplink eth0|eth1 up|down"
      uplink_cmd "$1" "$2" ;;
    -h|--help|help|"") usage ;;
    *) usage; die "unknown command '$cmd'" ;;
  esac
}

main "$@"
