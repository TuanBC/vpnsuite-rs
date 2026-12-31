#!/usr/bin/env bash
# shellcheck disable=SC2034  # constants are consumed by the scripts that source this file
# Shared constants and helpers for the ovl- offline VPN integration lab.
# Sourced by lab.sh and selftest.sh; never executed directly.

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_DIR="${LAB_DIR:-/run/ovpn-lab}"

NS_CLIENT=ovl-client
NS_GW1=ovl-gw1
NS_GW2=ovl-gw2
NS_INET=ovl-inet
NS_ALL=("$NS_CLIENT" "$NS_GW1" "$NS_GW2" "$NS_INET")

WEB_V4=203.0.113.80
WEB_V6=2001:db8:80::80
DNS_PUBLIC=203.0.113.53

log()  { printf '[lab] %s\n' "$*" >&2; }
warn() { printf '[lab] WARNING: %s\n' "$*" >&2; }
die()  { printf '[lab] ERROR: %s\n' "$*" >&2; exit 1; }

require_root() {
  [[ $EUID -eq 0 ]] || die "must run as root (namespaces, tun, routes)"
}

need_cmd() {
  local c
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || die "required command not found: $c"
  done
}

lab_init_dirs() {
  mkdir -p "$LAB_DIR"/{pki,conf,profiles,creds,logs,pids}
  chmod 700 "$LAB_DIR"
}

pidfile() { printf '%s/pids/%s.pid' "$LAB_DIR" "$1"; }

# A pid counts as ours only if it is alive and its command line mentions
# our LAB_DIR (guards against stale pid files and pid reuse).
proc_is_ours() {
  local pid=$1
  [[ -r /proc/$pid/cmdline ]] || return 1
  tr '\0' ' ' <"/proc/$pid/cmdline" | grep -qF -- "$LAB_DIR/"
}

pid_running() {
  local f pid
  f=$(pidfile "$1")
  [[ -s $f ]] || return 1
  pid=$(<"$f")
  [[ $pid =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null && proc_is_ours "$pid"
}

# Stop one process the lab started, using its pid file. Idempotent.
stop_proc() {
  local name=$1 f pid i
  f=$(pidfile "$name")
  if [[ -s $f ]]; then
    pid=$(<"$f")
    if [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null && proc_is_ours "$pid"; then
      kill -TERM "$pid" 2>/dev/null || true
      for ((i = 0; i < 50; i++)); do
        proc_is_ours "$pid" || break
        sleep 0.1
      done
      if proc_is_ours "$pid"; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
      log "stopped $name (pid $pid)"
    fi
  fi
  rm -f "$f"
}

# wait_until TIMEOUT_SECONDS COMMAND...
wait_until() {
  local t=$1 i
  shift
  for ((i = 0; i < t * 10; i++)); do
    if "$@"; then return 0; fi
    sleep 0.1
  done
  return 1
}

log_has() { grep -qF -- "$2" "$1" 2>/dev/null; }

# IPv6 needs kernel support. This container boots with ipv6.disable=1, in
# which case every IPv6 step is skipped and reported as SKIP, never faked.
lab_ipv6_supported() {
  [[ -d /proc/sys/net/ipv6 ]]
}

LAB_IPV6=0
if [[ ${LAB_FORCE_IPV6_OFF:-0} != 1 ]] && lab_ipv6_supported; then
  LAB_IPV6=1
fi

ns_exists() { ip netns list 2>/dev/null | awk '{print $1}' | grep -qx -- "$1"; }
