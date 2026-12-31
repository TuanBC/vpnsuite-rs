#!/usr/bin/env bash
# Selftest for the ovl- lab. Requires `lab.sh up` first.
# Uses the stock openvpn 2.6 client inside ovl-client to connect to each server
# in turn, and checks what the lab website and resolvers see. Prints PASS, FAIL
# or SKIP per check; exits non-zero if any check FAILs. Checks are never
# weakened: a failing expectation is reported as FAIL.
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
source "$LAB_ROOT/lib/common.sh"
# shellcheck source=lib/topology.sh
source "$LAB_ROOT/lib/topology.sh"
# shellcheck source=lib/servers.sh
source "$LAB_ROOT/lib/servers.sh"

PASS=0
FAIL=0
SKIP=0
WEB4="http://$WEB_V4/"
WEB6="http://[$WEB_V6]/"
RE_DIRECT4='^10\.80\.1\.2$'

say() { # STATUS NAME [DETAIL]
  local detail=""
  if [[ -n ${3:-} ]]; then detail="  ($3)"; fi
  printf '%-4s  %s%s\n' "$1" "$2" "$detail"
}

# check NAME FUNCTION [ARGS...]: FUNCTION prints a detail line, returns 0 or 1.
check() {
  local name=$1 out rc=0
  shift
  out=$("$@" 2>&1) || rc=$?
  out=$(printf '%s' "$out" | tr '\n' ' ' | sed 's/ *$//')
  if (( rc == 0 )); then
    PASS=$((PASS + 1)); say PASS "$name" "$out"
  else
    FAIL=$((FAIL + 1)); say FAIL "$name" "$out"
  fi
}

skip() { # NAME REASON
  SKIP=$((SKIP + 1)); say SKIP "$1" "$2"
}

ns_fetch() { # URL: prints the body, i.e. the source IP the website saw
  timeout 15 ip netns exec "$NS_CLIENT" python3 -I "$LAB_ROOT/helpers/fetch.py" "$1" 5 2>/dev/null
}

expect_web() { # URL REGEX
  local got
  if ! got=$(ns_fetch "$1"); then
    echo "no answer from $1"
    return 1
  fi
  if [[ $got =~ $2 ]]; then
    echo "website saw $got"
    return 0
  fi
  echo "website saw '$got', expected /$2/"
  return 1
}

expect_no_web() { # URL: must NOT be reachable
  if ns_fetch "$1" >/dev/null; then
    echo "reachable, but it should not be"
    return 1
  fi
  echo "unreachable, as expected"
}

expect_dns() { # RESOLVER-OR-EMPTY WANT: A record of whoami.test
  local got
  local -a args=()
  if [[ -n $1 ]]; then args+=("@$1"); fi
  got=$(ip netns exec "$NS_CLIENT" dig +short +time=3 +tries=1 "${args[@]}" whoami.test A 2>/dev/null | head -n1) || true
  if [[ $got == "$2" ]]; then
    echo "whoami.test A -> $got"
    return 0
  fi
  echo "whoami.test A -> '${got:-no answer}', expected $2"
  return 1
}

expect_route_dev() { # DEST WANT_DEV: interface the client uses to reach DEST
  local dev
  dev=$(ip -n "$NS_CLIENT" route get "$1" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n1)
  if [[ $dev == "$2" ]]; then
    echo "$1 leaves via $dev"
    return 0
  fi
  echo "$1 leaves via '${dev:-none}', expected $2"
  return 1
}

expect_log() { # FILE PATTERN
  if grep -qF -- "$2" "$1" 2>/dev/null; then
    echo "client log has '$2'"
    return 0
  fi
  echo "client log lacks '$2'"
  return 1
}

expect_regex() { # VALUE REGEX
  if [[ $1 =~ $2 ]]; then
    echo "$1"
    return 0
  fi
  echo "'${1:-none}' does not match /$2/"
  return 1
}

auth_ok_count() { # SERVER: accepted auth attempts so far
  local n
  n=$(grep -c -- "server=$1 user=[^ ]* result=ok" "$LAB_DIR/logs/auth.log" 2>/dev/null) || n=0
  echo "$n"
}

expect_one_auth() { # SERVER BEFORE: exactly one new accepted auth since BEFORE
  local after
  after=$(auth_ok_count "$1")
  if (( after - $2 == 1 )); then
    echo "one accepted auth for this connection"
    return 0
  fi
  echo "accepted auths went $2 -> $after (expected exactly +1)"
  return 1
}

# Wrappers that change link state, run a check, and always restore the link.
check_with_uplink_down() { # DEV_TO_DOWN CHECK_FUNCTION [ARGS...]
  local dev=$1 rc=0
  shift
  uplink_cmd "$dev" down
  "$@" || rc=$?
  uplink_cmd "$dev" up
  return "$rc"
}

check_with_both_down() { # CHECK_FUNCTION [ARGS...]
  local rc=0
  uplink_cmd eth0 down
  uplink_cmd eth1 down
  "$@" || rc=$?
  uplink_cmd eth0 up
  uplink_cmd eth1 up
  return "$rc"
}

check_v6_eth0() { expect_web "$WEB6" '^fd80:1::2$'; }
check_v6_eth1() { expect_web "$WEB6" '^fd80:2::2$'; }

cleanup() {
  local n
  for n in "${SERVER_NAMES[@]}"; do
    stop_client "$n" >/dev/null 2>&1 || true
  done
  uplink_cmd eth0 up >/dev/null 2>&1 || true
  uplink_cmd eth1 up >/dev/null 2>&1 || true
}
trap cleanup EXIT

section() { printf '\n== %s ==\n' "$1"; }

# Run one tunnel case: connect, check what the website and DNS see, disconnect.
# EXTRA_CHECKS_<name> functions hold the per-server expectations.
tunnel_case() { # NAME SUBNET_REGEX
  local name=$1 subnet=$2 before
  section "tunnel: $name"
  before=$(auth_ok_count "$name")
  start_client "$name"
  if ! wait_until 30 client_connected "$name"; then
    FAIL=$((FAIL + 1))
    say FAIL "$name: tunnel comes up" "$(tail -n 2 "$LAB_DIR/logs/client-$name.log" 2>/dev/null | tr '\n' ' ')"
    stop_client "$name"
    return 0
  fi
  PASS=$((PASS + 1)); say PASS "$name: tunnel comes up"

  check "$name: one accepted username/password auth for the connection" \
    expect_one_auth "$name" "$before"
  check "$name: client tunnel address in $subnet" \
    expect_regex "$(client_tun_ip "$name")" "$subnet"
  check "$name: website sees the tunnel address (not a gateway address)" \
    expect_web "$WEB4" "$subnet"
  "tunnel_extra_$name"
  stop_client "$name"
  check "$name: after disconnect website sees 10.80.1.2 again" \
    expect_web "$WEB4" "$RE_DIRECT4"
}

tunnel_extra_full() {
  check "full: negotiated AES-256-GCM" \
    expect_log "$LAB_DIR/logs/client-full.log" "AES-256-GCM"
  check "full: DNS via tunnel resolver 10.8.0.1 answers 10.8.0.1" \
    expect_dns 10.8.0.1 10.8.0.1
  check "full: redirect-gateway def1 sends 8.8.8.8 through the tunnel" \
    expect_route_dev 8.8.8.8 ovc-full
}

tunnel_extra_legacy() {
  check "legacy: negotiated AES-128-CBC (SHA1, no tls-crypt)" \
    expect_log "$LAB_DIR/logs/client-legacy.log" "AES-128-CBC"
  check "legacy: redirect-gateway def1 sends 8.8.8.8 through the tunnel" \
    expect_route_dev 8.8.8.8 ovc-legacy
}

tunnel_extra_split() {
  check "split: pushed route 203.0.113.0/24 goes through the tunnel" \
    expect_route_dev 203.0.113.80 ovc-split
  check "split: non-pushed destination 8.8.8.8 stays on eth0" \
    expect_route_dev 8.8.8.8 eth0
}

tunnel_extra_six() {
  check "six: redirect-gateway def1 sends 8.8.8.8 through the tunnel" \
    expect_route_dev 8.8.8.8 ovc-six
  if (( LAB_IPV6 )); then
    check "six: IPv6 website sees the tunnel IPv6 address (fd08:3::/64)" \
      expect_web "$WEB6" '^fd08:3:'
  else
    skip "six: IPv6 website via tunnel (fd08:3::/64)" "no IPv6 in kernel (ipv6.disable=1)"
  fi
}

# ---------------------------------------------------------------- preconditions
section "preconditions"
for n in "${NS_ALL[@]}"; do
  if ! ns_exists "$n"; then
    say FAIL "namespace $n exists" "run: lab.sh up"
    echo "RESULT: lab is not up"
    exit 1
  fi
done
PASS=$((PASS + 1)); say PASS "lab namespaces are up"
for n in "${SERVER_NAMES[@]}"; do
  if pid_running "server-$n"; then
    PASS=$((PASS + 1)); say PASS "server $n is running"
  else
    FAIL=$((FAIL + 1)); say FAIL "server $n is running" "run: lab.sh start-server $n"
  fi
done
if (( LAB_IPV6 )); then
  PASS=$((PASS + 1)); say PASS "kernel supports IPv6"
else
  SKIP=$((SKIP + 1)); say SKIP "IPv6 checks" "kernel booted with ipv6.disable=1; IPv6 parts skipped, not faked"
fi

# ------------------------------------------------------------- direct uplinks
section "direct path, DNS and uplinks (no tunnel)"
check "eth0 path: website sees 10.80.1.2 (via gw1)" expect_web "$WEB4" "$RE_DIRECT4"
check "DNS: client default resolver (netns resolv.conf) answers 203.0.113.53" \
  expect_dns "" "$DNS_PUBLIC"
check "DNS: explicit public resolver 203.0.113.53" expect_dns "$DNS_PUBLIC" "$DNS_PUBLIC"
if (( LAB_IPV6 )); then
  check "IPv6 eth0 path: website sees fd80:1::2 (via gw1)" check_v6_eth0
  check "eth1 down: IPv6 eth0 path still in use" \
    check_with_uplink_down eth1 check_v6_eth0
else
  skip "IPv6 eth0 path: website sees fd80:1::2" "no IPv6 in kernel"
fi
check "eth1 down: eth0 path still in use (website sees 10.80.1.2)" \
  check_with_uplink_down eth1 expect_web "$WEB4" "$RE_DIRECT4"
check "eth0 down: switches to gw2, website sees 10.80.2.2" \
  check_with_uplink_down eth0 expect_web "$WEB4" '^10\.80\.2\.2$'
if (( LAB_IPV6 )); then
  check "eth0 down: IPv6 switches to gw2, website sees fd80:2::2" \
    check_with_uplink_down eth0 check_v6_eth1
else
  skip "eth0 down: IPv6 switches to fd80:2::2" "no IPv6 in kernel"
fi
check "eth0 restored: website sees 10.80.1.2 again" expect_web "$WEB4" "$RE_DIRECT4"
check "both uplinks down: website unreachable" \
  check_with_both_down expect_no_web "$WEB4"
check "both uplinks restored: website sees 10.80.1.2" expect_web "$WEB4" "$RE_DIRECT4"
if (( LAB_IPV6 )); then
  check "both uplinks restored: IPv6 fd80:1::2 back on eth0" check_v6_eth0
fi

# ------------------------------------------------------------ tunnel cases
tunnel_case full '^10\.8\.0\.[0-9]+$'
tunnel_case legacy '^10\.8\.1\.[0-9]+$'
tunnel_case split '^10\.8\.2\.[0-9]+$'
tunnel_case six '^10\.8\.3\.[0-9]+$'

# ------------------------------------------------------------------- summary
echo
echo "RESULT: $PASS passed, $FAIL failed, $SKIP skipped"
if (( FAIL > 0 )); then
  exit 1
fi
