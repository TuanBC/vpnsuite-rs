#!/usr/bin/env bash
# End-to-end tests of vpn-daemon and vpnctl against real OpenVPN servers in the
# network-namespace lab. Needs root. Build first:
#   cargo build --release && cargo build --release -p ovpn-engine --example connect
#   cmake --build engine/build/engine
#
#   tests/integration.sh             every group, in parallel, each in its own lab
#   tests/integration.sh GROUP...    some of: basics package pause network crash blocked filter attacks old ipv6 wireguard signin codes pkcs12 options routing leaks
#   tests/integration.sh soak        tests/soak.sh: long, so not part of "every group"
#
# VPNSUITE_STRICT=1 (the CI): a skipped check, or a group that checked nothing, fails.
set -uo pipefail

groups=(basics package pause network crash blocked filter attacks old ipv6 wireguard signin codes pkcs12 options routing leaks)
if [[ -z "${VPNSUITE_IN_LAB:-}" ]]; then
    (($#)) && groups=("$@")
    for group in "${groups[@]}"; do
        [[ "$group" =~ ^(basics|package|pause|network|crash|blocked|filter|attacks|old|ipv6|wireguard|signin|codes|pkcs12|options|routing|leaks|soak)$ ]] ||
            { echo "unknown group: $group" >&2; exit 2; }
    done
    out="$(mktemp -d)"
    for group in "${groups[@]}"; do
        # Private mounts, processes and network: groups cannot see each other.
        # shellcheck disable=SC2016 # the inner shell expands them
        unshare --mount --pid --net --fork --mount-proc bash -c '
            set -e
            mount -t tmpfs tmpfs /run
            # A copy of /etc, because resolv.conf is often a link to a file in /run. That
            # would lead nowhere now, and tell the daemon to use a resolver that is not here.
            cp -a /etc /run/etc
            rm -rf /run/etc/resolv.conf /run/etc/netns
            echo "nameserver 127.0.0.1" >/run/etc/resolv.conf
            mount --bind /run/etc /etc
            mkdir /etc/netns /run/netns
            ip link set lo up
            VPNSUITE_IN_LAB=1 exec "$0" "$1"' "$0" "$group" >"$out/$group" 2>&1 &
        pids+=($!)
        # The soak test runs for long: show what it does as it goes.
        [[ "$group" != soak ]] || { tail -n +1 -f "$out/$group" & follow=$!; }
    done
    result=0
    for i in "${!pids[@]}"; do
        wait "${pids[$i]}" || result=1
        [[ "${groups[$i]}" == soak ]] || cat "$out/${groups[$i]}"
    done
    [[ -z "${follow:-}" ]] || { sleep 1; kill "$follow"; }
    rm -rf "$out"
    exit "$result"
fi

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${BIN_DIR:-$root/target/release}"
engine="${ENGINE:-$root/engine/build/engine/ovpn3-engine}"
lab="$root/tests/lab/lab.sh"
lab_dir="${LAB_DIR:-/run/ovpn-lab}"
work="$(mktemp -d)"
export VPNSUITE_SOCKET="$work/daemon.sock"
# The virtual machine may emulate its processor, so timing says little there.
quick=1000
[[ -n "${IN_VM:-}" ]] && quick=5000
passed=0
failed=0

client() { ip netns exec ovl-client "$@"; }
ctl() { client "$bin/vpnctl" "$@"; }
web() { client curl -s -m 2 --noproxy '*' http://203.0.113.80/; }
web6() { client curl -s -m 2 --noproxy '*' 'http://[2001:db8:80::80]/'; }
lookup() { client dig +short +time=1 +tries=1 whoami.test A 2>/dev/null | tail -1; }
state() { ctl --json status 2>/dev/null | jq -r .state; }
auths() { grep -c . "$lab_dir/logs/auth.log" 2>/dev/null || true; }
now_ms() { date +%s%3N; }

start_daemon() {
    rm -f "$VPNSUITE_SOCKET" # a killed daemon leaves it behind
    # Not through client(): $! must be the daemon, not a subshell.
    ip netns exec ovl-client "$bin/vpn-daemon" --socket "$VPNSUITE_SOCKET" --state-dir "$work/state" \
        --engine "$engine" --wireguard-helper "$bin/wg-userspace" --wireguard-driver "${WG_DRIVER:-auto}" --engine-user nobody >>"$work/daemon.log" 2>&1 &
    daemon=$!
    until_true 5 test -S "$VPNSUITE_SOCKET"
}

until_true() { # SECONDS COMMAND...
    local end=$(($(now_ms) + $1 * 1000))
    shift
    until "$@"; do
        (($(now_ms) < end)) || return 1
        sleep 0.1
    done
}
in_tunnel() { [[ "$(web)" == 10.8.0.* ]]; }
legacy_in_tunnel() { [[ "$(web)" == 10.8.1.* ]]; }
new_route() { client ip route show 192.0.2.0/24 | grep -q vpnsuite0; }
session_moved() { [[ "$(state)" == connected ]] && in_tunnel; }
wg_web() { [[ "$(web)" == 10.8.4.2 ]]; }
wg_moved() { [[ "$(state)" == connected ]] && wg_web; }
wg_received() { ip netns exec ovl-inet wg show ovs-wg transfer | awk '{print $2}'; }
is() { [[ "$("$1")" == "$2" ]]; }

check() { # NAME COMMAND...
    local name="$1"
    shift
    if "$@" >"$work/out" 2>&1; then
        passed=$((passed + 1))
        echo "PASS  $name"
    else
        failed=$((failed + 1))
        echo "FAIL  $name   [$*]"
        sed 's/^/      /' "$work/out"
    fi
}
equal() { [[ "$1" == "$2" ]] || { echo "got \"$1\", want \"$2\""; return 1; }; }
skip() { # REASON
    if [[ "${VPNSUITE_STRICT:-}" == 1 ]]; then
        failed=$((failed + 1))
        echo "FAIL  skipped, but VPNSUITE_STRICT is set: $1"
    else
        echo "SKIP  $1"
    fi
}

snapshot() {
    client ip -4 route show table all
    client ip -6 route show 2>/dev/null | sort
    client cat /etc/resolv.conf
    client ip -br link show | awk '{print $1}'
    client nft list ruleset
}
clean() { equal "$(snapshot)" "$original"; }
unprivileged() { # PROGRAM
    local pid
    pid="$(pgrep -x "$1" | head -1)" && awk '/^Uid:/ && $2 && $3 && $4 {u=1} /^CapEff:/ && $2 ~ /^0+$/ {e=1}
        /^CapPrm:/ && $2 ~ /^0+$/ {p=1} /^NoNewPrivs:/ && $2 {n=1} END {exit !(u && e && p && n)}' "/proc/$pid/status"
}
no_engine() { ! pgrep -x ovpn3-engine >/dev/null; }
# Ask for web pages for a while, as a program would while the VPN changes, and
# fail if a single one comes back over the normal network.
nothing_leaks() { # SECONDS
    local end=$(($(now_ms) + $1 * 1000)) seen=""
    while (($(now_ms) < end)); do
        seen+="$(web)"
        sleep 0.05
    done
    equal "$seen" ""
}

filtered() { client nft list table inet vpnsuite >/dev/null 2>&1; }
not() { ! "$@"; }
# A web request from a program that binds its socket to an interface, which
# takes it past every route that does not use that interface.
bound_web() { client curl -s -m 2 --noproxy '*' --interface eth0 http://203.0.113.80/; }
# Whether a program other than the VPN may send one datagram there.
may_send() { # ADDRESS PORT
    client python3 -I -c 'import socket, sys
socket.socket(type=socket.SOCK_DGRAM).sendto(b"x", (sys.argv[1], int(sys.argv[2])))' "$1" "$2" 2>/dev/null
}

connect() { echo "${2:-test}" | ctl connect "$1" -u "${3:-test}" --password-stdin >/dev/null; }

# The full tunnel again, with its private key encrypted.
encrypted_key_profile() {
    sed -n '/^<key>$/,/^<\/key>$/p' "$lab_dir/profiles/full.ovpn" | sed '1d;$d' |
        openssl pkey -aes256 -passout 'pass:secret phrase' >"$work/locked.key"
    awk -v key="$work/locked.key" '/^<key>$/ { print; while ((getline line < key) > 0) print line; skip = 1; next }
        /^<\/key>$/ { skip = 0 } !skip' "$lab_dir/profiles/full.ovpn" >"$work/locked.ovpn"
}

# A maintainer script of the package, as build-deb.sh writes it.
maintainer_script() { sed -n "/<<'$1'\$/,/^$1\$/p" "$root/packaging/linux/build-deb.sh" | sed '1d;$d'; }

# shellcheck disable=SC2317,SC2329 # called by the trap
cleanup() {
    [[ -n "${daemon:-}" ]] && kill "$daemon" 2>/dev/null
    [[ -n "${iperf:-}" ]] && kill "$iperf" 2>/dev/null
    wait "${daemon:-}" "${iperf:-}" 2>/dev/null
    "$lab" down >/dev/null 2>&1
    if ((failed)); then
        cp "$work/daemon.log" "/tmp/vpnsuite-$1.log"
        echo "daemon log: /tmp/vpnsuite-$1.log"
    fi
    rm -rf "$work"
}
# shellcheck source=tests/lab/leaks.sh
source "$root/tests/lab/leaks.sh"
trap 'cleanup "$group"' EXIT

group="$1"
"$lab" up >/dev/null 2>&1 || { echo "cannot start the lab"; exit 1; }

original="$(snapshot)"
start_daemon
for p in full legacy split six; do ctl import "$lab_dir/profiles/$p.ovpn" >/dev/null; done


test_basics() {
    check "direct before connecting" equal "$(web)" 10.80.1.2
    check "wrong password is rejected" bash -c "! echo wrong | ip netns exec ovl-client '$bin/vpnctl' connect full -u test --password-stdin 2>$work/err"
    check "  and explained" grep -q "rejected the username or password" "$work/err"
    check "  and the network is untouched" clean
    check "full tunnel connects" connect full
    check "  traffic uses the tunnel" in_tunnel
    check "  DNS uses the tunnel" equal "$(lookup)" 10.8.0.1
    check "  no leaks" ctl leak-check
    check "  data cipher is reported" equal "$(ctl --json status | jq -r .session.data_cipher)" AES-256-GCM
    check "  the engine runs without privileges" unprivileged ovpn3-engine
    check "a second connect of the same profile is refused" bash -c "! echo x | ip netns exec ovl-client '$bin/vpnctl' connect full -u test --password-stdin 2>/dev/null"
    check "  which stays up" in_tunnel
    ctl disconnect >/dev/null

    # As a script or a service does it: no terminal, everything on standard input.
    encrypted_key_profile
    check "an encrypted key is imported" ctl import "$work/locked.ovpn"
    check "  a wrong passphrase is refused" bash -c "! printf 'test\nwrong\n' | setsid -w ip netns exec ovl-client '$bin/vpnctl' connect locked -u test --password-stdin 2>/dev/null"
    check "  password and passphrase connect" bash -c "printf 'test\nsecret phrase\n' | setsid -w ip netns exec ovl-client '$bin/vpnctl' connect locked -u test --password-stdin"
    check "  traffic uses the tunnel" in_tunnel
    ctl disconnect >/dev/null
    ctl remove locked >/dev/null

    check "legacy (AES-128-CBC, TCP, like VPN Gate) connects" connect legacy vpn vpn
    check "  traffic uses the tunnel" bash -c "[[ '$(web)' == 10.8.1.* ]]"
    check "  pause" ctl pause
    check "  direct" equal "$(web)" 10.80.1.2
    ctl disconnect >/dev/null
    check "  disconnect while paused restores everything" clean
    check "split tunnel connects" connect split
    check "  pushed network uses the tunnel" bash -c "[[ '$(web)' == 10.8.2.* ]]"
    check "  other traffic stays direct" bash -c "ip netns exec ovl-client ip route get 8.8.8.8 | grep -q 'dev eth0'"
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
}

# The engine package by itself, through its example client.
test_package() {
    local pid
    sed "s/^auth-user-pass.*/auth-user-pass/" "$lab_dir/profiles/split.ovpn" >"$work/split.ovpn"
    ip netns exec ovl-client env VPN_PASSWORD=test "$bin/examples/connect" "$engine" "$work/split.ovpn" test >"$work/example" 2>&1 &
    pid=$!
    check "example client: connects" until_true 10 grep -q "^connected to" "$work/example"
    check "  asked before contacting the server" grep -q "^contacting 198.51.100.10" "$work/example"
    check "  pushed network uses the tunnel" bash -c "[[ '$(web)' == 10.8.2.* ]]"
    check "  the engine runs without privileges" unprivileged ovpn3-engine
    kill -INT "$pid"
    check "  ends by itself on Ctrl+C" until_true 5 no_engine
    check "  and leaves nothing behind" until_true 2 clean
    check "  wrong password is reported" bash -c "! ip netns exec ovl-client env VPN_PASSWORD=no '$bin/examples/connect' '$engine' '$work/split.ovpn' test >$work/example 2>&1 && grep -q 'rejected the username' $work/example"
}

test_pause() {
    connect full
    before="$(auths)"
    engine_pid="$(pgrep -x ovpn3-engine)"
    check "pause" ctl pause
    check "  traffic goes direct" equal "$(web)" 10.80.1.2
    check "  DNS goes direct" equal "$(lookup)" 203.0.113.53
    check "  leak check agrees" ctl leak-check
    sleep 10 # longer than the server's 8 s dead-peer timeout
    check "  session survives past the server's timeout" equal "$(state)" paused
    start=$(now_ms)
    check "resume" ctl resume
    took=$(($(now_ms) - start))
    check "  quickly ($took ms, limit $quick)" test "$took" -lt "$quick"
    check "  traffic uses the tunnel" in_tunnel
    check "  DNS uses the tunnel" equal "$(lookup)" 10.8.0.1
    check "timed pause" ctl pause 3s
    check "  traffic goes direct" equal "$(web)" 10.80.1.2
    start=$(now_ms)
    check "  resumes by itself" until_true 5 is state connected
    took=$(($(now_ms) - start))
    check "  on time ($took ms after the check began)" test "$took" -gt 1500 -a "$took" -lt 3600
    check "  traffic uses the tunnel" in_tunnel
    check "never asked the server to authenticate again" equal "$(auths)" "$before"
    check "same engine process throughout" equal "$(pgrep -x ovpn3-engine)" "$engine_pid"

    ip netns exec ovl-inet iperf3 -s -B 203.0.113.80 -p 5201 >/dev/null 2>&1 &
    iperf=$!
    until_true 3 ip netns exec ovl-inet bash -c "ss -ltn | grep -q :5201"
    client timeout 5 "$bin/vpnctl" --json stats >"$work/stats" &
    stats=$!
    client iperf3 -c 203.0.113.80 -t 3 -b 40M -R >/dev/null 2>&1
    wait "$stats"
    peak="$(jq -s 'map(.rx_bytes_per_sec) | sort | .[length*3/4|floor]' "$work/stats")"
    check "download rate is about 5 MB/s (measured ${peak%.*} B/s)" jq -en "$peak > 4.5e6 and $peak < 6.5e6"
    count="$(wc -l <"$work/stats")"
    check "4 samples per second ($count in 5 s)" test "$count" -ge 17 -a "$count" -le 22
    check "logs are kept" bash -c "ip netns exec ovl-client '$bin/vpnctl' logs | grep -q 'Session is ACTIVE'"
    check "logs contain no password" bash -c "! grep -iE 'password.*test|test.*password' $work/daemon.log"
}

test_network() {
    connect full
    check "disconnecting eth0" "$lab" uplink eth0 down
    check "  the session moves to eth1" until_true 20 session_moved
    check "  the server is pinned through eth1" bash -c "ip netns exec ovl-client ip route get 198.51.100.10 | grep -q 'dev eth1'"
    "$lab" uplink eth0 up >/dev/null 2>&1
    "$lab" stop-server full >/dev/null 2>&1
    check "server loss is noticed" until_true 20 is state reconnecting
    check "  and traffic is held, not leaked" equal "$(web)" ""
    check "  pausing works while reconnecting" ctl pause
    check "  and gives direct access" equal "$(web)" 10.80.1.2
    check "  resume holds traffic again" ctl resume
    check "  nothing leaks" equal "$(web)" ""
    "$lab" start-server full >/dev/null 2>&1
    check "  recovers when the server returns" until_true 30 is state connected
    check "  traffic uses the tunnel" until_true 3 in_tunnel

    # The helper may close and reopen the tunnel interface for this.
    "$lab" stop-server full >/dev/null 2>&1
    (while :; do web; echo; sleep 0.05; done) >"$work/seen" 2>/dev/null &
    watcher=$!
    LAB_EXTRA_PUSH="route 192.0.2.0 255.255.255.0" "$lab" start-server full >/dev/null 2>&1
    check "a server that comes back with other settings" until_true 30 new_route
    check "  is used" until_true 5 in_tunnel
    sleep 0.5
    kill "$watcher" 2>/dev/null
    check "  and nothing leaks meanwhile" bash -c "test -s $work/seen && ! grep -F 10.80. $work/seen"
    check "disconnect" ctl disconnect
    check "  restores routes and DNS exactly" clean

    connect full
    "$lab" uplink eth0 down >/dev/null 2>&1
    "$lab" uplink eth1 down >/dev/null 2>&1
    check "going fully offline is noticed" until_true 20 is state reconnecting
    "$lab" uplink eth0 up >/dev/null 2>&1
    check "  coming back online reconnects" until_true 30 in_tunnel
    "$lab" uplink eth1 up >/dev/null 2>&1
    ctl disconnect >/dev/null

    # The same interface and gateway, but the address that the connection was made
    # from is gone: over TCP nothing arrives any more.
    connect legacy vpn vpn
    client ip addr del 10.80.1.2/24 dev eth0
    client ip addr add 10.80.1.77/24 dev eth0
    client ip route replace default via 10.80.1.1 dev eth0 metric 100
    check "a new address in place of the old: reconnects at once" until_true 20 legacy_in_tunnel
    client ip addr flush dev eth0 scope global
    "$lab" uplink eth0 up >/dev/null 2>&1
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    (cat "$lab_dir/profiles/full.ovpn"; echo auth-nocache) >"$work/nocache.ovpn"
    ctl import "$work/nocache.ovpn" >/dev/null
    connect nocache
    "$lab" restart-server full >/dev/null 2>&1
    check "auth-nocache: a dropped session is not retried without the password" until_true 30 is state blocked
    check "  and says why" bash -c "ip netns exec ovl-client '$bin/vpnctl' status | grep -q 'Sign in again'"
    check "  and traffic stays blocked" equal "$(web)" ""
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
}

test_crash() {
    connect full
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    check "SIGKILL while connected: engine dies too" until_true 3 no_engine
    check "  journal survives" jq -e '.pins | length > 0' "$work/state/journal.json" >/dev/null
    start_daemon
    held_after_start "  after the restart"
    connect full
    ctl pause >/dev/null
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    start_daemon
    check "SIGKILL while paused: restart restores everything" clean
    connect full
    pkill -KILL -P "$daemon" -x ovpn3-engine
    check "engine crash is noticed" until_true 5 is state blocked
    check "  traffic is blocked, not leaked" equal "$(web)" ""
    check "  leak check agrees" ctl leak-check
    check "  connecting again works" connect full
    check "    through the tunnel" in_tunnel
    pkill -KILL -P "$daemon" -x ovpn3-engine
    until_true 5 is state blocked
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    check "SIGKILL while blocked: still blocked" equal "$(web)" ""
    start_daemon
    held_after_start "  after the restart"
    # Without the service: what the documentation says, and what removing does.
    connect full
    check "recovery leaves a running service alone" not client "$bin/vpn-daemon" --recover --state-dir "$work/state"
    check "  and its session" in_tunnel
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    check "after SIGKILL, DNS still names the VPN's resolver" grep -q "^nameserver 10.8.0.1" <(client cat /etc/resolv.conf)
    check "  vpn-daemon --recover works without the service" client "$bin/vpn-daemon" --recover --state-dir "$work/state"
    check "  and restores everything, DNS included" clean
    start_daemon
    check "  and the service does not block again" equal "$(state)" disconnected

    # A journal that cannot be used: garbage, or written by a newer version.
    local journal="$work/state/journal.json"
    dead_while_blocked
    echo garbage >"$journal"
    check "  --recover with a damaged journal" recover_alone
    check "    restores everything from its copy, DNS included" clean
    check "    and keeps the damaged file" equal "$(cat "$journal.damaged")" garbage
    start_daemon
    dead_while_blocked
    sed -i 's/"version": [0-9]*,/"version": 99,/' "$journal" "$journal.bak"
    check "  the journal now claims a newer version" grep -q '"version": 99,' "$journal"
    check "  --recover with a newer journal" recover_alone
    check "    restores everything, DNS included" clean
    start_daemon
    client cp /etc/resolv.conf "$work/resolv"
    dead_while_blocked
    echo garbage >"$journal"
    echo garbage >"$journal.bak"
    check "  --recover with nothing on record" recover_alone
    cp "$work/out" "$work/recovered"
    check "    says that the name servers are still the VPN's" grep -q "name servers are still the VPN's" "$work/recovered"
    check "    removes the packet filter" bash -c "! ip netns exec ovl-client nft list table inet vpnsuite"
    check "    and our routes" no_routes_of_ours
    client sh -c "cat $work/resolv >/etc/resolv.conf"
    check "    so that, with DNS put right by hand, all is as before" clean
    start_daemon
    dead_while_blocked
    echo garbage >"$journal"
    start_daemon
    check "  the service starts with a damaged journal and stays blocked" until_true 5 is state blocked
    check "    nothing leaks" equal "$(web)" ""
    check "    and says so" grep -q "journal .* is damaged" <(ctl logs)
    check "    disconnect restores everything" ctl disconnect
    check "      exactly" clean
    check "    and connects again" connect full
    ctl disconnect >/dev/null

    connect full
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    maintainer_script PRERM |
        sed "s|/usr/libexec/vpnsuite/vpn-daemon|$bin/vpn-daemon --state-dir $work/state|; s|/run/systemd/system|$work/none|" >"$work/prerm"
    check "removing the package after a crash" client sh "$work/prerm" remove
    check "  restores everything, DNS included" clean

    # Purging keeps the only copy of the original DNS settings while they are gone.
    mkdir -p "$work/lib/profiles"
    echo '{}' >"$work/lib/journal.json"
    echo '{}' >"$work/lib/journal.json.bak"
    maintainer_script POSTRM | sed "s|/var/lib/vpnsuite|$work/lib|g; s|/run/systemd/system|$work/none|" >"$work/postrm"
    if grep -q /var/lib "$work/postrm"; then echo "FAIL  the script still names the host's files"; exit 1; fi
    client cp /etc/resolv.conf "$work/resolv"
    client sh -c "echo '# Generated by vpnsuite while the VPN is active.' >/etc/resolv.conf"
    client sh "$work/postrm" purge >/dev/null
    check "purge with DNS not restored keeps the journal" test -f "$work/lib/journal.json"
    check "  and its copy" test -f "$work/lib/journal.json.bak"
    check "  and nothing else" test ! -e "$work/lib/profiles"
    client sh -c "cat $work/resolv >/etc/resolv.conf"
    client sh "$work/postrm" purge
    check "purge otherwise removes everything" test ! -e "$work/lib"
    start_daemon

    connect full
    check "a second daemon refuses to start" bash -c "ip netns exec ovl-client '$bin/vpn-daemon' --socket $work/b.sock --state-dir $work/state --engine '$engine' --engine-user nobody 2>&1 | grep -q 'already running'"
    check "  and does not disturb the session" in_tunnel
    kill -TERM "$daemon"
    wait "$daemon" 2>/dev/null
    check "SIGTERM while connected: still blocked" equal "$(web)" ""
    check "  the engine has ended" no_engine
    start_daemon
    held_after_start "  after the start"

    connect full
    crash_engine
    kill -TERM "$daemon"
    wait "$daemon" 2>/dev/null
    check "SIGTERM while blocked: still blocked" equal "$(web)" ""
    check "  --recover gets out without the service" recover_alone
    check "    exactly" clean

    start_daemon
    connect full
    ctl pause >/dev/null
    kill -TERM "$daemon"
    wait "$daemon" 2>/dev/null
    check "SIGTERM while paused restores everything" clean

    start_daemon
    connect full
    ctl pause 10m >/dev/null
    check "a timed pause is open" equal "$(web)" 10.80.1.2
    kill -TERM "$daemon"
    wait "$daemon" 2>/dev/null
    check "  stopping the service ends it in protection" equal "$(web)" ""
    start_daemon
    held_after_start "  after the start"

    connect full
    ctl pause 10m >/dev/null
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    start_daemon
    held_after_start "SIGKILL in a timed pause, after the start"

    # A reboot: only files are left. The server is known by name, and the
    # system's lookups lead nowhere, so the name servers of before are needed.
    echo "vpn.test 198.51.100.10" >"$lab_dir/records"
    sed "s/^remote [^ ]*/remote vpn.test/" "$lab_dir/profiles/full.ovpn" >"$work/named.ovpn"
    ctl import "$work/named.ovpn" >/dev/null
    check "connects to a server by name" connect named
    kill -KILL "$daemon" "$(pgrep -P "$daemon" -x ovpn3-engine)"
    wait "$daemon" 2>/dev/null
    power_off
    check "after a reboot, before the service: direct" equal "$(web)" 10.80.1.2
    start_daemon
    check "  the service blocks again" until_true 5 is state blocked
    check "  nothing leaks" equal "$(web)" ""
    check "  and names the profile" equal "$(ctl --json status | jq -r .profile_name)" named
    check "  leak check agrees" ctl leak-check
    check "  connects again from there" connect named
    check "    through the tunnel" in_tunnel
    ctl disconnect >/dev/null
    check "    and disconnect restores everything" clean
}

# Leave behind what a service leaves that dies while it holds traffic.
dead_while_blocked() {
    connect full
    crash_engine
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    check "dead while blocked: still blocked" equal "$(web)" ""
}
recover_alone() { client "$bin/vpn-daemon" --recover --state-dir "$work/state"; }
no_routes_of_ours() { [[ -z "$(client ip route show proto 157)$(client ip -6 route show proto 157 2>/dev/null)" ]]; }

# Ends the session the way a failure would, and waits until traffic is blocked.
crash_engine() {
    pkill -KILL -P "$daemon" -x ovpn3-engine
    until_true 5 is state blocked
}

# Record what a web request gets until unwatch_direct, which fails if a single
# one came over the normal network, or if nothing was recorded at all.
watch_direct() {
    : >"$work/seen"
    (while :; do
        echo "got $(web)" >>"$work/seen"
        sleep 0.02
    done) &
    watcher=$!
}
unwatch_direct() {
    until_true 5 test -s "$work/seen" # a request may hang for as long as curl waits
    kill "$watcher"
    wait "$watcher" 2>/dev/null
    grep -q got "$work/seen" && ! grep -F "got 10.80." "$work/seen"
}

# A service that starts after one that held traffic holds it too, until told.
held_after_start() { # NAME
    check "$1: blocked" until_true 5 is state blocked
    check "  nothing leaks" equal "$(web)" ""
    check "  the filter is there" filtered
    check "  no VPN process is left" no_engine
    check "  disconnect restores everything" ctl disconnect
    check "    exactly" clean
}
# What a reboot takes away: everything that is not a file.
power_off() {
    client nft delete table inet vpnsuite
    client ip route flush proto 157
    [[ -e /proc/net/if_inet6 ]] && client ip -6 route flush proto 157
    client ip link del vpnsuite0 2>/dev/null
    true
}

waiting_to_retry() { [[ "$(ctl --json status | jq -r '"\(.state) \(.detail)"')" == "connecting Waiting to try again" ]]; }

# A connect that is to be retried goes on by itself, until told to stop.
retrying() {
    "$lab" stop-server full >/dev/null 2>&1
    ctl connect full --retry -u test --password-stdin --no-wait <<<test >/dev/null
    pkill -KILL -P "$daemon" -x ovpn3-engine # the attempt fails
    check "a failed attempt is to be tried again" until_true 5 waiting_to_retry
    check "  with traffic direct meanwhile, as before it" equal "$(web)" 10.80.1.2
    "$lab" start-server full >/dev/null 2>&1
    check "  and connects when the server is there" until_true 90 is state connected
    check "  through the tunnel" in_tunnel
    ctl disconnect >/dev/null
    "$lab" stop-server full >/dev/null 2>&1
    ctl connect full --retry -u test --password-stdin --no-wait <<<test >/dev/null
    pkill -KILL -P "$daemon" -x ovpn3-engine
    until_true 5 waiting_to_retry
    check "disconnect ends the retrying" ctl disconnect
    sleep 5
    check "  for good" equal "$(state)" disconnected
    check "  leaving no engine" no_engine
    check "  and nothing changed" clean
    "$lab" start-server full >/dev/null 2>&1
}

# Another profile takes over without traffic ever going direct.
switching() {
    connect full
    watch_direct
    check "switching to another profile" connect split
    check "  its networks use the tunnel" bash -c "[[ '$(web)' == 10.8.2.* ]]"
    check "  and back" connect full
    check "    through the tunnel" in_tunnel
    check "  with nothing sent directly meanwhile" unwatch_direct
    ctl pause >/dev/null
    check "while paused, traffic is direct" equal "$(web)" 10.80.1.2
    ctl connect split -u test --password-stdin --no-wait <<<test >/dev/null
    watch_direct
    check "  switching ends the pause" until_true 20 is state connected
    check "  with nothing sent directly from the command on" unwatch_direct
    watch_direct
    check "a switch with a wrong password fails" bash -c "! echo wrong | ip netns exec ovl-client '$bin/vpnctl' connect full -u test --password-stdin 2>/dev/null"
    check "  and ends blocked" equal "$(state)" blocked
    check "  with nothing sent directly" unwatch_direct
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
}

# Only Pause and Disconnect may open direct traffic: not connecting again.
test_blocked() {
    retrying
    switching
    connect full
    check "a crashed engine blocks" crash_engine
    check "  a reconnect with a wrong password is rejected" \
        bash -c "! echo wrong | ip netns exec ovl-client '$bin/vpnctl' connect full -u test --password-stdin 2>$work/err"
    check "  and traffic stays blocked" equal "$(web)" ""
    check "  and the state is still blocked" equal "$(state)" blocked

    "$lab" stop-server full >/dev/null 2>&1
    ctl connect full -u test --password-stdin --no-wait <<<test >/dev/null
    check "while connecting again, the server not answering" equal "$(state)" connecting
    check "  nothing leaks" nothing_leaks 3
    check "  leak check agrees" ctl leak-check
    "$lab" start-server full >/dev/null 2>&1
    check "  connects when the server answers" until_true 40 is state connected
    check "  through the tunnel" in_tunnel

    crash_engine
    check "reconnect takes up the ended connection" bash -c "echo test | ip netns exec ovl-client '$bin/vpnctl' reconnect -u test --password-stdin"
    check "  through the tunnel" in_tunnel
    check "  and refuses while it is up" bash -c "! echo test | ip netns exec ovl-client '$bin/vpnctl' reconnect -u test --password-stdin 2>/dev/null"
    check "  which stays up" in_tunnel

    crash_engine
    check "another profile connects from blocked" connect split
    check "  its networks use the tunnel" bash -c "[[ '$(web)' == 10.8.2.* ]]"
    check "  disconnect restores everything" ctl disconnect
    check "    exactly" clean

    connect full
    crash_engine
    "$lab" stop-server full >/dev/null 2>&1
    ctl connect full -u test --password-stdin --no-wait <<<test >/dev/null
    check "disconnecting while connecting from blocked opens traffic" ctl disconnect
    check "  directly" equal "$(web)" 10.80.1.2
    check "  and restores everything" clean
    "$lab" start-server full >/dev/null 2>&1

    # A server known by name. The system's lookups lead nowhere while blocked.
    echo "vpn.test 198.51.100.10" >"$lab_dir/records"
    sed "s/^remote [^ ]*/remote vpn.test/" "$lab_dir/profiles/full.ovpn" >"$work/named.ovpn"
    ctl import "$work/named.ovpn" >/dev/null
    check "connects to a server by name" connect named
    crash_engine
    check "  and again from blocked" connect named
    check "    through the tunnel" in_tunnel
    ctl disconnect >/dev/null
    check "    and restores everything" clean

    # A timed pause ends in protection, whatever happens to the session meanwhile.
    connect full
    ctl pause 10m >/dev/null
    check "a session that ends during a timed pause blocks" crash_engine
    check "  nothing leaks" equal "$(web)" ""
    check "  and says why" bash -c "ip netns exec ovl-client '$bin/vpnctl' status | grep -q 'Error'"
    ctl disconnect >/dev/null
    check "  until the user disconnects" clean

    connect full
    ctl pause 3s >/dev/null
    client ip link set vpnsuite0 down
    client ip link set vpnsuite0 name vpnsuite9 # resuming cannot work now
    check "a pause that cannot resume blocks" until_true 10 is state blocked
    check "  nothing leaks" equal "$(web)" ""
    ctl disconnect >/dev/null
    check "  until the user disconnects" clean

    connect full
    ctl pause >/dev/null
    pkill -KILL -P "$daemon" -x ovpn3-engine
    check "a session that ends during an open-ended pause" until_true 5 is state disconnected
    check "  leaves traffic direct, as asked" equal "$(web)" 10.80.1.2
    check "  and restores everything" clean

    # An unattended upgrade must not open the network by restarting the service.
    mkdir "$work/stubs"
    printf '#!/bin/sh\necho "$*" >>%s\n' "$work/systemctl" >"$work/stubs/systemctl"
    for name in getent groupadd useradd usermod; do printf '#!/bin/sh\nexit 0\n' >"$work/stubs/$name"; done
    chmod +x "$work/stubs"/*
    ln -s "$bin/vpnctl" "$work/stubs/vpnctl"
    maintainer_script POSTINST | sed "s|/run/systemd/system|$work|" >"$work/postinst"
    # A version from before the packet filter has none to show: only its status tells.
    mkdir "$work/no-filter"
    printf '#!/bin/sh\nexit 1\n' >"$work/no-filter/nft"
    chmod +x "$work/no-filter/nft"
    printf '#!/bin/sh\necho "$*" >>"%s"\n' "$work/usermod" >"$work/stubs/usermod"
    check "the package lets the installing user control the VPN" install_adds "-aG vpnsuite alice" SUDO_USER=alice
    check "  not root" install_adds "" SUDO_USER=root
    check "  nobody, if no user is known" install_adds "" SUDO_USER=
    check "  and nobody on an upgrade" install_adds "" SUDO_USER=alice 0.0.1
    check "an upgrade restarts an idle service" upgrade_restarts
    check "  also one without a packet filter" upgrade_restarts "$work/no-filter:"
    connect full
    check "  not a connected one" not upgrade_restarts
    check "    nor one that has only its status to show" not upgrade_restarts "$work/no-filter:"
    crash_engine
    check "  not a blocked one" not upgrade_restarts
    check "    nor one that has only its status to show" not upgrade_restarts "$work/no-filter:"
    check "    which stays blocked" equal "$(web)" ""
    connect full
    ctl pause 10m >/dev/null
    check "  not during a timed pause" not upgrade_restarts
    ctl resume >/dev/null
    ctl pause >/dev/null
    check "  but during an open-ended one, when traffic is open anyway" upgrade_restarts
    ctl disconnect >/dev/null
}

# Whether the package's upgrade script restarts the service now. $1 goes before
# the stand-ins on the PATH.
upgrade_restarts() {
    : >"$work/systemctl"
    client env PATH="${1:-}$work/stubs:$PATH" sh "$work/postinst" configure || return 2
    grep -qx 'restart vpnsuite.service' "$work/systemctl"
}

# Whether installing the package makes this change to group memberships.
install_adds() { # USERMOD_ARGUMENTS SUDO_USER=NAME [OLD_VERSION]
    : >"$work/usermod"
    client env -u PKEXEC_UID "$2" PATH="$work/stubs:$PATH" sh "$work/postinst" configure "${3:-}" >/dev/null || return 2
    equal "$(cat "$work/usermod")" "$1"
}

# Containers, one on a bridge and one on a bare veth as Calico makes them, the
# local router's resolver, and another VPN with routes in a table of its own, as
# Tailscale has.
neighbours_up() {
    local pod
    for pod in a b; do
        ip netns add "ovl-pod$pod"
        ip -n "ovl-pod$pod" link set lo up
    done
    client ip link add cni0 type bridge
    client ip addr add 10.42.0.1/24 dev cni0
    client ip link set cni0 up
    client ip link add pod-a type veth peer name eth0 netns ovl-poda
    client ip link set pod-a master cni0 up
    ip -n ovl-poda addr add 10.42.0.2/24 dev eth0
    ip -n ovl-poda link set eth0 up
    ip -n ovl-poda route add default via 10.42.0.1
    client ip link add cali-b type veth peer name eth0 netns ovl-podb
    client ip addr add 169.254.1.1/32 dev cali-b
    client ip link set cali-b up
    client ip route add 10.43.0.2/32 dev cali-b
    ip -n ovl-podb addr add 10.43.0.2/32 dev eth0
    ip -n ovl-podb link set eth0 up
    ip -n ovl-podb route add 169.254.1.1 dev eth0
    ip -n ovl-podb route add default via 169.254.1.1 dev eth0
    client sysctl -qw net.ipv4.ip_forward=1
    ip -n ovl-gw1 route add 10.42.0.0/24 via 10.80.1.2
    ip netns exec ovl-podb python3 -I "$root/tests/lab/helpers/dns.py" --bind 10.43.0.2 --pidfile "$work/podb.pid" >/dev/null &
    resolvers=($!)
    ip netns exec ovl-gw1 python3 -I "$root/tests/lab/helpers/dns.py" --bind 10.80.1.1 --pidfile "$work/gw1.pid" >/dev/null &
    resolvers+=($!)
    until_true 5 test -s "$work/podb.pid" -a -s "$work/gw1.pid"
    client ip tuntap add ts0 mode tun
    client ip link set ts0 up
    client ip route add 100.64.0.9/32 dev ts0 table 52
    client ip route add 198.51.100.77/32 dev ts0 table 52
    client ip rule add pref 5270 lookup 52
}
neighbours_down() {
    kill "${resolvers[@]}" 2>/dev/null
    # The links first: a deleted namespace takes its end with it only later, and
    # what is compared with the next snapshot must be gone by now.
    client ip link del pod-a
    client ip link del cali-b
    ip netns del ovl-poda
    ip netns del ovl-podb
    client ip link del cni0
    client ip link del ts0
    client ip rule del pref 5270
    ip -n ovl-gw1 route del 10.42.0.0/24
    client sysctl -qw net.ipv4.ip_forward=0
}
pod_lookup() { ip netns exec ovl-poda dig +short +time=1 +tries=1 whoami.test A "@$1" 2>/dev/null | tail -1; }

# A bridge that holds a network card, with a virtual machine on it, as KVM and LXC
# set one up to put it on the local network. Docker loads br_netfilter, which shows
# the frames that the bridge only switches to the firewall's forward hook.
bridge_up() {
    ip netns add ovl-vm
    ip netns add ovl-lan
    client ip link add br0 type bridge
    client ip link add vm0 type veth peer name eth0 netns ovl-vm
    client ip link add lan0 type veth peer name eth0 netns ovl-lan
    client ip link set vm0 master br0 up
    client ip link set lan0 master br0 up
    client ip addr add 192.168.77.1/24 dev br0
    client ip link set br0 up
    # A route through a router on it makes the bridge a way out of this computer.
    client ip route add default via 192.168.77.254 dev br0 metric 900
    ip -n ovl-lan link set lo up
    ip -n ovl-lan link set eth0 up
    ip -n ovl-lan addr add 192.168.77.254/24 dev eth0
    ip -n ovl-lan addr add 198.51.100.200/32 dev lo
    ip -n ovl-vm link set lo up
    ip -n ovl-vm link set eth0 up
    ip -n ovl-vm addr add 192.168.77.2/24 dev eth0
    ip -n ovl-vm route add default via 192.168.77.254
    client sysctl -qw net.bridge.bridge-nf-call-iptables=1
    ip netns exec ovl-lan python3 -I "$root/tests/lab/helpers/dns.py" --bind 198.51.100.200 --pidfile "$work/lan.pid" >/dev/null &
    resolvers=($!)
    until_true 5 test -s "$work/lan.pid"
}
bridge_down() {
    kill "${resolvers[@]}" 2>/dev/null
    client ip link del vm0
    client ip link del lan0
    client ip link del br0
    ip netns del ovl-vm
    ip netns del ovl-lan
}
vm_lookup() { ip netns exec ovl-vm dig +short +time=1 +tries=1 whoami.test A @198.51.100.200 2>/dev/null | tail -1; }
vm_ping() { ip netns exec ovl-vm ping -c1 -W1 198.51.100.200; }

# What routes alone cannot hold, and the firewall must.
test_filter() {
    neighbours_up
    original="$(snapshot)"
    check "without the VPN a container asks the resolver in another" equal "$(pod_lookup 10.43.0.2)" 10.43.0.2
    check "  and the local router's" equal "$(pod_lookup 10.80.1.1)" 10.80.1.1
    connect full
    check "a container still asks the resolver in another" equal "$(pod_lookup 10.43.0.2)" 10.43.0.2
    check "  and so does the host" equal "$(client dig +short +time=1 +tries=1 whoami.test A @10.43.0.2)" 10.43.0.2
    check "  but not the local router's, past the tunnel" test "$(pod_lookup 10.80.1.1)" != 10.80.1.1
    check "  which the leak check does not mistake for a route past the tunnel" \
        not bash -c "ip netns exec ovl-client '$bin/vpnctl' leak-check 2>&1 | grep -E '10\.43\.0\.2|100\.64\.'"
    check "what another VPN routes stays reachable" may_send 100.64.0.9 9999
    check "  but not for name lookups" not may_send 100.64.0.9 53
    check "  nor what it routes of the public network" not may_send 198.51.100.77 9999
    crash_engine
    check "  also while blocked" may_send 100.64.0.9 9999
    check "  and between containers" equal "$(pod_lookup 10.43.0.2)" 10.43.0.2
    ctl disconnect >/dev/null
    check "  and disconnect leaves them as they were" clean
    neighbours_down

    if [[ -e /proc/sys/net/bridge/bridge-nf-call-iptables ]] || modprobe br_netfilter 2>/dev/null; then
        bridge_up
        original="$(snapshot)"
        check "without the VPN a bridged machine reaches the internet" vm_ping
        connect full
        check "a bridged machine does not go through this computer, so it still does" vm_ping
        check "  and asks the resolvers there" equal "$(vm_lookup)" 198.51.100.200
        crash_engine
        check "  also while blocked" vm_ping
        ctl disconnect >/dev/null
        check "  and disconnect leaves it as it was" clean
        bridge_down
    else
        skip "no br_netfilter: a bridged machine behind the firewall"
    fi

    # A public network on the local link, as a hostile network may claim it.
    client ip addr add 192.0.2.2/24 dev eth0
    ip -n ovl-gw1 addr add 192.0.2.1/24 dev to-client
    original="$(snapshot)"
    check "without the VPN a bound socket goes out directly" equal "$(bound_web)" 10.80.1.2

    connect full
    check "the firewall is in place" filtered
    check "  the tunnel works through it" in_tunnel
    check "  a socket bound to the network card gets nowhere" equal "$(bound_web)" ""
    client ip route add 203.0.113.80/32 via 10.80.1.1 dev eth0
    check "  nor does a more specific route that another program adds" equal "$(web)" ""
    check "  leak check finds that route" bash -c "! ip netns exec ovl-client '$bin/vpnctl' leak-check >$work/leak 2>&1"
    check "    and says which" grep -q "203.0.113.80/32 through eth0 goes past the tunnel" "$work/leak"
    check "  and so does the status" until_true 5 bash -c "ip netns exec ovl-client '$bin/vpnctl' status | grep -q 'goes past the tunnel'"
    client ip route del 203.0.113.80/32 via 10.80.1.1 dev eth0

    check "other programs cannot use the server's exception" not may_send 198.51.100.10 1194
    check "  on any port" not may_send 198.51.100.10 9999
    check "name lookups past the tunnel are refused" not may_send 10.80.1.1 53
    check "  over TLS too" not may_send 10.80.1.1 853
    check "  the local network itself stays usable" may_send 10.80.1.1 9999

    check "a public network on the link is routed into the tunnel" bash -c "ip netns exec ovl-client ip route get 192.0.2.1 | grep -q vpnsuite0"
    check "  and cannot be reached past it" not client ping -c1 -W1 -I eth0 192.0.2.1
    check "  and leak check says so" bash -c "ip netns exec ovl-client '$bin/vpnctl' leak-check 2>&1 | grep -q 'claims the public addresses 192.0.2.0/24'"

    client nft flush ruleset
    check "rules that another program flushes come back" until_true 15 filtered

    ctl pause >/dev/null
    check "pause lifts the firewall" not filtered
    check "  also for a bound socket" equal "$(bound_web)" 10.80.1.2
    ctl resume >/dev/null
    check "  and resume restores it" filtered

    crash_engine
    check "while blocked the firewall stays" filtered
    check "  a bound socket gets nowhere" equal "$(bound_web)" ""
    check "  nor does the server's address" not may_send 198.51.100.10 1194
    check "  nor a name lookup" not may_send 10.80.1.1 53
    # As if a forged name lookup had given the address of a web server.
    sed "s/^remote .*/remote 203.0.113.80 80 tcp-client/" "$lab_dir/profiles/full.ovpn" >"$work/spoofed.ovpn"
    ctl import "$work/spoofed.ovpn" >/dev/null
    ctl connect spoofed -u test --password-stdin --no-wait <<<test >/dev/null
    check "  a wrong server address is not opened to other programs" nothing_leaks 3
    check "  disconnect removes it" ctl disconnect
    check "    exactly" clean

    connect split
    check "a split tunnel leaves names and the rest alone" may_send 10.80.1.1 53
    check "  and other destinations" may_send 198.51.100.11 9999
    check "  but holds its own networks against a bound socket" equal "$(bound_web)" ""
    ctl disconnect >/dev/null

    connect full
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    check "after the service is killed the firewall remains" filtered
    check "  and nothing leaks" equal "$(bound_web)" ""
    start_daemon
    held_after_start "  after the start"

    # What the documentation says to do if it never starts again.
    connect full
    local orphan
    orphan="$(pgrep -P "$daemon" -x ovpn3-engine)"
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    [[ -n "$orphan" ]] && kill -KILL "$orphan" 2>/dev/null
    check "the rules can be removed by hand" client nft delete table inet vpnsuite
    check "  and the routes" client sh -c "ip route flush proto 157 && ip -6 route flush proto 157"
    check "  which opens the network" equal "$(web)" 10.80.1.2
    start_daemon
    held_after_start "  but the service, which was not told, blocks again"
}

# A server that somebody hostile runs: evil NAME PORT CONFIG-LINE...
evil() {
    local name="$1" port="$2" pki="$lab_dir/pki"
    shift 2
    {
        printf '%s\n' "port $port" "proto udp" "local 198.51.100.10" "dev ovs-$name" "dev-type tun" \
            "ca $pki/ca.crt" "cert $pki/server.crt" "key $pki/server.key" "dh none" "topology subnet" \
            "server 10.66.${port: -1}.0 255.255.255.0" "keepalive 2 8" "script-security 2" "username-as-common-name" \
            "auth-user-pass-verify /bin/true via-file" "management 127.0.0.1 $((port + 1000))" "verb 3"
        printf '%s\n' "$@"
    } >"$work/$name.conf"
    ip netns exec ovl-inet openvpn --config "$work/$name.conf" >"$work/$name.log" 2>&1 &
    evils+=($!)
    until_true 5 grep -q "Initialization Sequence Completed" "$work/$name.log" || tail -5 "$work/$name.log"
    sed "s/^remote .*/remote 198.51.100.10 $port/; s/^data-ciphers.*//" "$lab_dir/profiles/full.ovpn" |
        sed '/^<tls-crypt>/,/^<\/tls-crypt>/d' >"$work/$name.ovpn"
    printf '%s\n' "${PROFILE_LINES[@]}" >>"$work/$name.ovpn"
    ctl import "$work/$name.ovpn" >/dev/null
}
PROFILE_LINES=()

# Each of these once worked; see docs/PLAN.md.
test_attacks() {
    local evils=() start took i lines pad

    # Someone on the way to the server answers a reconnect with a wrong certificate.
    connect legacy vpn vpn
    "$lab" stop-server legacy >/dev/null 2>&1
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/k" -out "$work/c" -subj /CN=rogue -days 2 2>/dev/null
    sed "s|^ca .*|ca $work/c|; s|^cert .*|cert $work/c|; s|^key .*|key $work/k|; s|^log .*||; s|^writepid.*||; s|^daemon.*||" \
        "$lab_dir/conf/server-legacy.conf" >"$work/rogue.conf"
    ip netns exec ovl-inet openvpn --config "$work/rogue.conf" >"$work/rogue.log" 2>&1 &
    evils+=($!)
    check "wrong certificate on reconnect: the session ends" until_true 40 is state blocked
    check "  and nothing leaves unprotected" equal "$(web)" ""
    ctl disconnect >/dev/null
    check "  until the user disconnects" clean

    # A profile that names a private file.
    mkdir "$work/victim"
    echo "password = TOPSECRET" >"$work/netrc"
    (grep -v '^extra' "$lab_dir/profiles/full.ovpn"; echo "extra-certs $work/netrc") >"$work/victim/p.ovpn"
    check "a profile cannot collect private files" bash -c "! ip netns exec ovl-client '$bin/vpnctl' import '$work/victim/p.ovpn' 2>$work/err"
    check "  and the reason is given" grep -q "outside of the profile's folder" "$work/err"

    # A server that floods the log and forges its lines.
    pad="$(printf 'A%.0s' {1..180})"
    lines=('push "redirect-gateway def1"' 'push "setenv-safe y \"SSL Handshake: cipher: FAKE_TLS TLSv9\""')
    for ((i = 0; i < 2000; i++)); do lines+=("push \"setenv-safe k$i $pad\""); done
    evil flood 1300 "${lines[@]}"
    for i in 1 2 3; do
        connect flood
        [[ $i == 3 ]] || ctl disconnect >/dev/null
    done
    check "a flooded log can still be read" bash -c "[[ \$(ip netns exec ovl-client '$bin/vpnctl' logs | wc -l) -ge 4000 ]]"
    check "a server cannot forge the cipher" bash -c "ip netns exec ovl-client '$bin/vpnctl' --json status | jq -e '.session.control_cipher | startswith(\"TLS_\")'"
    ctl disconnect >/dev/null

    # A server that turns message authentication off, which the profile never asked for.
    PROFILE_LINES=("cipher AES-256-CBC")
    evil noauth 1304 'push "redirect-gateway def1"' "data-ciphers AES-256-CBC" "cipher AES-256-CBC" "auth none" \
        'push "auth NONE"'
    PROFILE_LINES=()
    check "a server cannot turn authentication off" bash -c \
        "! echo x | ip netns exec ovl-client '$bin/vpnctl' connect noauth -u x --password-stdin 2>'$work/err'"
    check "  with the reason" grep -q "allow-weak" "$work/err"
    check "  and nothing is changed" clean

    # A server that pushes more routes than any network has.
    lines=('push "redirect-gateway def1"')
    for ((i = 0; i < 900; i++)); do lines+=("push \"route 11.$((i / 256)).$((i % 256)).0 255.255.255.0\""); done
    evil routes 1301 "${lines[@]}"
    start=$(now_ms)
    check "900 routes" connect routes
    ctl disconnect >/dev/null
    took=$(($(now_ms) - start))
    check "  are applied and removed quickly ($took ms)" test "$took" -lt 3000
    check "  completely" clean
    for ((i = 0; i < 300; i++)); do lines+=("push \"route 12.0.$((i % 256)).$(((i >> 8) * 128)) 255.255.255.128\""); done
    evil many 1302 "${lines[@]}"
    check "too many routes are refused" bash -c "! echo x | ip netns exec ovl-client '$bin/vpnctl' connect many -u x --password-stdin 2>$work/err"
    check "  with the reason" grep -q "at most" "$work/err"
    check "  leaving nothing behind" clean

    # The same pushed by a server that restarts during a timed pause.
    evil grow 1303 'push "redirect-gateway def1"'
    echo x | ctl connect grow -u x --password-stdin >/dev/null
    ctl pause 40s >/dev/null
    kill "${evils[-1]}"
    wait "${evils[-1]}" 2>/dev/null
    for ((i = 0; i < 1200; i++)); do echo "push \"route 11.$((i / 256)).$((i % 256)).0 255.255.255.0\""; done >>"$work/grow.conf"
    ip netns exec ovl-inet openvpn --config "$work/grow.conf" >"$work/grow.log" 2>&1 &
    evils+=($!)
    check "too many routes, pushed during a timed pause" until_true 30 grep -q "PUSH_REPLY" "$work/grow.log"
    check "  the pause ends in blocked" until_true 60 is state blocked
    check "  with nothing leaking" equal "$(web)" ""
    check "  and the firewall in place" filtered
    check "  the user is told why" bash -c "ip netns exec ovl-client '$bin/vpnctl' status | grep -q 'at most'"
    ctl disconnect >/dev/null
    check "  until the user disconnects" clean

    # Stopping before the session has begun.
    ctl connect full -u test --password-stdin --no-wait <<<test >/dev/null
    start=$(now_ms)
    ctl disconnect >/dev/null
    took=$(($(now_ms) - start))
    check "disconnecting at once is quick ($took ms)" test "$took" -lt 2000

    kill "${evils[@]}" 2>/dev/null
}

# Settings from old OpenVPN 2 servers. "Connected" is not enough: data must pass.
test_old() {
    local evils=() port=1400 case name server profile
    while IFS='|' read -r name server profile; do
        port=$((port + 1))
        mapfile -t PROFILE_LINES < <(tr ';' '\n' <<<"$profile")
        mapfile -t case < <(tr ';' '\n' <<<"$server")
        evil "old$port" "$port" 'push "redirect-gateway def1"' "${case[@]}"
        check "$name" connect "old$port"
        check "  data passes" bash -c "[[ '$(web)' == 10.66.* ]]"
        ctl disconnect >/dev/null
    done <<'LIST'
AES-256-CBC with SHA-256|data-ciphers AES-256-CBC;cipher AES-256-CBC;auth SHA256|cipher AES-256-CBC;auth SHA256
TLS 1.2|tls-version-max 1.2|
comp-lzo no|comp-lzo no;push "comp-lzo no"|comp-lzo no
comp-lzo yes|allow-compression yes;comp-lzo yes;push "comp-lzo yes"|comp-lzo yes
compress lz4-v2|allow-compression yes;compress lz4-v2;push "compress lz4-v2"|compress lz4-v2
profile names Blowfish, server also offers AES||cipher BF-CBC
LIST
    # What does not work must say why.
    PROFILE_LINES=("cipher BF-CBC")
    evil old1490 1490 "providers legacy default" "data-ciphers BF-CBC" "cipher BF-CBC"
    check "only Blowfish: refused" bash -c "! echo x | ip netns exec ovl-client '$bin/vpnctl' connect old1490 -u x --password-stdin 2>$work/err"
    check "  because of the encryption, not the password" grep -q "outdated encryption" "$work/err"
    (cat "$work/old1490.ovpn"; echo "fragment 1300") >"$work/fragment.ovpn"
    check "fragment: refused at import with the reason" bash -c "ip netns exec ovl-client '$bin/vpnctl' import '$work/fragment.ovpn' 2>&1 | grep -q 'OpenVPN 3 does not support'"
    PROFILE_LINES=()

    # A server that sends no name server: lookups must not go to the local network.
    evil old1407 1407 'push "redirect-gateway def1"'
    connect old1407
    check "no name server from the VPN: the user is told" bash -c "ip netns exec ovl-client '$bin/vpnctl' status | grep -q 'no name server'"
    check "  and the local network's is refused" not may_send 10.80.1.1 53
    ctl disconnect >/dev/null
    (cat "$work/old1407.ovpn"; echo "dhcp-option DNS 203.0.113.53") >"$work/named.ovpn"
    ctl import "$work/named.ovpn" >/dev/null
    connect named
    check "  one named in the profile is used" grep -q "^nameserver 203.0.113.53" <(client cat /etc/resolv.conf)
    check "    with no warning" not bash -c "ip netns exec ovl-client '$bin/vpnctl' status | grep -q 'no name server'"
    ctl disconnect >/dev/null
    kill "${evils[@]}" 2>/dev/null
}

test_ipv6() {
    if [[ ! -e /proc/net/if_inet6 ]]; then
        skip "this kernel has no IPv6; use tests/vm.sh"
        return
    fi
    until_true 10 is web6 fd80:1::2
    original="$(snapshot)"
    check "IPv6 works directly" equal "$(web6)" fd80:1::2
    connect full
    check "IPv4-only tunnel: IPv6 is blocked, not leaked" equal "$(web6)" ""
    check "  IPv4 uses the tunnel" in_tunnel
    check "  leak check agrees" ctl leak-check
    check "  reported as blocked" equal "$(ctl --json status | jq -r .session.ipv6_mode)" blocked
    ctl pause >/dev/null
    check "  pause gives IPv6 back" equal "$(web6)" fd80:1::2
    ctl resume >/dev/null
    check "  resume blocks it again" equal "$(web6)" ""
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    connect six
    check "dual-stack tunnel: IPv6 uses the tunnel" bash -c "[[ '$(web6)' == fd08:3::* ]]"
    check "  IPv4 too" bash -c "[[ '$(web)' == 10.8.3.* ]]"
    check "  leak check agrees" ctl leak-check
    ctl pause >/dev/null
    check "  pause sends IPv6 direct" equal "$(web6)" fd80:1::2
    ctl resume >/dev/null
    check "  resume" bash -c "[[ '$(web6)' == fd08:3::* ]]"
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    start_daemon
    check "  SIGKILL and restart keep IPv4 blocked" until_true 5 is state blocked
    check "    and IPv6" equal "$(web)$(web6)" ""
    check "    disconnect restores everything" ctl disconnect
    check "      exactly" clean

    connect split
    check "split tunnel leaves IPv6 alone" equal "$(web6)" fd80:1::2
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # A local network with public addresses and a router at one of them, as most
    # IPv6 networks are, and another machine on it.
    local gateway_if
    gateway_if="$(ip -n ovl-gw1 -o -4 addr show | awk '$4=="10.80.1.1/24"{print $2}')"
    ip -n ovl-client -6 addr add 2001:db8:1::2/64 dev eth0 nodad
    ip -n ovl-gw1 -6 addr add 2001:db8:1::1/64 dev "$gateway_if" nodad
    ip -n ovl-gw1 -6 addr add 2001:db8:1::50/64 dev "$gateway_if" nodad
    ip -n ovl-client -6 route replace default via 2001:db8:1::1 dev eth0 metric 100
    ip -n ovl-inet -6 route add 2001:db8:1::/64 via 2001:db8:90:1::1
    local profile
    check "IPv6 through a router with a public address" until_true 10 is web6 2001:db8:1::2
    check "  where another machine answers" lan_ping 2001:db8:1::50
    for profile in full six split; do
        ctl options "$profile" --local-network block >/dev/null
        check "  $profile, local network blocked, connects" connect "$profile"
        check "    another machine on it does not answer" not lan_ping 2001:db8:1::50
        check "    nor to a program that picks the adapter" not lan_ping 2001:db8:1::50 -I eth0
        check "    nor does the router, to such a program" not lan_ping 2001:db8:1::1 -I eth0
        check "    nor one with a private address" not lan_ping fd80:1::1 -I eth0
        case "$profile" in
            full)
                check "    IPv6 is blocked" equal "$(web6)" ""
                check "    a route through the router can still be added" \
                    client ip -6 route add 2001:db8:80::99/128 via 2001:db8:1::1 dev eth0
                client ip -6 route del 2001:db8:80::99/128
                ;;
            six) check "    IPv6 uses the tunnel" bash -c "[[ '$(web6)' == fd08:3::* ]]" ;;
            split) check "    IPv6 through the router still works" equal "$(web6)" 2001:db8:1::2 ;;
        esac
        ctl disconnect >/dev/null
        ctl options "$profile" --reset >/dev/null
    done
    ip -n ovl-inet -6 route del 2001:db8:1::/64
    ip -n ovl-gw1 -6 addr del 2001:db8:1::1/64 dev "$gateway_if"
    ip -n ovl-gw1 -6 addr del 2001:db8:1::50/64 dev "$gateway_if"
    ip -n ovl-client -6 addr del 2001:db8:1::2/64 dev eth0
    ip -n ovl-client -6 route replace default via fd80:1::1 dev eth0 metric 100

    # IPv6 turned off everywhere and then on again for one interface.
    client sysctl -qw net.ipv6.conf.all.disable_ipv6=1
    client sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0
    "$lab" uplink eth0 up >/dev/null
    check "IPv6 on one interface only works directly" until_true 10 is web6 fd80:1::2
    connect full
    check "  and a full tunnel refuses it" equal "$(web6)" ""
    check "  with refusing routes" bash -c "ip netns exec ovl-client ip -6 route show | grep -q '^unreachable ::/1 '"
    ctl disconnect >/dev/null
    check "  until disconnected" until_true 10 is web6 fd80:1::2
}

# Use the network until the session reaches the server at ADDRESS. Fails if a
# request goes out directly, or after a minute.
wg_followed() { # ADDRESS
    local end=$(($(now_ms) + 60000)) seen
    while (($(now_ms) < end)); do
        seen="$(web)"
        [[ "$seen" != 10.80.* ]] || { echo "leaked: $seen"; return 1; }
        [[ "$seen" != 10.8.4.2 || "$(ctl --json status | jq -r .session.endpoint)" != "$1" ]] || return 0
        sleep 0.2
    done
    ctl status
    return 1
}

# Ends a WireGuard session the way a failure would.
wg_crash() {
    pkill -KILL -P "$daemon" -x wg-userspace || client ip link del vpnsuite0
    until_true 5 is state blocked
}

# The user's lists of networks kept outside the VPN, or alone inside it, with
# WireGuard. Here "listed" is 203.0.113.80 and "other" 203.0.113.81.
wg_listed() {
    local web2 web2v6="" profile
    ip -n ovl-inet addr add 203.0.113.81/32 dev lo
    ip netns exec ovl-inet python3 -I "$root/tests/lab/helpers/web.py" --bind 203.0.113.81 \
        --pidfile "$work/web2.pid" >"$work/web2.log" 2>&1 &
    web2=$!
    check "lists: two web addresses answer directly" until_true 5 from other 10.80.1.2
    check "  also for a program that picks the adapter" bound 203.0.113.81

    ctl options wg --outside 203.0.113.80/32 >/dev/null
    check "an address outside the VPN, connects" ctl connect wg
    check "  it is reached directly" equal "$(listed)" 10.80.1.2
    check "    also by a program that picks the adapter" bound 203.0.113.80
    check "  the rest uses the tunnel" equal "$(other)" 10.8.4.2
    check "    and nothing else gets out past it" not bound 203.0.113.81
    check "  DNS uses the tunnel" equal "$(lookup)" 10.8.0.1
    check "  the user is told" status_says "203.0.113.80/32 stay outside"
    check "  no leaks" ctl leak-check
    ctl pause >/dev/null
    check "  pause sends the rest direct" equal "$(other)" 10.80.1.2
    ctl resume >/dev/null
    check "  resume" until_true 5 from other 10.8.4.
    "$lab" uplink eth0 down >/dev/null 2>&1
    check "  a change of network never sends the rest direct" never_direct 5 other
    check "    and it moves along" until_true 30 from other 10.8.4.
    "$lab" uplink eth0 up >/dev/null 2>&1
    check "    also on the way back" never_direct 5 other
    until_true 30 from other 10.8.4.
    "$lab" stop-server wg >/dev/null 2>&1
    other >/dev/null
    check "  a lost server" until_true 35 is state reconnecting
    check "    holds the rest" never_direct 3 other
    check "      for the adapter too" not bound 203.0.113.81
    check "    what is listed stays reachable" equal "$(listed)" 10.80.1.2
    "$lab" start-server wg >/dev/null 2>&1
    check "    and comes back" until_true 25 from other 10.8.4.
    check "  a lost interface blocks" wg_crash
    check "    the rest" never_direct 3 other
    check "      for the adapter too" not bound 203.0.113.81
    check "    what is listed stays reachable" equal "$(listed)" 10.80.1.2
    check "    connecting again is accepted" ctl connect wrongkey --no-wait
    check "      and without an answer keeps it blocked" never_direct 3 other
    check "      and it was this attempt" equal "$(ctl --json status | jq -r .profile_name)" wrongkey
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # The VPN's name server does not leave the tunnel, however it is listed, and
    # the VPN server does not go into it.
    for profile in 10.8.0.0/24 198.51.100.10/32; do
        check "$profile can be listed outside" ctl options wg --outside "$profile"
        check "with $profile outside, connects" ctl connect wg
        check "  the list is in force" status_says "$profile stay outside"
        check "  the tunnel works" equal "$(other)" 10.8.4.2
        check "  the name server answers through it" equal "$(lookup)" 10.8.0.1
        check "  reached through the tunnel" bash -c "ip netns exec ovl-client ip route get 10.8.0.1 | grep -q vpnsuite0"
        ctl disconnect >/dev/null
        check "  disconnect restores everything" clean
    done

    ctl options wg --outside none --only 203.0.113.81/32 >/dev/null
    check "only one address through the VPN, connects" ctl connect wg
    check "  it uses the tunnel" equal "$(other)" 10.8.4.2
    check "    and cannot be reached past it" not bound 203.0.113.81
    check "  everything else is direct" equal "$(listed)" 10.80.1.2
    check "  the VPN's name server is reached through it" until_true 5 is lookup 10.8.0.1
    check "  the user is told" status_says "only 203.0.113.81/32 go through"
    check "  no leaks" ctl leak-check
    ctl pause >/dev/null
    check "  pause opens it" equal "$(other)" 10.80.1.2
    ctl resume >/dev/null
    check "  resume closes it" until_true 5 from other 10.8.4.
    ctl pause --dormant >/dev/null
    check "  a silent pause opens it" equal "$(other)" 10.80.1.2
    ctl resume >/dev/null
    check "    resume closes it" until_true 5 from other 10.8.4.
    "$lab" uplink eth0 down >/dev/null 2>&1
    check "  a change of network never sends it direct" never_direct 5 other
    check "    and it moves along" until_true 30 from other 10.8.4.
    "$lab" uplink eth0 up >/dev/null 2>&1
    check "    also on the way back" never_direct 5 other
    until_true 30 from other 10.8.4.
    "$lab" stop-server wg >/dev/null 2>&1
    other >/dev/null
    check "  a lost server holds it" until_true 35 is state reconnecting
    check "    and does not leak it" never_direct 3 other
    check "    nothing else is held" equal "$(listed)" 10.80.1.2
    "$lab" start-server wg >/dev/null 2>&1
    check "    it comes back" until_true 25 from other 10.8.4.
    check "  a lost interface" wg_crash
    check "    blocks the listed address" never_direct 3 other
    check "      for the adapter too" not bound 203.0.113.81
    check "    and nothing else" equal "$(listed)" 10.80.1.2
    check "  connecting again is accepted" ctl connect wrongkey --no-wait
    check "    and keeps it blocked" never_direct 3 other
    check "    and it was this attempt" equal "$(ctl --json status | jq -r .profile_name)" wrongkey
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # The VPN server's address in the list must not send the tunnel into itself.
    check "the server's own address can be listed" ctl options wg --only 203.0.113.81/32,198.51.100.10/32
    check "with the server's own address listed, connects" ctl connect wg
    check "  the list is in force" status_says "198.51.100.10/32"
    check "  the tunnel works" equal "$(other)" 10.8.4.2
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    if [[ -e /proc/net/if_inet6 ]]; then
        ip -n ovl-inet -6 addr add 2001:db8:80::81/128 dev lo nodad
        ip netns exec ovl-inet python3 -I "$root/tests/lab/helpers/web.py" --bind 2001:db8:80::81 \
            --pidfile "$work/web2v6.pid" >"$work/web2v6.log" 2>&1 &
        web2v6=$!
        check "IPv6 lists: works directly" until_true 10 from other6 fd80:1::2
        check "  also for a program that picks the adapter" bound '[2001:db8:80::81]'
        ctl options wg --only none --outside 2001:db8:80::80/128 >/dev/null
        check "  an address outside, connects" ctl connect wg
        check "    it is reached directly" equal "$(listed6)" fd80:1::2
        check "    the rest uses the tunnel" equal "$(other6)" fd08:4::2
        check "    and does not get past it" not bound '[2001:db8:80::81]'
        check "    no leaks" ctl leak-check
        check "    a lost interface" wg_crash
        check "      blocks the rest" never_direct 3 other6
        check "      for the adapter too" not bound '[2001:db8:80::81]'
        ctl disconnect >/dev/null
        ctl options wg --outside none --only 2001:db8:80::81/128 >/dev/null
        check "  only one address inside, connects" ctl connect wg
        check "    it uses the tunnel" equal "$(other6)" fd08:4::2
        check "    and cannot be reached past it" not bound '[2001:db8:80::81]'
        check "    other IPv6 is direct" equal "$(listed6)" fd80:1::2
        check "    and IPv4" equal "$(listed)" 10.80.1.2
        check "    no leaks" ctl leak-check
        check "    a lost interface" wg_crash
        check "      blocks it" never_direct 3 other6
        check "      for the adapter too" not bound '[2001:db8:80::81]'
        ctl disconnect >/dev/null
        check "  disconnect restores everything" clean
    else
        skip "this kernel has no IPv6: WireGuard's listed IPv6 networks are not checked"
    fi
    ctl options wg --reset >/dev/null
    kill "$web2" ${web2v6:+"$web2v6"}
    wait "$web2" ${web2v6:+"$web2v6"} 2>/dev/null
}

test_wireguard() {
    if [[ ! -e /proc/net/if_inet6 ]] && ! ip link add wgtest type wireguard 2>/dev/null; then
        skip "this kernel has neither WireGuard nor IPv6; use tests/vm.sh"
        return
    fi
    ip link del wgtest 2>/dev/null
    if [[ ! -f "$lab_dir/profiles/wg.conf" ]]; then
        echo "FAIL  the lab has no WireGuard server; install wireguard-tools"
        failed=1
        return
    fi
    local before start took ipv6=0
    if [[ -e /proc/net/if_inet6 ]]; then
        ipv6=1
        until_true 10 is web6 fd80:1::2
        original="$(snapshot)"
    else
        skip "this kernel has no IPv6: WireGuard's IPv6 is not checked"
    fi

    check "import warns about PostUp" bash -c "ip netns exec ovl-client '$bin/vpnctl' import '$lab_dir/profiles/wg.conf' 2>&1 | grep -q 'ignored: PostUp'"
    sed "s|^PublicKey = .*|PublicKey = $(wg genkey | wg pubkey)|" "$lab_dir/profiles/wg.conf" >"$work/wrongkey.conf"
    ctl import "$work/wrongkey.conf" >/dev/null 2>&1
    ctl connect wrongkey --no-wait >/dev/null
    sleep 3
    check "wrong key: never claims to be connected" equal "$(state)" connecting
    check "  and leaves traffic alone" equal "$(web)" 10.80.1.2
    ctl disconnect >/dev/null
    check "  and cleans up" clean

    sed "s|^Endpoint = .*|Endpoint = nowhere.invalid:51820|" "$lab_dir/profiles/wg.conf" >"$work/unnamed.conf"
    ctl import "$work/unnamed.conf" >/dev/null 2>&1
    ctl connect unnamed --retry --no-wait >/dev/null
    check "a server name that cannot be looked up is tried again" until_true 15 waiting_to_retry
    check "  and said" bash -c "ip netns exec ovl-client '$bin/vpnctl' status | grep -q 'cannot be found'"
    ctl disconnect >/dev/null
    check "  until disconnect" equal "$(state)" disconnected
    check "  leaving nothing" clean

    start=$(now_ms)
    check "connects" ctl connect wg
    took=$(($(now_ms) - start))
    echo "      $(ctl logs | grep -o 'Using WireGuard in.*' | tail -1), $took ms"
    check "  traffic uses the tunnel" wg_web
    check "  DNS uses the tunnel" equal "$(lookup)" 10.8.0.1
    check "  no leaks" ctl leak-check
    if pgrep -x wg-userspace >/dev/null; then
        check "  the helper runs without privileges" unprivileged wg-userspace
    fi
    check "  the hook did not run" test ! -e /tmp/ovl-hook-ran
    check "  last handshake is reported" bash -c "ip netns exec ovl-client timeout 1 '$bin/vpnctl' --json stats | tail -1 | jq -e '.last_handshake_secs < 30'"
    ((ipv6)) && check "  IPv6 uses the tunnel" equal "$(web6)" fd08:4::2

    check "pause" ctl pause
    check "  traffic goes direct" equal "$(web)" 10.80.1.2
    check "  DNS goes direct" equal "$(lookup)" 203.0.113.53
    ((ipv6)) && check "  IPv6 goes direct" equal "$(web6)" fd80:1::2
    start=$(now_ms)
    check "resume" ctl resume
    took=$(($(now_ms) - start))
    check "  quickly ($took ms, limit $quick)" test "$took" -lt "$quick"
    check "  traffic uses the tunnel" wg_web
    check "timed pause" ctl pause 2s
    check "  resumes by itself" until_true 5 wg_moved

    ip netns exec ovl-inet iperf3 -s -1 -B 203.0.113.80 >/dev/null 2>&1 &
    until_true 3 ip netns exec ovl-inet bash -c "ss -ltn | grep -q :5201"
    client timeout 8 iperf3 -c 203.0.113.80 -t 2 -R >"$work/iperf" 2>&1
    echo "      throughput: $(awk '/receiver/ {print $7, $8}' "$work/iperf" | tail -1)"

    "$lab" uplink eth0 down >/dev/null 2>&1
    check "switching networks: the session moves" until_true 15 wg_moved
    "$lab" uplink eth0 up >/dev/null 2>&1
    until_true 10 wg_moved

    "$lab" stop-server wg >/dev/null 2>&1
    web >/dev/null
    check "server loss is noticed" until_true 35 is state reconnecting
    check "  and traffic is held, not leaked" equal "$(web)" ""
    "$lab" start-server wg >/dev/null 2>&1
    check "  recovers when the server returns" until_true 25 wg_moved
    ctl disconnect >/dev/null
    check "disconnect restores everything" clean

    # With a keepalive every second, silence is easy to tell from a normal pause.
    (sed '/^\[Peer\]/a PersistentKeepalive = 1' "$lab_dir/profiles/wg.conf"; echo) >"$work/chatty.conf"
    ctl import "$work/chatty.conf" >/dev/null 2>&1
    ctl connect chatty >/dev/null
    ctl pause >/dev/null
    before="$(wg_received)"
    sleep 2.5
    check "normal pause keeps the session alive" test "$(wg_received)" -gt "$before"
    ctl resume >/dev/null
    check "silent pause" ctl pause --dormant
    sleep 0.5
    before="$(wg_received)"
    sleep 2.5
    check "  sends nothing at all" equal "$(wg_received)" "$before"
    check "  traffic goes direct" equal "$(web)" 10.80.1.2
    ctl resume >/dev/null
    check "  resume shakes hands again" until_true 5 wg_moved

    # Connecting again from Blocked, after the session ended by itself.
    check "a lost interface blocks" wg_crash
    sed "s|^Endpoint = .*|Endpoint = nowhere.invalid:51820|" "$lab_dir/profiles/wg.conf" >"$work/nowhere.conf"
    ctl import "$work/nowhere.conf" >/dev/null 2>&1
    check "  a reconnect that fails is reported" bash -c "! ip netns exec ovl-client '$bin/vpnctl' connect nowhere 2>$work/err"
    check "  and traffic stays blocked" equal "$(web)" ""
    check "  state blocked" equal "$(state)" blocked
    ctl connect wrongkey --no-wait >/dev/null
    check "  while shaking hands in vain, nothing leaks" nothing_leaks 3
    ((ipv6)) && check "  not over IPv6 either" equal "$(web6)" ""
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
    connect wg >/dev/null 2>&1
    wg_crash
    check "another profile connects from blocked" ctl connect chatty
    check "  through the tunnel" wg_web
    watch_direct
    check "switching profiles while connected" ctl connect wg
    check "  through the tunnel" wg_web
    check "  with nothing sent directly" unwatch_direct
    ctl pause --dormant >/dev/null
    check "switching from a silent pause" ctl connect chatty
    check "  through the tunnel" wg_web
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # A server known by name, that moves while the tunnel is up. Only past the
    # tunnel can its new address be learned.
    echo "vpn.test 198.51.100.10" >"$lab_dir/records"
    (sed "s|^Endpoint = .*|Endpoint = vpn.test:51820|" "$lab_dir/profiles/wg.conf"; echo) >"$work/named.conf"
    ctl import "$work/named.conf" >/dev/null 2>&1
    check "connects to a server by name" ctl connect named
    ip -n ovl-inet addr add 198.51.100.12/32 dev lo
    echo "vpn.test 198.51.100.12" >"$lab_dir/records"
    ip netns exec ovl-inet nft -f /proc/self/fd/0 <<<'table ip ovl_moved {
        chain in { type filter hook input priority 0; ip daddr 198.51.100.10 udp dport 51820 drop; }
    }'
    check "  follows it to its new address, leaking nothing" wg_followed 198.51.100.12:51820
    wg_crash
    check "  and connects by name again from blocked" ctl connect named
    check "    through the tunnel" wg_web
    ctl disconnect >/dev/null
    ip netns exec ovl-inet nft delete table ip ovl_moved
    ip -n ovl-inet addr del 198.51.100.12/32 dev lo

    # Only root can open this port; the user-space helper still has to use it.
    (sed '/^\[Interface\]/a ListenPort = 500' "$lab_dir/profiles/wg.conf"; echo) >"$work/lowport.conf"
    ctl import "$work/lowport.conf" >/dev/null 2>&1
    check "a listen port below 1024" ctl connect lowport
    check "  through the tunnel" wg_web
    check "  from that port" bash -c "ip netns exec ovl-inet wg show ovs-wg endpoints | grep -q ':500$'"
    if pgrep -x wg-userspace >/dev/null; then
        check "  the helper still runs without privileges" unprivileged wg-userspace
    fi
    ctl disconnect >/dev/null
    check "  and disconnect restores everything" clean

    # A name that only the hosts file knows, not the name servers.
    (cat /etc/hosts; echo "198.51.100.10 vpn.hosts") >/etc/netns/ovl-client/hosts
    kill "$daemon"
    wait "$daemon" 2>/dev/null
    start_daemon # it sees the file from its start on
    (sed "s|^Endpoint = .*|Endpoint = vpn.hosts:51820|" "$lab_dir/profiles/wg.conf"; echo) >"$work/hosts.conf"
    ctl import "$work/hosts.conf" >/dev/null 2>&1
    check "connects to a name from the hosts file" ctl connect hosts
    wg_crash
    check "  and again from blocked" ctl connect hosts
    check "    through the tunnel" wg_web
    ctl disconnect >/dev/null
    kill "$daemon"
    wait "$daemon" 2>/dev/null
    rm /etc/netns/ovl-client/hosts
    start_daemon

    # A name with two addresses, of which the first does not answer.
    (cat /etc/hosts; printf '%s\n' "198.51.100.9 vpn.two" "198.51.100.10 vpn.two") >/etc/netns/ovl-client/hosts
    kill "$daemon"
    wait "$daemon" 2>/dev/null
    start_daemon
    (sed "s|^Endpoint = .*|Endpoint = vpn.two:51820|" "$lab_dir/profiles/wg.conf"; echo) >"$work/two.conf"
    ctl import "$work/two.conf" >/dev/null 2>&1
    check "a server's next address is tried when one is dead" ctl connect two
    check "  through the tunnel" wg_web
    check "  at the one that answers" bash -c "
        [[ \$(ip netns exec ovl-client '$bin/vpnctl' --json status | jq -r .session.endpoint) == 198.51.100.10:51820 ]]"
    ctl disconnect >/dev/null
    check "  and disconnect restores everything" clean
    kill "$daemon"
    wait "$daemon" 2>/dev/null
    rm /etc/netns/ovl-client/hosts
    start_daemon

    wg_listed
    ctl connect chatty >/dev/null
    kill -KILL "$daemon"
    wait "$daemon" 2>/dev/null
    start_daemon
    check "SIGKILL and restart leave traffic blocked" until_true 5 is state blocked
    check "  nothing leaks" equal "$(web)" ""
    check "  and no interface" not client ip link show vpnsuite0
    check "  disconnect restores everything" ctl disconnect
    check "    exactly" clean
    check "no key in logs, status or profiles" bash -c "
        for key in \$(cat $lab_dir/wg/client.key $lab_dir/wg/psk); do
            ! { cat $work/daemon.log; for c in status profiles logs; do ip netns exec ovl-client '$bin/vpnctl' --json \$c; done; } |
                grep -qF \"\$key\" || exit 1
        done"
}

# A server that sends the address of a sign-in page and waits until it is told
# that the user has signed in there.
test_signin() {
    local evils=() page="https://sso.test/login?state=SECRETSTATE" took start pid
    cat >"$work/verify.sh" <<VERIFY
#!/bin/sh
printf '%s\n' 300 webauth "WEB_AUTH::$page" >"\$auth_pending_file"
(while [ ! -e "$work/approve" ]; do sleep 0.2; done; echo 1 >"\$auth_control_file") >/dev/null 2>&1 &
exit 2
VERIFY
    chmod +x "$work/verify.sh"
    evil sso 1310 'push "redirect-gateway def1"' "auth-user-pass-verify $work/verify.sh via-file" "hand-window 300"
    rm -f "$work/approve"
    start=$(now_ms)
    ip netns exec ovl-client "$bin/vpnctl" connect sso -u x --password-stdin >"$work/sso.out" 2>&1 <<<x &
    pid=$!
    check "browser sign-in: the address reaches the client" until_true 10 grep -qF "$page" "$work/sso.out"
    check "  and the status" equal "$(ctl --json status | jq -r .sign_in_url)" "$page"
    check "  nothing is protected yet" equal "$(web)" 10.80.1.2
    # Longer than a connection may otherwise take.
    sleep 65
    check "  it waits for the user" equal "$(state)" connecting
    touch "$work/approve"
    check "  and connects after the sign-in" until_true 20 is state connected
    check "  through the tunnel" bash -c "[[ \$(ip netns exec ovl-client curl -s -m 2 http://203.0.113.80/) == 10.66.* ]]"
    check "  the page is no longer offered" equal "$(ctl --json status | jq -r .sign_in_url)" null
    check "  the client ends well" wait "$pid"
    check "  the address is not in any log" bash -c "
        ! { cat '$work/daemon.log'; ip netns exec ovl-client '$bin/vpnctl' logs; } | grep -q SECRETSTATE"
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    page="file:///etc/passwd"
    sed -i "s|WEB_AUTH::[^\"]*|WEB_AUTH::$page|" "$work/verify.sh"
    check "an address that is not a web page is refused" bash -c "
        ! echo x | ip netns exec ovl-client '$bin/vpnctl' connect sso -u x --password-stdin 2>'$work/err'"
    check "  with the reason" grep -q "not a plain web address" "$work/err"
    check "  and nothing changed" clean
    kill "${evils[@]}" 2>/dev/null
}

# The sign-in check of a server that asks for one-time codes, each good once.
# Every submitted code is noted, so a test can tell what was sent and how often.
# $1 says how the server asks; as client-crresponse script, $2 holds the answer.
write_code_check() {
    cat >"$work/code.sh" <<CHECK
#!/bin/sh
# A code that is in the list of valid ones, and was not used before.
spend() {
    echo "\$1" >>"$work/codes"
    case "\$1" in 10????) ;; *) return 1 ;; esac
    ! grep -qx "\$1" "$work/used" 2>/dev/null && echo "\$1" >>"$work/used"
}
if [ "\$1" = answer ]; then
    if spend "\$(base64 -d <"\$2")"; then echo 1; else echo 0; fi >"\$auth_control_file"
    exit 0
fi
password="\$(sed -n 2p "\$2")"
case "\$1" in
    static)
        IFS=: read -r kind pass code <<FIELDS
\$password
FIELDS
        [ "\$kind" = SCRV1 ] && [ "\$(echo "\$pass" | base64 -d)" = test ] && spend "\$(echo "\$code" | base64 -d)"
        ;;
    concat) case "\$password" in test?*) spend "\${password#test}" ;; *) false ;; esac ;;
    dynamic)
        case "\$password" in
            test) echo "CRV1:R,E:state1:\$(printf test | base64):Enter the code" >"\$auth_failed_reason_file"; false ;;
            CRV1::state1::*) spend "\${password#CRV1::state1::}" ;;
            *) false ;;
        esac
        ;;
    text)
        [ "\$password" = test ] || exit 1
        printf '%s\n' 120 crtext "CR_TEXT:R,E:Enter the code" >"\$auth_pending_file"
        exit 2
        ;;
esac
CHECK
    chmod +x "$work/code.sh"
    : >"$work/codes"
}
# How often the server was sent this code.
sent() { grep -cx "$1" "$work/codes"; }
# Sign in with lines for the password, and then what is asked for.
sign_in() { # PROFILE LINE...
    local profile="$1"
    shift
    printf '%s\n' "$@" | client timeout 60 "$bin/vpnctl" connect "$profile" -u test --password-stdin
}
refused() { ! sign_in "$@" >/dev/null 2>"$work/err"; }
asked() { [[ "$(ctl --json status | jq -r .challenge.text)" == "Enter the code" ]]; }
via_server() { [[ "$(web)" == 10.66.* ]]; }
back_via_server() { [[ "$(state)" == connected ]] && via_server; }
# A server that ends, and comes back having forgotten its sessions.
restart_evil() { # NAME
    pkill -TERM -f "openvpn --config $work/$1.conf"
    until_true 10 not pgrep -f "openvpn --config $work/$1.conf" >/dev/null
    ip netns exec ovl-inet openvpn --config "$work/$1.conf" >"$work/$1.log" 2>&1 &
    evils+=($!)
}
no_secret_kept() { # SECRET...
    local secret command
    for command in status profiles logs; do
        ctl --json "$command" >"$work/said.$command" 2>&1 || { echo "cannot read $command"; return 1; }
    done
    grep -q . "$work/said.logs" || { echo "the logs are empty"; return 1; }
    for secret in "$@"; do
        grep -rqF -- "$secret" "$work/daemon.log" "$work"/said.* "$work/state"
        # 1: searched everything and found nothing.
        case $? in 1) ;; 0) echo "kept: $secret"; return 1 ;; *) echo "cannot search"; return 1 ;; esac
    done
}

# One-time codes: asked for by the profile (static-challenge), by the server as it
# ends the sign-in (CRV1), and by the server while it waits (CR_TEXT).
test_codes() {
    local evils=() mode port=1320
    write_code_check
    for mode in static concat dynamic text token; do
        port=$((port + 1))
        local lines=('push "redirect-gateway def1"' 'push "dhcp-option DNS 10.8.0.1"'
            "auth-user-pass-verify \"$work/code.sh ${mode/token/concat}\" via-file")
        PROFILE_LINES=()
        case "$mode" in
            static) PROFILE_LINES=('static-challenge "Enter the code" 1') ;;
            concat) PROFILE_LINES=('static-challenge "Enter the code" 1 concat') ;;
            text) lines+=("client-crresponse \"$work/code.sh answer\"" "hand-window 120") ;;
            # A session token in place of the password, which a restarted server
            # does not know any more.
            token) PROFILE_LINES=('static-challenge "Enter the code" 1 concat'); lines+=("auth-gen-token") ;;
        esac
        evil "$mode" "$port" "${lines[@]}"
    done
    PROFILE_LINES=()

    # The profile asks.
    check "static challenge: a wrong code is refused" refused static test 999999
    check "  as a wrong sign-in" grep -q "rejected the username or password" "$work/err"
    check "  leaving the network alone" clean
    check "  the right one connects" sign_in static test 100001
    check "    through the tunnel" via_server
    check "    DNS too" equal "$(lookup)" 10.8.0.1
    check "    no leaks" ctl leak-check
    ctl pause >/dev/null
    check "    pause goes direct" equal "$(web)" 10.80.1.2
    check "    resume asks for no new code" ctl resume
    check "    back in the tunnel" until_true 5 via_server
    check "    the code was sent once" equal "$(sent 100001)" 1
    # Without a session token, OpenVPN signs in again with the same code. The
    # server refuses it, and that must be the end: blocked, not open.
    watch_direct
    restart_evil static
    check "  a restarted server refuses the used code: blocked" until_true 40 is state blocked
    sleep 3
    check "    nothing was sent past the tunnel" unwatch_direct
    echo "      the used code was sent $(sent 100001) times"
    check "    the code was tried once more at most" test "$(sent 100001)" -le 2
    check "    nothing leaks" equal "$(web)" ""
    watch_direct
    check "  a wrong code from blocked" refused static test 999999
    check "    the server got it" equal "$(sent 999999)" 2
    check "    stays blocked" equal "$(state)" blocked
    check "  a new code connects from blocked" sign_in static test 100002
    check "    through the tunnel" via_server
    check "    with nothing sent directly" unwatch_direct
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
    check "a connect that is to be retried is not, with a code" bash -c "
        ! printf 'test\n999996\n' | ip netns exec ovl-client timeout 60 '$bin/vpnctl' connect static -u test --password-stdin --retry >/dev/null 2>&1"
    sleep 4
    check "  the server got the code once" equal "$(sent 999996)" 1
    check "  and nothing goes on" equal "$(state)" disconnected

    # The code as part of the password.
    check "concat: connects" sign_in concat test 100003
    check "  through the tunnel" via_server
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # With a session token, the engine must not send the used code again.
    check "a session token: connects" sign_in token test 100004
    watch_direct
    restart_evil token
    check "  a restarted server refuses the token: blocked" until_true 40 is state blocked
    sleep 3
    check "    nothing was sent past the tunnel" unwatch_direct
    check "    and the used code was not sent again" equal "$(sent 100004)" 1
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # The server asks, and ends the sign-in over it.
    check "dynamic challenge: connects with the answer" sign_in dynamic test 100005
    check "  the question was shown" bash -c "ip netns exec ovl-client '$bin/vpnctl' logs | grep -q 'asks for more'"
    check "  through the tunnel" via_server
    check "  no leaks" ctl leak-check
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
    check "  a wrong answer is refused" refused dynamic test 999998
    check "    by the server" equal "$(sent 999998)" 1
    check "    leaving the network alone" clean
    ctl connect dynamic -u test --password-stdin --no-wait <<<test >/dev/null
    check "  without an answer the question stays" until_true 15 asked
    check "    nothing is protected yet" equal "$(web)" 10.80.1.2
    check "    and nothing changed" until_true 5 clean
    ctl disconnect >/dev/null
    connect full
    watch_direct
    ctl connect dynamic -u test --password-stdin --no-wait <<<test >/dev/null
    check "  asked while switching from a connected VPN" until_true 20 asked
    check "    traffic is held while the user is asked" equal "$(web)" ""
    check "    state blocked" until_true 5 is state blocked
    check "    the answer connects" sign_in dynamic test 100006
    check "    through the tunnel" via_server
    check "    with nothing sent directly" unwatch_direct
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # The server asks while it waits.
    ctl connect text -u test --password-stdin --no-wait <<<test >/dev/null
    check "question during sign-in: shown" until_true 15 asked
    check "  nothing is protected yet" equal "$(web)" 10.80.1.2
    check "  vpnctl respond answers it" bash -c "echo 100007 | ip netns exec ovl-client '$bin/vpnctl' respond --password-stdin"
    check "  and connects" until_true 20 back_via_server
    check "  no leaks" ctl leak-check
    check "  the question is gone" equal "$(ctl --json status | jq -r .challenge)" null
    check "  respond is refused without one" bash -c "! echo 1 | ip netns exec ovl-client '$bin/vpnctl' respond --password-stdin 2>/dev/null"
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
    check "  a wrong answer is refused" refused text test 999997
    check "    by the server" equal "$(sent 999997)" 1
    check "    leaving the network alone" clean
    connect full
    crash_engine
    watch_direct
    ctl connect text -u test --password-stdin --no-wait <<<test >/dev/null
    check "asked from blocked: shown" until_true 15 asked
    check "  traffic stays blocked" equal "$(web)" ""
    check "  the answer connects" bash -c "echo 100008 | ip netns exec ovl-client '$bin/vpnctl' respond --password-stdin"
    check "  through the tunnel" until_true 20 back_via_server
    check "  with nothing sent directly" unwatch_direct
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # Codes of six digits, long enough not to appear by chance.
    check "no code in logs, status or files" no_secret_kept 100001 100002 100003 100004 100005 100006 100007 100008 \
        999996 999997 999998 999999
    pkill -TERM -f "openvpn --config $work/"
}

# Profiles whose certificate and key come in a PKCS#12 bundle.
bundle() { # NAME PASSPHRASE [openssl pkcs12 arguments]
    local name="$1" pass="$2"
    shift 2
    openssl pkcs12 -export -out "$work/$name.p12" -passout "pass:$pass" "$@"
}
# The full tunnel with a bundle in place of cert and key, and of ca unless kept.
bundle_profile() { # NAME KEEP_CA [BUNDLE]
    {
        if [[ $2 == keep-ca ]]; then
            sed '/^<cert>$/,/^<\/cert>$/d; /^<key>$/,/^<\/key>$/d' "$lab_dir/profiles/full.ovpn"
        else
            sed '/^<ca>$/,/^<\/ca>$/d; /^<cert>$/,/^<\/cert>$/d; /^<key>$/,/^<\/key>$/d' "$lab_dir/profiles/full.ovpn"
        fi
        echo "pkcs12 ${3:-$1}.p12"
    } >"$work/$1.ovpn"
    ctl import "$work/$1.ovpn" >/dev/null
}
wrong_bundle_passphrase() { grep -q "passphrase of the PKCS#12 bundle is wrong" "$work/err"; }

test_pkcs12() {
    local pki="$lab_dir/pki" pass="bundle passphrase 7b1f" name
    local parts=(-inkey "$pki/client.key" -in "$pki/client.crt" -certfile "$pki/ca.crt")
    bundle modern "$pass" "${parts[@]}"
    bundle rc2 "$pass" "${parts[@]}" -legacy
    bundle empty "" "${parts[@]}"
    for name in modern rc2 empty; do bundle_profile "$name" no-ca; done

    check "the passphrase is asked for" equal "$(ctl --json profiles | jq -r '.[] | select(.name == "modern").needs_key_passphrase')" true
    check "a wrong passphrase is refused" refused modern test wrong-passphrase
    check "  and said" wrong_bundle_passphrase
    check "  leaving the network alone" clean
    check "  also when it is to be retried" bash -c "
        ! printf 'test\nwrong\n' | ip netns exec ovl-client timeout 60 '$bin/vpnctl' connect modern -u test --password-stdin --retry >/dev/null 2>'$work/err'"
    check "    for the passphrase" wrong_bundle_passphrase
    sleep 3
    check "    which it is not" equal "$(state)" disconnected
    for name in modern rc2 empty; do
        local phrase="$pass"
        [[ $name != empty ]] || phrase=""
        check "$name bundle, with its CA: connects" sign_in "$name" test "$phrase"
        check "  through the tunnel" in_tunnel
        check "  DNS too" equal "$(lookup)" 10.8.0.1
        check "  no leaks" ctl leak-check
        check "  the engine runs without privileges" unprivileged ovpn3-engine
        ctl disconnect >/dev/null
        check "  disconnect restores everything" clean
    done

    # The bundle is read again for nothing: a new session is not needed.
    sign_in modern test "$pass" >/dev/null 2>&1
    ctl pause >/dev/null
    check "pause goes direct" equal "$(web)" 10.80.1.2
    check "  resume needs no passphrase" ctl resume
    check "  back in the tunnel" until_true 5 in_tunnel
    watch_direct
    "$lab" restart-server full >/dev/null 2>&1
    check "a restarted server is signed in to again" until_true 40 session_moved
    check "  with nothing sent directly" unwatch_direct
    pkill -KILL -P "$daemon" -x ovpn3-engine
    until_true 5 is state blocked
    watch_direct
    check "a wrong passphrase from blocked" refused modern test wrong-passphrase
    check "  and said" wrong_bundle_passphrase
    check "  stays blocked" equal "$(state)" blocked
    check "  the right one connects" sign_in modern test "$pass"
    check "  through the tunnel" in_tunnel
    check "  with nothing sent directly" unwatch_direct
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # A certificate from an authority in between, which the server does not
    # know: only the bundle can show it.
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$work/mid.key" \
        -out "$work/mid.csr" -subj /CN=ovl-lab-between 2>/dev/null
    openssl x509 -req -in "$work/mid.csr" -CA "$pki/ca.crt" -CAkey "$pki/ca.key" -set_serial 11 -days 2 \
        -extfile <(printf '%s\n' "basicConstraints=critical,CA:TRUE" "keyUsage=critical,keyCertSign") -out "$work/mid.crt" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$work/leaf.key" \
        -out "$work/leaf.csr" -subj /CN=ovl-lab-client 2>/dev/null
    openssl x509 -req -in "$work/leaf.csr" -CA "$work/mid.crt" -CAkey "$work/mid.key" -set_serial 12 -days 2 \
        -extfile <(echo "extendedKeyUsage=clientAuth") -out "$work/leaf.crt" 2>/dev/null
    bundle chain "$pass" -inkey "$work/leaf.key" -in "$work/leaf.crt" -certfile "$work/mid.crt"
    bundle alone "$pass" -inkey "$work/leaf.key" -in "$work/leaf.crt"
    bundle_profile chain keep-ca
    bundle_profile alone keep-ca
    check "without the authority in between, the server refuses" refused alone test "$pass"
    check "  the certificate" grep -q "VERIFY ERROR.*CN=ovl-lab-client" "$lab_dir/logs/server-full.log"
    ctl disconnect >/dev/null
    check "  leaving nothing" clean
    check "with it in the bundle, beside the profile's CA: connects" sign_in chain test "$pass"
    check "  through the tunnel" in_tunnel
    ctl disconnect >/dev/null
    # The same, where the profile has certificates of its own to send along.
    (cat "$work/chain.ovpn"; echo "<extra-certs>"; cat "$pki/ca.crt"; echo "</extra-certs>") >"$work/both.ovpn"
    ctl import "$work/both.ovpn" >/dev/null
    check "  also where the profile has extra-certs" sign_in both test "$pass"
    check "    through the tunnel" in_tunnel
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    openssl rand -out "$work/damaged.p12" 600
    printf '\x30\x82\x02\x54' | dd of="$work/damaged.p12" conv=notrunc status=none
    bundle_profile damaged no-ca
    check "a damaged bundle is refused" refused damaged test "$pass"
    check "  with the reason" grep -q "PKCS#12 bundle cannot be read" "$work/err"
    check "  leaving the network alone" clean
    check "no passphrase or key in logs, status or files" no_secret_kept "$pass" wrong-passphrase "BEGIN PRIVATE KEY-----
$(sed -n 2p "$work/leaf.key")"
}

lan_ping() { client ping -c1 -W1 "$@" >/dev/null 2>&1; } # ADDRESS [ping options]
# A DHCP client's request, unicast to the router as for a renewal.
dhcp_passes() {
    client python3 -I -c 'import socket
s = socket.socket(type=socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"eth0")
s.bind(("", 68))
s.sendto(b"x", ("10.80.1.1", 67))'
}

# What the user sets for a profile, and an HTTP proxy.
test_options() {
    local proxy
    ip -n ovl-inet addr add 198.51.100.13/32 dev lo
    ip netns exec ovl-inet python3 -I "$root/tests/lab/helpers/proxy.py" 198.51.100.13 3128 >"$work/proxy.log" 2>&1 &
    proxy=$!
    until_true 3 ip netns exec ovl-inet bash -c "ss -ltn | grep -q :3128"

    check "settings: name server, MTU, protocol and TLS" ctl options split --dns 10.8.2.1 --mtu 1300 --tls13
    check "  are shown" bash -c "ip netns exec ovl-client '$bin/vpnctl' options split | grep -q 10.8.2.1"
    check "  connects with them" connect split
    check "  the MTU is set" bash -c "ip -n ovl-client link show vpnsuite0 | grep -q 'mtu 1300'"
    check "  the name server is in use" equal "$(ctl --json status | jq -r '.session.dns[]')" 10.8.2.1
    check "  and the user is told that it gets all lookups" bash -c "ip netns exec ovl-client '$bin/vpnctl' status | grep -q 'all name lookups'"
    check "  and reached through the tunnel" bash -c "ip netns exec ovl-client ip route get 10.8.2.1 | grep -q vpnsuite0"
    check "  TLS 1.3 is used" bash -c "ip netns exec ovl-client '$bin/vpnctl' --json status | jq -e '.session.control_cipher | contains(\"TLSv1.3\")'"
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
    check "  and can be removed" bash -c "ip netns exec ovl-client '$bin/vpnctl' options split --reset &&
        ip netns exec ovl-client '$bin/vpnctl' options split | grep -q 'No settings'"
    check "a protocol the server does not offer fails" bash -c "
        ip netns exec ovl-client '$bin/vpnctl' options full --proto tcp &&
        ! echo test | ip netns exec ovl-client timeout 90 '$bin/vpnctl' connect full -u test --password-stdin"
    ctl disconnect >/dev/null 2>&1
    ctl options full --reset >/dev/null

    (cat "$lab_dir/profiles/full.ovpn"; echo "tls-cert-profile insecure") >"$work/weak.ovpn"
    check "a profile that turns a protection off is imported with a warning" bash -c \
        "ip netns exec ovl-client '$bin/vpnctl' import '$work/weak.ovpn' 2>&1 | grep -q allow-weak"
    check "  it does not connect" bash -c \
        "! echo test | ip netns exec ovl-client '$bin/vpnctl' connect weak -u test --password-stdin 2>'$work/err' &&
        grep -q allow-weak '$work/err'"
    check "  and the network is untouched" clean
    check "  allowed, it connects" bash -c "ip netns exec ovl-client '$bin/vpnctl' options weak --security allow-weak &&
        echo test | ip netns exec ovl-client '$bin/vpnctl' connect weak -u test --password-stdin"
    ctl disconnect >/dev/null
    check "  strict connects too, without the weak setting" bash -c "
        ip netns exec ovl-client '$bin/vpnctl' options weak --security strict &&
        echo test | ip netns exec ovl-client '$bin/vpnctl' connect weak -u test --password-stdin"
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
    ctl remove weak >/dev/null

    check "a proxy needs TCP" bash -c "! ip netns exec ovl-client '$bin/vpnctl' options full --proxy 198.51.100.13:3128"
    check "through an HTTP proxy" ctl options legacy --proxy 198.51.100.13:3128
    check "  connects" connect legacy vpn vpn
    check "  by way of the proxy" grep -q "CONNECT 198.51.100.11:443" "$work/proxy.log"
    check "  the server is shown, not the proxy" equal "$(ctl --json status | jq -r '.session.endpoint')" 198.51.100.11:443
    check "  traffic uses the tunnel" bash -c "[[ \$(ip netns exec ovl-client curl -s -m 2 http://203.0.113.80/) == 10.8.1.* ]]"
    check "  no leaks" ctl leak-check
    check "  others cannot use the way to the proxy" bash -c "
        ! ip netns exec ovl-client curl -s -m 2 --noproxy '*' --interface eth0 http://198.51.100.13:3128/"
    check "  pause" ctl pause
    check "  resume" ctl resume
    check "  still connected" until_true 10 is state connected
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # A proxy that asks for a name and password, given by the client.
    local guarded
    ip netns exec ovl-inet python3 -I "$root/tests/lab/helpers/proxy.py" 198.51.100.13 3129 puser:s3cret-pr0xy >"$work/guarded.log" 2>&1 &
    guarded=$!
    ctl options legacy --proxy 198.51.100.13:3129 >/dev/null
    check "a proxy that asks for a sign-in refuses one without" \
        bash -c "! echo vpn | ip netns exec ovl-client '$bin/vpnctl' connect legacy -u vpn --password-stdin 2>$work/err"
    ctl disconnect >/dev/null 2>&1
    check "  the user says that it asks" ctl options legacy --proxy 198.51.100.13:3129 --proxy-sign-in
    check "    so a name for it is needed" \
        bash -c "! echo vpn | ip netns exec ovl-client '$bin/vpnctl' connect legacy -u vpn --password-stdin 2>$work/err"
    check "    and a wrong password is said to be the proxy's" bash -c "
        ! printf 'vpn\nwrong\n' | ip netns exec ovl-client '$bin/vpnctl' connect legacy -u vpn --proxy-username puser --password-stdin 2>$work/err &&
        grep -q 'proxy rejected' $work/err"
    ctl disconnect >/dev/null 2>&1
    check "  with the right one it connects" bash -c "
        printf 'vpn\ns3cret-pr0xy\n' | ip netns exec ovl-client '$bin/vpnctl' connect legacy -u vpn --proxy-username puser --password-stdin"
    check "    traffic uses the tunnel" bash -c "[[ \$(ip netns exec ovl-client curl -s -m 2 http://203.0.113.80/) == 10.8.1.* ]]"
    check "    by way of that proxy" grep -q "CONNECT 198.51.100.11:443" "$work/guarded.log"
    ctl logs >"$work/proxy-client.log" 2>&1
    check "    the log shows the request to the proxy" grep -q "Proxy-Authorization: (left out)" "$work/proxy-client.log"
    check "    but no password, plain or encoded" bash -c "
        ! grep -qr -e s3cret-pr0xy -e \"\$(printf puser:s3cret-pr0xy | base64)\" '$work/daemon.log' '$work/proxy-client.log' '$work/state'"
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
    ctl options legacy --reset >/dev/null
    # The same, where the profile itself says so.
    (cat "$lab_dir/profiles/legacy.ovpn"; echo "http-proxy 198.51.100.13 3129 auto") >"$work/guarded.ovpn"
    ctl import "$work/guarded.ovpn" >/dev/null
    check "a profile that says its proxy asks" bash -c "
        printf 'vpn\ns3cret-pr0xy\n' | ip netns exec ovl-client '$bin/vpnctl' connect guarded -u vpn --proxy-username puser --password-stdin"
    ctl disconnect >/dev/null
    ctl remove guarded >/dev/null
    # With a certificate only (autologin), the proxy's is the one sign-in. No
    # lab server takes such a client, so the proxy's log is what tells.
    (grep -v '^auth-user-pass' "$work/guarded.ovpn") >"$work/certonly.ovpn"
    ctl import "$work/certonly.ovpn" >/dev/null
    : >"$work/guarded.log"
    printf 's3cret-pr0xy\n' | ip netns exec ovl-client timeout 30 "$bin/vpnctl" connect certonly \
        --proxy-username puser --password-stdin >/dev/null 2>&1
    check "  also where the proxy's is the only sign-in" grep -q "CONNECT 198.51.100.11:443" "$work/guarded.log"
    ctl disconnect >/dev/null 2>&1
    ctl remove certonly >/dev/null
    kill "$guarded"
    wait "$guarded" 2>/dev/null

    # The local network: 10.80.1.50 is another machine on it, like a printer.
    ip -n ovl-gw1 addr add 10.80.1.50/24 dev "$(ip -n ovl-gw1 -o -4 addr show | awk '$4=="10.80.1.1/24"{print $2}')"
    original="$(snapshot)"
    check "by default the local network stays reachable" connect full
    check "  another machine on it answers" lan_ping 10.80.1.50
    ctl disconnect >/dev/null
    check "the local network can be blocked" ctl options full --local-network block
    check "  is shown" bash -c "ip netns exec ovl-client '$bin/vpnctl' options full | grep -q 'Local net *blocked'"
    check "  connects" connect full
    check "  traffic uses the tunnel" in_tunnel
    check "  another machine on it does not answer" not lan_ping 10.80.1.50
    check "  nor to a program that picks the adapter" not lan_ping 10.80.1.50 -I eth0
    check "  nor does the router itself" not lan_ping 10.80.1.1
    check "  and there is no route to it" bash -c "! ip netns exec ovl-client ip route get 10.80.1.50"
    check "  a DHCP request still gets out" dhcp_passes
    check "  no leaks" ctl leak-check
    check "  pause opens it" ctl pause
    check "    so the machine answers" lan_ping 10.80.1.50
    check "  resume closes it" ctl resume
    check "    again" not lan_ping 10.80.1.50
    pkill -KILL -P "$daemon" -x ovpn3-engine
    check "  a crashed engine keeps it closed" until_true 5 is state blocked
    check "    for the adapter too" not lan_ping 10.80.1.50 -I eth0
    check "    and still lets DHCP out" dhcp_passes
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean
    # An exception wider than the local network must not open it in the filter,
    # which is what holds a program that picks the adapter.
    (cat "$lab_dir/profiles/full.ovpn"; echo "route 10.80.0.0 255.255.0.0 net_gateway") >"$work/wider.ovpn"
    ctl import "$work/wider.ovpn" >/dev/null
    ctl options wider --local-network block >/dev/null
    check "  a wider exception of the VPN connects" connect wider
    check "    and does not open it" not lan_ping 10.80.1.50
    check "    not for the adapter either" not lan_ping 10.80.1.50 -I eth0
    ctl disconnect >/dev/null
    ctl remove wider >/dev/null

    # More networks on the link than get routes of their own. A split tunnel,
    # where nothing else holds them.
    local i
    for i in $(seq 1 40); do
        ip -n ovl-client addr add "172.20.$i.2/24" dev eth0
        ip -n ovl-gw1 addr add "172.20.$i.50/24" dev "$(ip -n ovl-gw1 -o -4 addr show | awk '$4=="10.80.1.1/24"{print $2}')"
    done
    ctl options split --local-network block >/dev/null
    check "with 40 more local networks, connects" connect split
    check "  the first is refused" not lan_ping 172.20.1.50
    check "  and the last" not lan_ping 172.20.40.50
    check "    for the adapter too" not lan_ping 172.20.40.50 -I eth0
    ctl disconnect >/dev/null
    ctl options split --reset >/dev/null
    for i in $(seq 1 40); do ip -n ovl-client addr del "172.20.$i.2/24" dev eth0; done

    # The VPN's subnet is also a network on the link.
    ip -n ovl-client addr add 10.8.0.50/24 dev eth0
    check "with the VPN's subnet on the local link too, connects" connect full
    check "  its name server answers" equal "$(lookup)" 10.8.0.1
    ctl disconnect >/dev/null
    ip -n ovl-client addr del 10.8.0.50/24 dev eth0

    # The same with the local network allowed. This system has no
    # systemd-resolved, so nothing sends the lookups into the tunnel by itself.
    ctl options full --reset >/dev/null
    ip -n ovl-client addr add 10.8.0.50/24 dev eth0
    check "local network allowed, the VPN's subnet on the local link too" connect full
    check "  its name server answers" until_true 5 is lookup 10.8.0.1
    check "  and is reached through the tunnel" bash -c "ip netns exec ovl-client ip route get 10.8.0.1 | grep -q vpnsuite0"
    ctl disconnect >/dev/null
    check "  disconnect restores the routes" bash -c "! ip -n ovl-client route show proto 157 | grep -q ."
    ip -n ovl-client addr del 10.8.0.50/24 dev eth0

    # The VPN's name server has the router's address, then another local one.
    local server names access
    for server in 10.80.1.1 10.80.1.53; do
    for access in block allow; do
        ip -n ovl-inet addr add "$server/32" dev lo
        ip netns exec ovl-inet python3 -I "$root/tests/lab/helpers/dns.py" --bind "$server" \
            --pidfile "$work/names.pid" >"$work/names.log" 2>&1 &
        names=$!
        (cat "$lab_dir/profiles/full.ovpn"; echo 'pull-filter ignore "dhcp-option DNS"'
            echo "dhcp-option DNS $server") >"$work/lanns.ovpn"
        ctl import "$work/lanns.ovpn" >/dev/null
        ctl options lanns --local-network "$access" >/dev/null
        check "a name server of the VPN at $server, in the local network ($access), connects" connect lanns
        check "  and answers through the tunnel" until_true 5 is lookup "$server"
        if [[ $access == block ]]; then
            check "  the rest of the local network stays closed" not lan_ping 10.80.1.50
        else
            check "  the rest of the local network stays reachable" lan_ping 10.80.1.50
        fi
        "$lab" uplink eth0 down >/dev/null 2>&1
        check "  after a change of network, connected again" until_true 30 session_moved
        "$lab" uplink eth0 up >/dev/null 2>&1
        check "  and back" until_true 30 session_moved
        check "    with the name server" until_true 5 is lookup "$server"
        ctl disconnect >/dev/null
        ctl remove lanns >/dev/null
        kill "$names"
        wait "$names" 2>/dev/null
        ip -n ovl-inet addr del "$server/32" dev lo
    done
    done
    ctl options full --local-network block >/dev/null
    check "  which can be undone" bash -c "ip netns exec ovl-client '$bin/vpnctl' options full --local-network allow &&
        ip netns exec ovl-client '$bin/vpnctl' options full | grep -q 'No settings'"

    # Another file in a profile's place: the same id and settings.
    local id
    id="$(ctl --json profiles | jq -r '.[] | select(.name == "full").id')"
    check "a profile's file can be replaced" ctl replace full "$lab_dir/profiles/split.ovpn"
    check "  it is still the same profile" equal "$(ctl --json profiles | jq -r '.[] | select(.name == "full").id')" "$id"
    check "  that connects with the new file" connect full
    check "    as a split tunnel" bash -c "[[ '$(web)' == 10.8.2.* ]]"
    check "  not while it is in use" not ctl replace full "$lab_dir/profiles/full.ovpn"
    ctl disconnect >/dev/null
    check "  and back" ctl replace full "$lab_dir/profiles/full.ovpn"

    # The same from the profile itself, by name.
    echo "proxy.test 198.51.100.13" >"$lab_dir/records"
    (cat "$lab_dir/profiles/legacy.ovpn"; echo "http-proxy proxy.test 3128") >"$work/proxied.ovpn"
    check "a profile's own http-proxy" ctl import "$work/proxied.ovpn"
    check "  connects through it, by its name" connect proxied vpn vpn
    check "    with traffic in the tunnel" bash -c "[[ \$(ip netns exec ovl-client curl -s -m 2 http://203.0.113.80/) == 10.8.1.* ]]"
    ctl disconnect >/dev/null
    kill "$proxy"
    wait "$proxy" 2>/dev/null
    check "  without the proxy, it does not connect" bash -c "
        ! echo vpn | ip netns exec ovl-client timeout 90 '$bin/vpnctl' connect proxied -u vpn --password-stdin"
    check "  and nothing is left" clean
}

# The two web addresses of the routing tests, as this computer reaches them.
listed() { client curl -s -m 2 --noproxy '*' http://203.0.113.80/; }
other() { client curl -s -m 2 --noproxy '*' http://203.0.113.81/; }
listed6() { client curl -s -m 2 --noproxy '*' 'http://[2001:db8:80::80]/'; }
other6() { client curl -s -m 2 --noproxy '*' 'http://[2001:db8:80::81]/'; }
# Whether a program that binds to the network card gets an answer from there.
bound() { client curl -s -m 2 --noproxy '*' --interface eth0 "http://$1/" >/dev/null; }
from() { [[ "$("$1")" == $2* ]]; } # COMMAND PREFIX_OF_ITS_OUTPUT
# Ask for a while, and fail if an answer ever comes over a normal connection.
never_direct() { # SECONDS COMMAND
    local end=$(($(now_ms) + $1 * 1000)) seen
    while (($(now_ms) < end)); do
        seen="$("$2")"
        case "$seen" in 10.80.* | fd80:*) echo "answered from $seen"; return 1 ;; esac
        sleep 0.05
    done
}
status_says() { ctl status | grep -q "$1"; }

# Networks that the user keeps outside the VPN, or alone inside it.
test_routing() {
    local web2 web2v6="" ipv6=0 reset=(full split six)
    [[ -e /proc/net/if_inet6 ]] && ipv6=1
    ip -n ovl-inet addr add 203.0.113.81/32 dev lo
    ip netns exec ovl-inet python3 -I "$root/tests/lab/helpers/web.py" --bind 203.0.113.81 \
        --pidfile "$work/web2.pid" >"$work/web2.log" 2>&1 &
    web2=$!
    check "two web addresses answer directly" until_true 5 from other 10.80.1.2
    original="$(snapshot)"

    check "a network outside and one inside cannot both be listed" \
        not ctl options full --outside 192.0.2.0/24 --only 198.51.100.0/24
    check "  nor all of the Internet" not ctl options full --outside 0.0.0.0/0

    check "a network can be kept outside the VPN" ctl options full --outside 203.0.113.80
    check "  and is shown" bash -c "ip netns exec ovl-client '$bin/vpnctl' options full | grep -q 'Outside VPN *203.0.113.80/32'"
    check "  connects" connect full
    check "  it is reached directly" equal "$(listed)" 10.80.1.2
    check "    also by a program that picks the adapter" bound 203.0.113.80
    check "  the rest uses the tunnel" from other 10.8.0.
    check "    and nothing else gets out past it" not bound 203.0.113.81
    check "  DNS uses the tunnel" equal "$(lookup)" 10.8.0.1
    check "  the user is told" status_says "203.0.113.80/32 stay outside"
    check "  no leaks" ctl leak-check
    check "  pause" ctl pause
    check "    sends the rest direct" from other 10.80.1.2
    check "  resume" ctl resume
    check "    and back" from other 10.8.0.
    check "  a crashed engine blocks" crash_engine
    check "    the rest" never_direct 3 other
    check "    for the adapter too" not bound 203.0.113.81
    check "    what is listed stays reachable" equal "$(listed)" 10.80.1.2
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # Outside wins over a more specific route of the server.
    ctl options split --outside 203.0.113.80/32 >/dev/null
    check "outside a network that the server routes into the tunnel, connects" connect split
    check "  it is reached directly" equal "$(listed)" 10.80.1.2
    check "  the rest of the server's network uses the tunnel" from other 10.8.2.
    ctl disconnect >/dev/null

    # The VPN's name server does not leave the tunnel, however it is listed.
    ctl options full --outside 10.8.0.0/24 >/dev/null
    check "with the VPN's own addresses listed outside, connects" connect full
    check "  its name server is still reached through it" bash -c "ip netns exec ovl-client ip route get 10.8.0.1 | grep -q vpnsuite0"
    check "  and answers" equal "$(lookup)" 10.8.0.1
    ctl disconnect >/dev/null

    check "only one network through the VPN" ctl options full --outside none --only 203.0.113.81/32
    check "  connects" connect full
    check "  it uses the tunnel" from other 10.8.0.
    check "    and cannot be reached past it" not bound 203.0.113.81
    check "  everything else is direct" equal "$(listed)" 10.80.1.2
    check "  the VPN's name server is reached through it" until_true 5 is lookup 10.8.0.1
    check "  the user is told" status_says "only 203.0.113.81/32 go through"
    check "  no leaks" ctl leak-check
    ctl pause >/dev/null
    check "  pause opens it" from other 10.80.1.2
    ctl resume >/dev/null
    check "  resume closes it" from other 10.8.0.
    "$lab" uplink eth0 down >/dev/null 2>&1
    check "  a change of network never sends it direct" never_direct 5 other
    check "  and it is back in the tunnel" until_true 30 from other 10.8.0.
    "$lab" uplink eth0 up >/dev/null 2>&1
    check "  also on the way back" never_direct 5 other
    check "    in the tunnel" until_true 30 from other 10.8.0.
    check "  a crashed engine" crash_engine
    check "    blocks the listed network" never_direct 3 other
    check "      for the adapter too" not bound 203.0.113.81
    check "    and nothing else" equal "$(listed)" 10.80.1.2
    "$lab" stop-server full >/dev/null 2>&1
    ctl connect full -u test --password-stdin --no-wait <<<test >/dev/null
    check "  connecting again keeps it blocked" never_direct 3 other
    "$lab" start-server full >/dev/null 2>&1
    check "    until the server answers" until_true 40 from other 10.8.0.
    ctl disconnect >/dev/null
    check "  disconnect restores everything" clean

    # What the profile itself keeps outside gives way to the user's list.
    (cat "$lab_dir/profiles/full.ovpn"; echo "route 203.0.113.81 255.255.255.255 net_gateway") >"$work/except.ovpn"
    ctl import "$work/except.ovpn" >/dev/null
    ctl options except --only 203.0.113.0/24 >/dev/null
    check "only a network of which the profile excludes a part, connects" connect except
    check "  the part uses the tunnel all the same" from other 10.8.0.
    ctl disconnect >/dev/null
    ctl remove except >/dev/null

    # A blocked local network is not opened by listing it.
    ip -n ovl-gw1 addr add 10.80.1.50/24 dev "$(ip -n ovl-gw1 -o -4 addr show | awk '$4=="10.80.1.1/24"{print $2}')"
    ctl options full --only none --outside 10.80.0.0/16 --local-network block >/dev/null
    check "the local network, blocked and listed outside, connects" connect full
    check "  it stays blocked" not lan_ping 10.80.1.50
    check "    for the adapter too" not lan_ping 10.80.1.50 -I eth0
    ctl disconnect >/dev/null
    ctl options full --reset >/dev/null

    if ((ipv6)); then
        ip -n ovl-inet -6 addr add 2001:db8:80::81/128 dev lo nodad
        ip netns exec ovl-inet python3 -I "$root/tests/lab/helpers/web.py" --bind 2001:db8:80::81 \
            --pidfile "$work/web2v6.pid" >"$work/web2v6.log" 2>&1 &
        web2v6=$!
        check "IPv6 works directly" until_true 10 from other6 fd80:1::2

        ctl options six --outside 2001:db8:80::80/128 >/dev/null
        check "an IPv6 address outside a dual-stack tunnel, connects" connect six
        check "  it is reached directly" equal "$(listed6)" fd80:1::2
        check "  the rest uses the tunnel" from other6 fd08:3::
        check "    and does not get past it" not bound '[2001:db8:80::81]'
        check "  no leaks" ctl leak-check
        ctl disconnect >/dev/null

        ctl options six --outside none --only 2001:db8:80::81/128 >/dev/null
        check "only an IPv6 address through the VPN, connects" connect six
        check "  it uses the tunnel" from other6 fd08:3::
        check "    and cannot be reached past it" not bound '[2001:db8:80::81]'
        check "  other IPv6 is direct" equal "$(listed6)" fd80:1::2
        check "  and IPv4" equal "$(listed)" 10.80.1.2
        check "  no leaks" ctl leak-check
        check "  a crashed engine" crash_engine
        check "    blocks it" never_direct 3 other6
        check "      for the adapter too" not bound '[2001:db8:80::81]'
        ctl disconnect >/dev/null

        ctl options full --only 2001:db8:80::81/128 >/dev/null
        check "an IPv6 address alone in a VPN without IPv6, connects" connect full
        check "  it is not sent direct" never_direct 2 other6
        check "    nor by the adapter" not bound '[2001:db8:80::81]'
        check "  which is said" status_says "no way to 2001:db8:80::81/128"
        ctl disconnect >/dev/null

        ctl options full --only none --outside 2001:db8:80::80/128 >/dev/null
        check "an IPv6 address outside a full IPv4 tunnel, connects" connect full
        check "  it is reached directly" equal "$(listed6)" fd80:1::2
        check "  other IPv6 stays blocked" equal "$(other6)" ""
        check "    for the adapter too" not bound '[2001:db8:80::81]'
        ctl disconnect >/dev/null
        check "  disconnect restores everything" clean
    else
        skip "this kernel has no IPv6: listed IPv6 networks are not checked"
    fi
    local profile
    for profile in "${reset[@]}"; do ctl options "$profile" --reset >/dev/null; done
    kill "$web2" ${web2v6:+"$web2v6"}
    wait "$web2" ${web2v6:+"$web2v6"} 2>/dev/null
    check "and nothing is left" clean
}

echo "== $group"
# shellcheck source=tests/soak.sh
[[ "$group" != soak ]] || source "$root/tests/soak.sh"
"test_$group"
if [[ "${VPNSUITE_STRICT:-}" == 1 ]] && ((passed + failed == 0)); then
    echo "FAIL  the group checked nothing"
    failed=1
fi
echo "RESULT $group: $passed passed, $failed failed"
((failed == 0))
