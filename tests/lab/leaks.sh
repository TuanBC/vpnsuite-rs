# shellcheck shell=bash disable=SC2154 # sourced by tests/integration.sh
# The group "leaks": every packet that leaves the client is captured on the far
# end of both uplinks, through every change of state, and judged against the
# allow list of the step it was sent in (see tests/lab/helpers/leaks.py).
#
#   step NAME ALLOW [--known ITEM] [--need PROTO:ADDRESS:PORT] [--rounds N]
#
# starts a step, which lasts until the next one: no packet falls between two.
# The allow list is what is meant to leave, not what does. A step where the
# program is known to send more carries --known with the item of the plan that
# will close it; it must go on failing until then, so that the mark cannot stay.

# A virtual machine of tests/vm.sh may emulate its processor: be patient there.
patience=1
[[ -n "${IN_VM:-}" ]] && patience=3
reaches() { until_true $(($1 * patience)) "${@:2}"; }

leaks_py() { python3 -I "$root/tests/lab/helpers/leaks.py" "$@"; }

# What may leave while a full tunnel holds traffic: the VPN itself, and the
# local network, which stays reachable unless the profile says otherwise.
readonly VPN_FULL=server:198.51.100.10:udp:1194
readonly VPN_SIX=server:198.51.100.10:udp:1196
readonly VPN_WG=server:198.51.100.10:udp:51820
readonly HELD="$VPN_FULL,lan"
# A split tunnel takes these; the rest is meant to go as before.
readonly SPLIT=open-except:203.0.113.0/24
# Seen on the wire, these show that the capture works at all.
readonly WEB=udp:203.0.113.80:9999
readonly FULL=udp:198.51.100.10:1194
# For states that send nothing to a server.
readonly LOCAL=udp:10.80.1.1:9999

leak_start() {
    local gw v6_option=()
    : >"$work/steps"
    : >"$work/rounds"
    captures=()
    capturing=()
    for gw in ovl-gw1 ovl-gw2; do
        captures+=("$work/$gw.packets")
        ip netns exec "$gw" python3 -I "$root/tests/lab/helpers/leaks.py" capture to-client "$work/$gw.packets" &
        capturing+=($!)
        until_true 5 test -s "$work/$gw.packets" || { echo "FAIL  the capture did not start"; exit 1; }
    done
    [[ -e /proc/net/if_inet6 ]] && v6_option=(--ipv6)
    ip netns exec ovl-client python3 -I "$root/tests/lab/helpers/leaks.py" probe \
        --interval "$(printf 0.%02d $((5 * patience)))" --rounds "$work/rounds" --resolv-conf /etc/netns/ovl-client/resolv.conf "${v6_option[@]}" &
    prober=$!
    until_true 5 test -s "$work/rounds" || { echo "FAIL  the probes did not start"; exit 1; }
}

step() { # NAME ALLOW [OPTIONS]
    local name="$1" allow="$2" known=- planted=- rounds=5 needs=-
    shift 2
    while (($#)); do
        case "$1" in
            --known) known="$2" ;;
            --planted) planted="$2" ;;
            --rounds) rounds="$2" ;;
            --need) needs="${needs#-}${needs:+ }$2" ;;
        esac
        shift 2
    done
    printf '%s|%s|%s|%s|%s|%s|%s\n' "$(date +%s.%6N)" "$name" "${allow:--}" "$known" "$planted" "$rounds" "$needs" >>"$work/steps"
}

# Between two tests: getting into the next state. Nothing is judged here.
setup() { step "setting up" open --rounds 0; }

# Stay in the state for long enough that the probes go around many times.
hold() { sleep $((${1:-1} * patience)); }

leak_report() {
    local end line i rc known_failures=0
    sleep 0.5
    end="$(date +%s.%6N)"
    kill "$prober" "${capturing[@]}" 2>/dev/null
    wait "$prober" "${capturing[@]}" 2>/dev/null
    local steps=()
    mapfile -t steps <"$work/steps"
    for i in "${!steps[@]}"; do
        local start name allow known planted rounds needs until_ args=()
        IFS='|' read -r start name allow known planted rounds needs <<<"${steps[$i]}"
        until_="$end"
        ((i + 1 < ${#steps[@]})) && until_="${steps[$((i + 1))]%%|*}"
        args=(check --start "$start" --end "$until_" --allow "${allow#-}" --rounds "$work/rounds" --rounds-needed "$rounds")
        if [[ "$needs" != - ]]; then
            for line in $needs; do args+=(--need "$line"); done
        fi
        leaks_py "${args[@]}" "${captures[@]}" >"$work/verdict" 2>&1
        rc=$?
        # A window in which anything may leave, and nothing must, judges nothing.
        [[ "$allow|$needs|$planted|$known" == "open|-|-|-" ]] && continue
        if [[ "$planted" != - ]]; then
            check "a planted leak is caught: $name" planted_caught "$rc" "$planted"
        elif [[ "$known" == - ]]; then
            check "wire: $name" verdict "$rc"
        elif ((rc == 5)) && grep -q "to 203.0.113.80 " "$work/verdict"; then
            # Only the failure that is known: traffic for the internet going out.
            known_failures=$((known_failures + 1))
            echo "KNOWN wire: $name   [fails until $known: $(grep -m1 "to 203.0.113.80 " "$work/verdict")]"
        elif ((rc == 0)); then
            check "wire: $name" unexpectedly_clean "$known"
        else
            check "wire: $name" verdict "$rc"
        fi
    done
    echo "      $known_failures steps are known to leak; they are not counted as passed"
}
verdict() { cat "$work/verdict"; return "$1"; }
planted_caught() { cat "$work/verdict"; (($1 == 5)) && grep -q "$2" "$work/verdict"; }
unexpectedly_clean() { echo "nothing forbidden was sent: if $1 is done, remove --known from this step"; return 1; }

kill_daemon() {
    kill "-$1" "$daemon"
    wait "$daemon" 2>/dev/null
}

# A leak such as a bug would cause: let one address past the filter and the
# routes. The service repairs its filter, so the rule is put back while we look.
plant() { # GATEWAY DEVICE
    local end=$((SECONDS + 1 + patience))
    client ip route replace 203.0.113.66/32 via "$1" dev "$2" || return 1
    while ((SECONDS < end)); do
        client nft insert rule inet vpnsuite leaks ip daddr 203.0.113.66 accept || return 1
        sleep 0.05
    done
}
unplant() { client ip route del 203.0.113.66/32; }

# The other leak that the local network invites: name lookups to its router.
plant_dns() {
    local end=$((SECONDS + 1 + patience))
    while ((SECONDS < end)); do
        client nft insert rule inet vpnsuite leaks udp dport 53 accept || return 1
        sleep 0.05
    done
}

test_leaks() {
    leak_start
    leaks_connect
    leaks_pause
    leaks_network
    leaks_switch
    leaks_blocked
    leaks_local_blocked
    leaks_split
    leaks_ipv6
    leaks_planted
    leaks_retry
    leaks_stop_and_kill
    leaks_wireguard
    leaks_reboot
    leaks_suspend
    leak_report
}

leaks_connect() {
    step "disconnected" open --need "$WEB"
    hold
    "$lab" stop-server full >/dev/null 2>&1
    step "connecting for the first time" "$HELD" --known W1.11
    ctl connect full -u test --password-stdin --no-wait <<<test >/dev/null
    hold 2
    step "the first connection comes up" open --rounds 0
    "$lab" start-server full >/dev/null 2>&1
    check "connected" reaches 40 is state connected
    step "connected" "$HELD" --need "$FULL"
    hold
    step "disconnect" open --need "$WEB"
    ctl disconnect >/dev/null
    hold
}

leaks_pause() {
    connect full
    step "connected, before a pause" "$HELD" --need "$FULL"
    hold
    step "paused" open --need "$WEB"
    ctl pause >/dev/null
    hold
    step "resuming" open --rounds 0
    check "resume" ctl resume
    step "resumed" "$HELD" --need "$FULL"
    hold
    step "paused for a time" open --need "$WEB"
    ctl pause 2s >/dev/null
    hold
    check "the pause ends by itself" reaches 5 is state connected
    step "resumed by itself" "$HELD" --need "$FULL"
    hold
}

leaks_network() {
    step "the server is gone: reconnecting" "$HELD"
    "$lab" stop-server full >/dev/null 2>&1
    check "reconnecting" reaches 20 is state reconnecting
    hold 2
    step "paused while reconnecting" open --need "$WEB"
    ctl pause >/dev/null
    hold
    step "resuming while reconnecting" open --rounds 0
    ctl resume >/dev/null
    step "reconnecting again" "$HELD"
    hold
    "$lab" start-server full >/dev/null 2>&1
    check "connected again" reaches 30 is state connected
    step "reconnected" "$HELD" --need "$FULL"
    hold
    step "the network moves to another uplink" "$HELD" --need "$FULL"
    "$lab" uplink eth0 down >/dev/null 2>&1
    check "the session moves" reaches 20 session_moved
    hold
    step "the first uplink comes back" "$HELD"
    "$lab" uplink eth0 up >/dev/null 2>&1
    hold 3
    step "offline" "$HELD" --rounds 5
    "$lab" uplink eth0 down >/dev/null 2>&1
    "$lab" uplink eth1 down >/dev/null 2>&1
    check "offline is noticed" reaches 20 is state reconnecting
    hold
    step "online again" "$HELD"
    "$lab" uplink eth0 up >/dev/null 2>&1
    "$lab" uplink eth1 up >/dev/null 2>&1
    check "connected after being offline" reaches 30 session_moved
    hold
}

leaks_switch() {
    # Until the new tunnel is up everything is held, and then the rest goes
    # direct: where the one ends in this window is not seen from outside. What
    # both tunnels take must not leave at any time.
    step "switching from a full to a split tunnel" "$SPLIT" --rounds 0
    check "switch" connect split
    step "switched to the split tunnel" "$SPLIT" --need udp:198.51.100.10:1195
    hold
    step "switching from a split to a full tunnel" "$SPLIT" --rounds 0
    check "switch back" connect full
    step "switched to the full tunnel" "$HELD" --need "$FULL"
    hold
    step "paused, before a switch" open --need "$WEB"
    ctl pause >/dev/null
    hold
    step "switching while paused" open --rounds 0
    ctl connect split -u test --password-stdin --no-wait <<<test >/dev/null
    check "switched" reaches 20 is state connected
    step "connected after switching from a pause" "$SPLIT"
    hold
    setup
    ctl disconnect >/dev/null
    connect split
    step "a switch that fails" "$SPLIT" --rounds 0
    check "the wrong password is refused" bash -c "! echo wrong | ip netns exec ovl-client '$bin/vpnctl' connect full -u test --password-stdin 2>/dev/null"
    step "blocked after a switch that failed" "$SPLIT"
    check "  blocked" equal "$(state)" blocked
    hold
    step "disconnect from there" open --need "$WEB"
    ctl disconnect >/dev/null
    hold
}

leaks_blocked() {
    connect full
    step "connected, before the session dies" "$HELD" --need "$FULL"
    hold
    # Until it is dead the engine still talks to its server.
    step "the session dies" "$HELD" --rounds 0
    check "blocked" crash_engine
    step "blocked" lan --need "$LOCAL"
    hold 2
    step "connecting again from blocked" "$HELD" --need "$LOCAL"
    "$lab" stop-server full >/dev/null 2>&1
    ctl connect full -u test --password-stdin --no-wait <<<test >/dev/null
    hold 2
    step "connecting again from blocked, the server answers" "$HELD" --rounds 0
    "$lab" start-server full >/dev/null 2>&1
    check "connected" reaches 40 is state connected
    step "connected again from blocked" "$HELD" --need "$FULL"
    hold
    step "a timed pause" open --need "$WEB"
    ctl pause 10m >/dev/null
    hold
    check "the session dies during it: blocked" crash_engine
    step "blocked after a timed pause" lan --need "$LOCAL"
    hold
    setup
    ctl disconnect >/dev/null
    connect full
    ctl pause >/dev/null
    pkill -KILL -P "$daemon" -x ovpn3-engine
    check "the session dies during an open-ended pause" reaches 5 is state disconnected
    step "disconnected by that" open --need "$WEB"
    hold
}

leaks_local_blocked() {
    ctl options full --local-network block >/dev/null
    connect full
    step "connected, local network blocked" "$VPN_FULL" --need "$FULL"
    hold
    step "reconnecting, local network blocked" "$VPN_FULL"
    "$lab" stop-server full >/dev/null 2>&1
    check "reconnecting" reaches 20 is state reconnecting
    hold
    "$lab" start-server full >/dev/null 2>&1
    check "connected" reaches 30 is state connected
    step "the session dies, local network blocked" "$VPN_FULL" --rounds 0
    check "blocked" crash_engine
    step "blocked, local network blocked" ""
    hold
    step "paused for the next test" open --rounds 0
    ctl disconnect >/dev/null
    ctl options full --reset >/dev/null
}

leaks_split() {
    connect split
    step "split tunnel" "$SPLIT" --need udp:198.51.100.10:1195 --need udp:198.51.100.10:9999
    hold
    step "split tunnel, blocked" "$SPLIT" --need udp:198.51.100.10:9999
    check "blocked" crash_engine
    hold
    step "disconnect" open --need "$WEB"
    ctl disconnect >/dev/null
    hold
}

leaks_ipv6() {
    if [[ ! -e /proc/net/if_inet6 ]]; then
        skip "this kernel has no IPv6: no IPv6 on the wire is checked; use tests/vm.sh"
        return
    fi
    connect six
    step "dual-stack tunnel" "$VPN_SIX,lan" --need udp:198.51.100.10:1196
    hold
    step "the dual-stack session dies" "$VPN_SIX,lan" --rounds 0
    check "blocked" crash_engine
    step "dual-stack tunnel, blocked" lan --need "$LOCAL"
    hold
    step "disconnect" open --need udp:2001:db8:80::80:9999
    ctl disconnect >/dev/null
    hold
}

leaks_planted() {
    connect full
    step "one address let past the tunnel" "$HELD" --planted "203.0.113.66 .*through ovl-gw1"
    check "planted" plant 10.80.1.1 eth0
    step "clean up" open --rounds 0
    unplant
    ctl disconnect >/dev/null
    connect full
    check "blocked" crash_engine
    step "one address let past while blocked, on the other uplink" lan --planted "203.0.113.66 .*through ovl-gw2"
    check "planted" plant 10.80.2.1 eth1
    step "clean up" open --rounds 0
    unplant
    ctl disconnect >/dev/null
    connect full
    step "name lookups let out to the router" "$HELD" --planted "to 10.80.2.1 port 53 "
    check "planted" plant_dns
    step "clean up" open --rounds 0
    ctl disconnect >/dev/null
    connect full
    step "the packet filter removed" "$HELD" --planted "to 198.51.100.10 port 9999"
    client nft delete table inet vpnsuite
    hold
    step "clean up" open --rounds 0
    ctl disconnect >/dev/null
}

leaks_retry() {
    "$lab" stop-server full >/dev/null 2>&1
    ctl connect full --retry -u test --password-stdin --no-wait <<<test >/dev/null
    pkill -KILL -P "$daemon" -x ovpn3-engine # the attempt fails
    check "waiting to try again" reaches 5 waiting_to_retry
    step "between the attempts of a first connection" "$HELD" --known W1.11
    hold 2
    step "disconnect" open --need "$WEB"
    ctl disconnect >/dev/null
    "$lab" start-server full >/dev/null 2>&1
    hold
}

leaks_stop_and_kill() {
    connect full
    step "connected, before the service stops" "$HELD" --need "$FULL"
    hold
    step "service stopped while connected" "$HELD"
    kill_daemon TERM
    hold
    step "service started again after a stop" "$HELD"
    start_daemon
    hold

    setup
    connect full
    check "blocked" crash_engine
    step "service stopped while blocked" lan --need "$LOCAL"
    kill_daemon TERM
    hold
    setup
    start_daemon

    connect full
    step "connected, before the service is killed" "$HELD" --need "$FULL"
    hold
    step "service killed while connected" "$HELD"
    kill_daemon KILL
    check "the engine dies with it" reaches 3 no_engine
    hold 2
    step "service back after it was killed while connected" "$HELD"
    start_daemon
    hold

    setup
    connect full
    check "blocked" crash_engine
    step "service killed while blocked" lan --need "$LOCAL"
    kill_daemon KILL
    hold
    step "service back after it was killed while blocked" lan --need "$LOCAL"
    start_daemon
    hold

    setup
    connect full
    ctl pause >/dev/null
    step "service killed while paused" open --need "$WEB"
    kill_daemon KILL
    hold
    step "service back after it was killed while paused" open --need "$WEB"
    start_daemon
    hold
}

leaks_wireguard() {
    if [[ ! -f "$lab_dir/profiles/wg.conf" ]]; then
        skip "no WireGuard server in this lab: WireGuard on the wire is not checked; use tests/vm.sh"
        return
    fi
    setup
    ctl import "$lab_dir/profiles/wg.conf" >/dev/null 2>&1
    check "WireGuard connects" ctl connect wg
    step "WireGuard connected" "$VPN_WG,lan" --need udp:198.51.100.10:51820
    hold
    step "WireGuard paused" open --need "$WEB"
    ctl pause >/dev/null
    hold
    step "WireGuard resuming" open --rounds 0
    ctl resume >/dev/null
    step "WireGuard resumed" "$VPN_WG,lan"
    hold
    step "service killed with WireGuard connected" "$VPN_WG,lan"
    kill_daemon KILL
    hold 2
    step "service back after it was killed with WireGuard" "$VPN_WG,lan"
    start_daemon
    hold
}

# The machine loses what it only had in memory and starts again with its files:
# the routes, the filter and the tunnel are gone, the journal is not. This is not
# a real reboot: what the system itself sends while it starts is not seen here.
leaks_reboot() {
    setup
    connect full
    step "connected, before a simulated reboot" "$HELD" --need "$FULL"
    hold
    local engine_pid
    engine_pid="$(pgrep -P "$daemon" -x ovpn3-engine)"
    step "power off" open --rounds 0
    kill -KILL "$daemon" "$engine_pid"
    wait "$daemon" 2>/dev/null
    client nft delete table inet vpnsuite
    client ip route flush proto 157
    [[ -e /proc/net/if_inet6 ]] && client ip -6 route flush proto 157
    client ip link del vpnsuite0 2>/dev/null
    step "after a reboot, before the service" "$HELD" --known W1.11
    hold
    # Open until the service has set up the block, which it does before it listens.
    step "after a reboot, the service starts" open --rounds 0
    start_daemon
    step "after a reboot, the service started" "$HELD"
    hold
    step "disconnect after the reboot" open --need "$WEB"
    ctl disconnect >/dev/null
    hold
}

# What the network sees of a sleep: nothing runs, the links go away, and on waking
# the server has long given the session up. This is not a real suspend: tests/vm.sh
# shares its files with the host over 9p, which does not survive one.
leaks_suspend() {
    setup
    connect full
    step "connected, before a simulated suspend" "$HELD" --need "$FULL"
    hold
    local engine_pid
    engine_pid="$(pgrep -P "$daemon" -x ovpn3-engine)"
    step "asleep, waking, and connected again" "$HELD" --need "$FULL"
    kill -STOP "$daemon" "$engine_pid"
    "$lab" uplink eth0 down >/dev/null 2>&1
    "$lab" uplink eth1 down >/dev/null 2>&1
    sleep 12 # longer than the server's 8 s dead-peer timeout
    "$lab" uplink eth0 up >/dev/null 2>&1
    "$lab" uplink eth1 up >/dev/null 2>&1
    kill -CONT "$daemon" "$engine_pid"
    hold 5
    check "connected after waking" reaches 40 session_moved
    hold
    step "disconnect" open --need "$WEB"
    ctl disconnect >/dev/null
    hold
}
