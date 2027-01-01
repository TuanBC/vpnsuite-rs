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

# Multicast name lookups let out, which the local network would also answer.
plant_multicast() {
    local end=$((SECONDS + 1 + patience))
    while ((SECONDS < end)); do
        client nft insert rule inet vpnsuite leaks udp dport 5353 accept || return 1
        sleep 0.05
    done
}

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
    leaks_roam
    leaks_resolved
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
    step "multicast name lookups let out" "$HELD" --planted "to 224.0.0.251 port 5353 "
    check "planted" plant_multicast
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

# A name server of one network only, as its router has one: on the gateway.
network_resolver() { # GATEWAY ADDRESS
    ip -n "$1" addr add "$2/24" dev to-client
    ip netns exec "$1" python3 -I "$root/tests/lab/helpers/dns.py" --bind "$2" --records "$work/names" \
        --pidfile "$work/$1.pid" >/dev/null &
    echo "$!" >"$work/$1.resolver"
    until_true 5 test -s "$work/$1.pid"
}
no_network_resolver() { # GATEWAY
    kill "$(<"$work/$1.resolver")"
    # Emptied, not removed: the next start waits for it to be written.
    : >"$work/$1.pid"
}
# What a DHCP client does on the next network.
use_resolver() { client sh -c "echo 'nameserver $1' >/etc/resolv.conf"; }

import_named() {
    echo "vpn.test 198.51.100.10" >"$work/names"
    sed "s/^remote [^ ]*/remote vpn.test/" "$lab_dir/profiles/full.ovpn" >"$work/named.ovpn"
    ctl import "$work/named.ovpn" >/dev/null
}

# Traffic is held and the computer moves to another network, where the name
# server from before the VPN is not there any more.
leaks_roam() {
    setup
    import_named
    local resolvers
    resolvers="$(client cat /etc/resolv.conf)"
    network_resolver ovl-gw1 10.80.1.53
    network_resolver ovl-gw2 10.80.2.53
    use_resolver 10.80.1.53
    connect named
    step "connected to a server by name" "$HELD" --need "$FULL"
    hold
    step "the session dies, before a move" "$HELD" --rounds 0
    check "blocked" crash_engine
    step "blocked, before a move" lan --need "$LOCAL"
    hold
    step "moved to another network while blocked" lan
    "$lab" uplink eth0 down >/dev/null 2>&1
    no_network_resolver ovl-gw1
    use_resolver 10.80.2.53
    hold
    step "connecting from blocked on the new network" "$HELD,resolver:10.80.2.53:vpn.test" --need udp:10.80.2.53:53
    check "connects, asking the new network's name server" connect named
    hold
    step "the session dies, on the new network" "$HELD" --rounds 0
    check "blocked" crash_engine
    no_network_resolver ovl-gw2
    # The VPN's settings are still in resolv.conf: only the old name servers
    # are known, and none answers.
    step "connecting where no name server answers" "$HELD,resolver:10.80.2.53:vpn.test,resolver:10.80.1.53:vpn.test"
    check "connects to the address of last time" connect named
    hold
    step "disconnect" open --need "$WEB"
    ctl disconnect >/dev/null
    "$lab" uplink eth0 up >/dev/null 2>&1
    client sh -c "cat >/etc/resolv.conf" <<<"$resolvers"
    ip -n ovl-gw1 addr del 10.80.1.53/24 dev to-client
    ip -n ovl-gw2 addr del 10.80.2.53/24 dev to-client
    ctl remove named >/dev/null
    hold
}

# systemd-resolved, as most desktops have it, private to this group: D-Bus in
# its own /run, and the service in the client's network.
resolved_start() {
    getent passwd systemd-resolve >/dev/null || {
        echo 'systemd-resolve:x:993:993::/:/usr/sbin/nologin' >>/etc/passwd
        echo 'systemd-resolve:x:993:' >>/etc/group
    }
    mkdir -p /run/dbus /run/systemd/resolve /etc/systemd
    chown systemd-resolve:systemd-resolve /run/systemd/resolve
    cat >"$work/dbus.conf" <<'CONF'
<busconfig><type>system</type><listen>unix:path=/run/dbus/system_bus_socket</listen><auth>EXTERNAL</auth>
<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/>
<allow receive_sender="*"/></policy></busconfig>
CONF
    dbus-daemon --config-file="$work/dbus.conf" --nofork >"$work/dbus.log" 2>&1 &
    bus=$!
    until_true 5 test -S /run/dbus/system_bus_socket || return 1
    # Multicast lookups on, as several distributions have them.
    printf '[Resolve]\nLLMNR=yes\nMulticastDNS=yes\nFallbackDNS=\nDNSSEC=no\n' >/etc/systemd/resolved.conf
    resolved_run
}
resolved_run() {
    ip netns exec ovl-client "$resolved_bin" >>"$work/resolved.log" 2>&1 &
    resolved=$!
    until_true 10 client resolvectl status || return 1
    resolved_links
}
# What the network manager gives resolved for the uplink.
resolved_links() {
    client resolvectl dns eth0 "$uplink_resolver" &&
        client resolvectl llmnr eth0 yes && client resolvectl mdns eth0 yes
}
resolved_stop() {
    kill "$resolved" "$bus"
    wait "$resolved" "$bus" 2>/dev/null
}
# Lookups of names that only the local network knows, for a while.
local_lookups() {
    local end=$((SECONDS + 1 + patience))
    while ((SECONDS < end)); do
        client timeout 1 resolvectl query --cache=no lanhost >/dev/null 2>&1
        client timeout 1 resolvectl query --cache=no lanbox.local >/dev/null 2>&1
        sleep 0.1
    done
}
vpn_dns_set() {
    client resolvectl dns vpnsuite0 | grep -q ' 10\.8\.0\.1$' && client resolvectl domain vpnsuite0 | grep -q '~\.'
}
resolved_answers() { client timeout 2 resolvectl query --cache=no whoami.test 2>/dev/null | grep -q ' 10\.8\.0\.1'; }

leaks_resolved() {
    local resolved_bin="${RESOLVED:-/usr/lib/systemd/systemd-resolved}"
    if [[ ! -x "$resolved_bin" ]] || ! command -v resolvectl >/dev/null || ! command -v dbus-daemon >/dev/null; then
        skip "no systemd-resolved: its lookups and settings are not checked (set RESOLVED to the program)"
        return
    fi
    setup
    import_named
    local resolvers uplink_resolver=10.80.1.1
    resolvers="$(client cat /etc/resolv.conf)"
    use_resolver 127.0.0.53
    check "systemd-resolved starts" resolved_start
    # Shows that it does send these lookups, and that the capture sees them.
    # The probes ask for another name, so these are its own.
    step "lookups by multicast, no VPN" open --need asked=lanhost --need asked=lanbox.local --rounds 0
    local_lookups
    setup
    connect full
    step "connected, with systemd-resolved" "$HELD" --need "$FULL"
    local_lookups
    check "lookups go to the VPN's name server" resolved_answers
    step "the VPN's settings reverted" "$HELD"
    client resolvectl revert vpnsuite0
    check "they are set again within 2 seconds" until_true 2 vpn_dns_set
    check "  and answer" until_true 3 resolved_answers
    # However quickly that went, long enough for the probes to judge it.
    hold
    step "the search domains alone removed" "$HELD"
    client resolvectl domain vpnsuite0 ""
    # Nothing announces this one: the regular look finds it.
    check "they are set again at the next look" until_true 4 vpn_dns_set
    hold
    step "systemd-resolved restarted" "$HELD"
    kill "$resolved"
    wait "$resolved" 2>/dev/null
    # It reads back what it saved about each link, which would hide a daemon that
    # does nothing: as where that is gone.
    rm -rf /run/systemd/resolve/netif
    check "it starts again" resolved_run
    check "the VPN's settings are back" until_true 5 vpn_dns_set
    hold
    local_lookups
    step "the session dies, with systemd-resolved" "$HELD" --rounds 0
    check "blocked" crash_engine
    step "blocked, with systemd-resolved" lan --need "$LOCAL"
    local_lookups
    # Held traffic, and the network has another name server now.
    network_resolver ovl-gw1 10.80.1.53
    echo "vpn.test 198.51.100.10" >"$work/names"
    uplink_resolver=10.80.1.53
    client resolvectl dns eth0 "$uplink_resolver"
    step "connecting from blocked, the name server changed" "$HELD,resolver:10.80.1.53:vpn.test" --need udp:10.80.1.53:53
    check "connects, asking the network's name server of now" connect named
    hold
    step "disconnect" open --need "$WEB"
    ctl disconnect >/dev/null
    hold
    setup
    resolved_stop
    no_network_resolver ovl-gw1
    ip -n ovl-gw1 addr del 10.80.1.53/24 dev to-client
    client sh -c "cat >/etc/resolv.conf" <<<"$resolvers"
    ctl remove named >/dev/null
}
