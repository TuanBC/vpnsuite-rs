#!/usr/bin/env bash
# A soak test in the network-namespace lab: rounds of connect, pause, resume,
# server loss, network change and disconnect for a long time. It fails if anything
# gets past the VPN while it should hold, or if the daemon's memory, descriptors,
# filter rules or routes grow. Needs root and the same build as
# tests/integration.sh.
#
#   tests/soak.sh [SECONDS]     default 1200; a last round is finished after that
#
# SOAK_REPORT=FILE also writes the measurements of every round there.
# The checks run as the "soak" group of tests/integration.sh, which sources this.
#
# shellcheck disable=SC2154 # what is not set here, tests/integration.sh sets
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    (($# == 0)) || export SOAK_SECONDS="$1"
    exec "$(dirname -- "$0")/integration.sh" soak
fi

soak_round=0
soak_pass=0
soak_slot=0
guard_web=0
servers=(198.51.100.10 198.51.100.11)

# Like check, but says nothing when all is well: there are thousands.
must() { # NAME COMMAND...
    local name="$1"
    shift
    if "$@" >"$work/out" 2>&1; then
        passed=$((passed + 1))
    else
        failed=$((failed + 1))
        echo "FAIL  round $soak_round: $name   [$*]"
        sed 's/^/      /' "$work/out"
        ctl status 2>&1 | sed 's/^/      status: /'
        tail -15 "$work/daemon.log" | sed 's/^/      log: /'
    fi
}

# The gateways count what the client sends to anybody but the VPN servers. Traffic
# through the tunnel is addressed to a server, so whatever else arrives is direct.
count_direct() {
    local gw address list
    list="$(printf '%s, ' "${servers[@]}")"
    list="${list%, }"
    for gw in ovl-gw1 ovl-gw2; do
        address="ip daddr != { $list } counter name direct"
        # Through a file: the virtual machine of tests/vm.sh has no /dev/stdin.
        cat >"$work/count.nft" <<EOF
table inet soak {
    counter direct {}
    chain forward {
        type filter hook forward priority 10; policy accept;
        iifname "to-client" $address
        iifname "to-client" meta nfproto ipv6 ip6 daddr != ff00::/8 counter name direct
    }
}
EOF
        ip netns exec "$gw" nft -f "$work/count.nft" || return 1
    done
}
direct_packets() {
    local gw total=0
    for gw in ovl-gw1 ovl-gw2; do
        total=$((total + $(ip netns exec "$gw" nft -j list counter inet soak direct |
            jq '[.nftables[].counter.packets // empty] | add')))
    done
    echo "$total"
}
reset_direct() {
    local gw
    for gw in ovl-gw1 ovl-gw2; do ip netns exec "$gw" nft reset counter inet soak direct >/dev/null; done
}

# Between guard and unguard nothing may go past the VPN: not one page, lookup or packet.
guard() {
    : >"$work/seen"
    reset_direct
    (while :; do
        echo "web $(web)" >>"$work/seen"
        echo "dns $(lookup)" >>"$work/seen"
        ((guard_web)) && echo "web $(web6)" >>"$work/seen"
        sleep 0.05
    done) &
    watcher=$!
}
unguard() { # WHAT
    must "$1: the watcher ran" until_true 8 grep -q '^dns' "$work/seen"
    kill "$watcher" 2>/dev/null
    wait "$watcher" 2>/dev/null
    local direct='^web (10\.80\.|fd80:)'
    # The packet counter tells for a VPN without a resolver of its own.
    [[ "$soak_dns" == 203.0.113.53 ]] || direct+='|^dns 203\.0\.113\.53'
    must "$1: no page or lookup went direct" bash -c "! grep -E '$direct' '$work/seen'"
    must "$1: no packet went past the tunnel" equal "$(direct_packets)" 0
}

via_tunnel() { [[ "$(web)" == "$soak_net"* ]]; }
connected_via_tunnel() { [[ "$(state)" == connected ]] && via_tunnel; }
is_direct() { [[ "$(web)" == 10.80.* ]]; }
soak_connect() {
    if [[ "$1" == wg ]]; then ctl connect wg >/dev/null; else connect "$1" "$soak_user" "$soak_user"; fi
}
profile_settings() { # PROFILE
    case "$1" in
        full) soak_user=test soak_net=10.8.0. soak_dns=10.8.0.1 ;;
        # Its server names no resolver: lookups go to the public one, through the tunnel.
        legacy) soak_user=vpn soak_net=10.8.1. soak_dns=203.0.113.53 ;;
        wg) soak_user="" soak_net=10.8.4. soak_dns=10.8.0.1 ;;
    esac
}

soak_snapshot() {
    snapshot | sort
    client ip -4 rule
    client ip -6 rule 2>/dev/null
}
restored() { equal "$(soak_snapshot)" "$soak_original"; }

rss_of() { awk '/^RssAnon:/ {print $2}' "/proc/$1/status"; }
daemon_fds() { find "/proc/$daemon/fd" -mindepth 1 | wc -l; }
daemon_threads() { awk '/^Threads:/ {print $2}' "/proc/$daemon/status"; }
daemon_zombies() { ps -o stat= --ppid "$daemon" | awk '/^Z/ {n++} END {print n + 0}'; }
daemon_children() { ps -o pid= --ppid "$daemon" | wc -w; }
rule_lines() { client nft -s list ruleset | wc -l; }
route_lines() { { client ip -4 route show table all; client ip -6 route show table all 2>/dev/null; } | grep -vc '^local\|^broadcast\|^multicast\|^anycast'; }

# What a connection of this profile looks like. Every later one must look the same.
declare -A connected_rules connected_routes
like_first() { # PROFILE
    local rules routes
    rules="$(rule_lines)"
    routes="$(route_lines)"
    : "${connected_rules[$1]:=$rules}" "${connected_routes[$1]:=$routes}"
    must "$1: as many filter rules as the first time" equal "$rules" "${connected_rules[$1]}"
    must "$1: as many routes as the first time" equal "$routes" "${connected_routes[$1]}"
}

# Connects and disconnects in quick succession.
churn() { # PROFILE
    local i
    for i in 1 2 3; do
        must "$1: connect $i" soak_connect "$1"
        must "  through the tunnel" until_true 5 via_tunnel
        must "  disconnect" ctl disconnect
        must "  restores everything" until_true 5 restored
    done
}

pause_resume() { # TIMES
    local i
    for ((i = 0; i < $1; i++)); do
        must "pause $i" ctl pause
        must "  direct" until_true 2 is_direct
        must "resume $i" ctl resume
        must "  through the tunnel" until_true 5 via_tunnel
    done
    reset_direct
    must "a timed pause" ctl pause 1s
    must "  direct" until_true 1 is_direct
    must "  the leak counter sees direct traffic" test "$(direct_packets)" -gt 0
    must "  resumes by itself" until_true 8 connected_via_tunnel
}

# Programs that come and go, as the GUI and scripts do.
other_clients() {
    local i pids=()
    for i in 1 2 3 4; do
        client timeout 0.5 "$bin/vpnctl" stats >/dev/null 2>&1 &
        pids+=($!)
        client timeout 0.5 "$bin/vpnctl" logs --follow >/dev/null 2>&1 &
        pids+=($!)
    done
    ctl status >/dev/null
    ctl profiles >/dev/null
    wait "${pids[@]}" 2>/dev/null
}

server_loss() { # PROFILE
    local server="$1"
    guard
    "$lab" stop-server "$server" >/dev/null 2>&1
    must "server loss is noticed" until_true 45 is state reconnecting
    if (((soak_pass + soak_slot) % 2)); then
        # Only Pause opens direct access, also now. Watched again after resuming.
        unguard "server lost"
        must "  pause while reconnecting" ctl pause
        must "    direct" until_true 2 is_direct
        must "  resume while reconnecting" ctl resume
        guard
    fi
    sleep 2
    "$lab" start-server "$server" >/dev/null 2>&1
    must "  recovers when the server returns" until_true 90 connected_via_tunnel
    unguard "server returned"
}

# The server goes and comes while paused: resuming must not open anything.
lost_while_paused() { # PROFILE
    must "pause before losing the server" ctl pause
    "$lab" stop-server "$1" >/dev/null 2>&1
    sleep 10 # longer than the full server's dead-peer timeout
    "$lab" start-server "$1" >/dev/null 2>&1
    must "  resume" ctl resume
    guard
    must "  comes back" until_true 90 connected_via_tunnel
    unguard "resume after the server was lost"
}

network_change() { # VARIANT
    guard
    case "$1" in
        0) # the active link goes away
            "$lab" uplink eth0 down >/dev/null 2>&1
            must "eth0 lost: moves to eth1" until_true 30 connected_via_tunnel
            "$lab" uplink eth0 up >/dev/null 2>&1
            ;;
        1) # offline, then back on the other link
            "$lab" uplink eth0 down >/dev/null 2>&1
            "$lab" uplink eth1 down >/dev/null 2>&1
            sleep 5
            "$lab" uplink eth1 up >/dev/null 2>&1
            must "offline, then eth1: reconnects" until_true 60 connected_via_tunnel
            "$lab" uplink eth0 up >/dev/null 2>&1
            ;;
        2) # another default route takes over, as when a cable is plugged in
            client ip route add default via 10.80.2.1 dev eth1 metric 50
            sleep 2
            must "a new default route: still connected" until_true 30 connected_via_tunnel
            client ip route del default via 10.80.2.1 dev eth1 metric 50
            ;;
        3) # a new address from the same network, as after a DHCP change
            client ip addr del 10.80.1.2/24 dev eth0
            client ip addr add "10.80.1.$((3 + soak_round % 200))/24" dev eth0
            client ip route replace default via 10.80.1.1 dev eth0 metric 100
            sleep 2
            # Soon: waiting for the server's ping timeout takes a minute or more.
            must "a new address: still connected" until_true 20 connected_via_tunnel
            client ip addr flush dev eth0 scope global
            "$lab" uplink eth0 up >/dev/null 2>&1
            ;;
    esac
    must "  and back on the usual network" until_true 60 connected_via_tunnel
    unguard "network change $1"
}

crash_and_reconnect() { # PROFILE
    local helper=ovpn3-engine
    guard
    pkill -KILL -P "$daemon" -x "$helper"
    must "a killed engine blocks" until_true 10 is state blocked
    must "  connecting again" soak_connect "$1"
    must "    through the tunnel" until_true 10 via_tunnel
    unguard "engine killed"
}

median() { sort -n | awk '{v[NR] = $1} END {print v[int((NR + 1) / 2)]}'; }
column() { awk -v c="$1" -v from="$2" -v to="$3" 'NR > 1 && NR - 1 >= from && NR - 1 <= to {print $c}' "$work/soak.tsv"; }

# The second third of the rounds against the last: the first fills buffers, such as
# the log, up to their bounds.
no_growth() { # NAME COLUMN SLACK PERCENT
    local n third middle last
    n=$soak_round
    third=$((n / 3))
    middle="$(column "$2" $((third + 1)) $((2 * third)) | median)"
    last="$(column "$2" $((2 * third + 1)) "$n" | median)"
    echo "      $1: median $middle in rounds $((third + 1))-$((2 * third)), $last in rounds $((2 * third + 1))-$n"
    check "$1 does not grow" test "$last" -le $((middle + middle * $4 / 100 + $3))
}

test_soak() {
    local seconds="${SOAK_SECONDS:-1200}" end profile profiles=(full full legacy) engine_rss start_rss rss
    if [[ -f "$lab_dir/profiles/wg.conf" ]]; then
        ctl import "$lab_dir/profiles/wg.conf" >/dev/null 2>&1
        profiles+=(wg)
    else
        skip "no WireGuard server in this kernel: only OpenVPN is soaked"
    fi
    if [[ -e /proc/net/if_inet6 ]]; then
        guard_web=1
        until_true 10 web6 >/dev/null
    else
        skip "no IPv6 in this kernel: IPv6 is not soaked"
    fi
    if ! count_direct; then
        check "the gateways can count what goes past the tunnel" false
        return
    fi
    soak_original="$(soak_snapshot)"
    echo -e "round\tprofile\tseconds\trss_kb\tfds\tthreads\trules\troutes\tengine_rss_kb" >"$work/soak.tsv"
    end=$((SECONDS + seconds))
    local began=$SECONDS

    while ((SECONDS < end && failed < 10)); do
        soak_round=$((soak_round + 1))
        # What happens in a round follows from the pass through the profiles and
        # the place in it, so that every profile gets every kind of trouble. By
        # the round number alone, some would only ever get one.
        soak_pass=$(((soak_round - 1) / ${#profiles[@]}))
        soak_slot=$(((soak_round - 1) % ${#profiles[@]}))
        profile="${profiles[$soak_slot]}"
        profile_settings "$profile"

        churn "$profile"
        must "$profile: connect" soak_connect "$profile"
        must "  through the tunnel" until_true 5 via_tunnel
        must "  DNS too" equal "$(lookup)" "$soak_dns"
        like_first "$profile"
        engine_rss="$(pgrep -P "$daemon" -x 'ovpn3-engine|wg-userspace' | head -1)"
        start_rss=0
        [[ -z "$engine_rss" ]] || start_rss="$(rss_of "$engine_rss")"
        pause_resume 10
        other_clients
        server_loss "$profile"
        network_change $(((soak_pass + soak_slot) % 4))
        (((soak_pass + soak_slot) % 3)) || lost_while_paused "$profile"
        pause_resume 3
        like_first "$profile"
        rss=0
        [[ -z "$engine_rss" || ! -e "/proc/$engine_rss" ]] || rss=$(($(rss_of "$engine_rss") - start_rss))
        [[ "$profile" == wg ]] || (((soak_pass + soak_slot) % 4)) || crash_and_reconnect "$profile"
        must "$profile: disconnect" ctl disconnect
        must "  restores everything" until_true 5 restored
        must "  direct again" until_true 3 is_direct

        sleep 1 # clients that hung up are noticed
        must "no helper is left" equal "$(daemon_children)" 0
        must "no zombie" equal "$(daemon_zombies)" 0
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$soak_round" "$profile" $((SECONDS - began)) "$(rss_of "$daemon")" \
            "$(daemon_fds)" "$(daemon_threads)" "$(rule_lines)" "$(route_lines)" "$rss" >>"$work/soak.tsv"
        tail -1 "$work/soak.tsv" | awk -F'\t' '{printf "      round %s (%s) at %s s: %s kB, %s fds, %s threads, helper %+d kB\n",
            $1, $2, $3, $4, $5, $6, $9}'
    done

    echo "      $soak_round rounds in $((SECONDS - began)) s"
    [[ -z "${SOAK_REPORT:-}" ]] || cp "$work/soak.tsv" "$SOAK_REPORT"
    check "the daemon did not panic" bash -c "! grep -i panicked '$work/daemon.log'"
    if ((soak_round >= 9)); then
        # Slack for what the allocator keeps and for what is still closing.
        no_growth "the daemon's memory (kB)" 4 1024 10
        no_growth "the daemon's file descriptors" 5 1 0
        no_growth "the daemon's threads" 6 2 0
        no_growth "filter rules while disconnected" 7 0 0
        no_growth "routes while disconnected" 8 0 0
    else
        check "enough rounds to tell whether something grows (9)" false
    fi
}
