#!/usr/bin/env bash
# Test the installed .deb as a real, sandboxed systemd service, and upgrading,
# removing and purging it. Changes the machine it runs on, so it only runs inside
# tests/vm.sh, which installs the version to upgrade from first:
#
#   packaging/linux/build-deb.sh     (or scripts/package.sh)
#   PREPARE=tests/package-prepare.sh tests/vm.sh --systemd tests/package.sh
set -uo pipefail
[[ -n "${IN_VM:-}" ]] || { echo "run this through tests/vm.sh"; exit 2; }
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
failed=0
check() {
    local name="$1"
    shift
    if "$@" >/tmp/out 2>&1; then echo "PASS  $name"; else
        failed=$((failed + 1))
        echo "FAIL  $name   [$*]"
        sed 's/^/      /' /tmp/out
    fi
}
web() { curl -s -m 2 --noproxy '*' http://203.0.113.80/; }
lookup() { resolvectl query --cache=no -4 whoami.test 2>/dev/null | grep -oE '([0-9]+\.){3}[0-9]+' | head -1; }
# shellcheck disable=SC2053 # the pattern is meant to match as a glob
sees() { [[ "$(web)" == $1 ]] || { web; return 1; }; }
resolves() { [[ "$(lookup)" == "$1" ]] || { lookup; resolvectl; return 1; }; }

# This machine reaches the lab's "internet" directly, without the client namespace.
"$root/tests/lab/lab.sh" up >/dev/null 2>&1
ip link add up0 type veth peer name to-host netns ovl-inet
ip addr add 10.90.9.2/24 dev up0 && ip link set up0 up && ip route add default via 10.90.9.1
ip -n ovl-inet addr add 10.90.9.1/24 dev to-host && ip -n ovl-inet link set to-host up
resolvectl dns up0 203.0.113.53
sleep 1

# Upgrade while connected, from the version that package-prepare.sh installed.
new="$(cat /root/vpnsuite-new 2>/dev/null)"
[[ -f "$new" ]] || { echo "package-prepare.sh did not run: see tests/vm.sh"; exit 1; }
old_version="$(dpkg-query -W -f='${Version}' vpnsuite)"
new_version="$(dpkg-deb -f "$new" Version)"
check "the old version runs ($old_version)" systemctl is-active vpnsuite
cp /run/ovpn-lab/profiles/full.ovpn /tmp/kept.ovpn
check "  with a profile" vpnctl import /tmp/kept.ovpn
check "  and connected" bash -c 'echo test | vpnctl connect kept -u test --password-stdin'
# A published version from before the packet filter has none to keep.
filtered=0
nft list table inet vpnsuite >/dev/null 2>&1 && filtered=1
pid="$(systemctl show -p MainPID --value vpnsuite)"
check "upgrade to $new_version" dpkg -i "$new"
check "  the new version is installed" bash -c "[[ \$(dpkg-query -W -f='\${Version}' vpnsuite) == '$new_version' ]]"
# It protects the traffic, so the upgrade leaves it running.
check "  the service is not restarted while connected" bash -c "[[ \$(systemctl show -p MainPID --value vpnsuite) == $pid ]]"
check "  and the tunnel stays" sees '10.8.0.*'
((filtered)) && check "  and the packet filter" nft list table inet vpnsuite
check "disconnect" vpnctl disconnect
check "installing again while disconnected" dpkg -i "$new"
check "  restarts the service" bash -c "[[ \$(systemctl show -p MainPID --value vpnsuite) != $pid ]]"
check "  which runs" bash -c 'for i in {1..50}; do vpnctl status 2>/dev/null | grep -q Disconnected && exit; sleep 0.1; done; exit 1'
check "  the profile is kept" bash -c 'vpnctl profiles | grep -q kept'
check "  the network is as before" sees 10.90.9.2
check "  none of our routes are left" bash -c '[[ -z $(ip route show proto 157; ip -6 route show proto 157) ]]'

check "service is active" systemctl is-active vpnsuite
check "  and starts at boot" systemctl is-enabled vpnsuite
check "  and is started again however often it crashes, with longer waits" bash -c \
    '[[ $(systemctl show -p StartLimitIntervalUSec --value vpnsuite) == 0 &&
        $(systemctl show -p RestartMaxDelayUSec --value vpnsuite) == 1min ]]'
check "  and writes no core dumps" bash -c '[[ $(systemctl show -p LimitCORE --value vpnsuite) == 0 ]] &&
    grep -q "^Max core file size *0 *0 " /proc/$(systemctl show -p MainPID --value vpnsuite)/limits'
# From the package: some systems are set up not to unpack documentation.
notices() {
    dpkg-deb --fsys-tarfile "$new" | tar -xO ./usr/share/doc/vpnsuite/THIRD-PARTY-NOTICES.gz | gunzip >/tmp/notices &&
        grep -q "OpenVPN 3 Core" /tmp/notices && grep -q "^Used by:" /tmp/notices
}
check "third-party notices are in the package" notices
check "resolv.conf points at systemd-resolved" bash -c 'readlink /etc/resolv.conf | grep -q stub'
check "direct access" sees 10.90.9.2
check "direct DNS" resolves 203.0.113.53
check "group owns the socket" bash -c '[[ $(stat -c %G:%a /run/vpnsuite/daemon.sock) == vpnsuite:660 ]]'
# Empty homes: CI runners keep gigabytes in /etc/skel, more than this machine can hold.
useradd -m -k /dev/null alice && useradd -m -k /dev/null -G vpnsuite bob
check "a user outside the group is refused" bash -c '! runuser -u alice -- vpnctl status 2>/dev/null'
cp /run/ovpn-lab/profiles/full.ovpn /tmp/ && chmod 644 /tmp/full.ovpn
check "a group member can import" runuser -u bob -- vpnctl import /tmp/full.ovpn
check "  and connect" bash -c 'echo test | runuser -u bob -- vpnctl connect full -u test --password-stdin'
check "traffic uses the tunnel" sees '10.8.0.*'
check "DNS uses the tunnel" resolves 10.8.0.1
check "the engine runs as its own user" bash -c '[[ $(ps -o user= -C ovpn3-engine) == vpnsuite* ]]'
check "no leaks" vpnctl leak-check
check "the sandboxed service installed its packet filter" nft list table inet vpnsuite
pid="$(systemctl show -p MainPID --value vpnsuite)"
check "installing the package again while connected" dpkg -i "$new"
check "  does not restart the service" bash -c "[[ \$(systemctl show -p MainPID --value vpnsuite) == $pid ]]"
check "  and the tunnel stays" sees '10.8.0.*'
check "  and the packet filter" nft list table inet vpnsuite
resolvectl domain up0 '~.' # as another VPN would
check "leak check reports a competing resolver" bash -c 'vpnctl leak-check 2>&1 | grep -q "DNS queries to 203.0.113.53 would leave through up0"'
resolvectl domain up0 ''
# As an upgrade from a version without the filter finds it: only the status tells.
nft delete table inet vpnsuite
check "installing again with only the status to go by" dpkg -i "$new"
check "  does not restart the service" bash -c "[[ \$(systemctl show -p MainPID --value vpnsuite) == $pid ]]"
vpnctl pause >/dev/null
check "pause: direct access" sees 10.90.9.2
check "  no packet filter" bash -c '! nft list table inet vpnsuite'
check "  direct DNS" resolves 203.0.113.53
vpnctl resume >/dev/null
check "resume: tunnel" sees '10.8.0.*'
check "  tunnel DNS" resolves 10.8.0.1
vpnctl disconnect >/dev/null
# The example unit of docs/HEADLESS.md, set up as written there. With a "-" in the
# name, which the unit must not turn into something else.
unit=vpnsuite-connect@full-tunnel
vpnctl import /run/ovpn-lab/profiles/full.ovpn --name full-tunnel >/dev/null 2>&1
install -d -m 700 /etc/vpnsuite-secrets
(umask 077 && echo test >/etc/vpnsuite-secrets/full-tunnel)
echo VPN_USERNAME=test >/etc/vpnsuite-secrets/full-tunnel.env
# From the package, like the notices above: documentation may not be unpacked.
dpkg-deb --fsys-tarfile "$new" | tar -xO './usr/share/doc/vpnsuite/examples/vpnsuite-connect@.service' \
    >'/etc/systemd/system/vpnsuite-connect@.service'
systemctl daemon-reload
check "the example unit connects without anybody there" systemctl start "$unit"
check "  traffic uses the tunnel" sees '10.8.0.*'
# The unit restarts together with the service, which does not listen at once.
check "  restarting the service" systemctl restart vpnsuite
check "  connects again" bash -c \
    "for _ in {1..100}; do [[ \$(systemctl is-active $unit) == active ]] && exit; sleep 0.2; done; systemctl status $unit; exit 1"
check "  traffic uses the tunnel again" sees '10.8.0.*'
check "  stopping it leaves the connection" bash -c "systemctl stop $unit && vpnctl status | grep -q ^Connected"
vpnctl disconnect >/dev/null
# Another program's socket, such as one of wg-quick's interfaces.
check "a foreign socket in /run/wireguard" touch /run/wireguard/foreign.sock
check "  stays when the service restarts" bash -c 'systemctl restart vpnsuite && test -e /run/wireguard/foreign.sock'
check "  and when it stops" bash -c 'systemctl stop vpnsuite && test -e /run/wireguard/foreign.sock'
rm -rf /run/wireguard
check "  without the directory, the service makes it" bash -c \
    'systemctl start vpnsuite && [[ $(stat -c %a /run/wireguard) == 755 ]]'
# User-space WireGuard keeps its control socket there, inside the sandbox.
mkdir -p /run/systemd/system/vpnsuite.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/libexec/vpnsuite/vpn-daemon --wireguard-driver userspace\n' \
    >/run/systemd/system/vpnsuite.service.d/userspace.conf
systemctl daemon-reload && systemctl restart vpnsuite
for _ in {1..50}; do vpnctl status >/dev/null 2>&1 && break; sleep 0.1; done
check "user-space WireGuard connects" bash -c 'vpnctl import /run/ovpn-lab/profiles/wg.conf 2>/dev/null && vpnctl connect wg'
check "  its socket is in /run/wireguard" test -S /run/wireguard/vpnsuite0.sock
check "  traffic uses the tunnel" sees 10.8.4.2
check "  and it disconnects" vpnctl disconnect
vpnctl remove wg >/dev/null
rm -r /run/systemd/system/vpnsuite.service.d
systemctl daemon-reload && systemctl restart vpnsuite
for _ in {1..50}; do vpnctl status >/dev/null 2>&1 && break; sleep 0.1; done
check "WireGuard connects" bash -c 'vpnctl import /run/ovpn-lab/profiles/wg.conf 2>/dev/null && vpnctl connect wg'
check "  traffic uses the tunnel" sees 10.8.4.2
check "  DNS uses the tunnel" resolves 10.8.0.1
blocked() {
    for _ in {1..100}; do vpnctl status 2>/dev/null | grep -q ^Blocked && break; sleep 0.1; done
    vpnctl status | grep -q ^Blocked && [[ -z $(web) ]] && nft list table inet vpnsuite >/dev/null
}
restored() {
    [[ -z $(ip route show proto 157; ip -6 route show proto 157) ]] && ! nft list table inet vpnsuite >/dev/null 2>&1 &&
        ! ip link show vpnsuite0 >/dev/null 2>&1
}
systemctl kill -s KILL vpnsuite 2>/dev/null
sleep 2
check "SIGKILL: systemd restarts the service, which blocks" blocked
check "  the interface is gone" bash -c '! ip link show vpnsuite0'
check "  profiles are kept" bash -c 'vpnctl profiles | grep -q full'
check "  restarting the service stays blocked" systemctl restart vpnsuite
check "    nothing gets out" blocked
check "  stopping it too" systemctl stop vpnsuite
check "    nothing gets out" bash -c '[[ -z $(curl -s -m 2 http://203.0.113.80/) ]]'
check "    starting it again" systemctl start vpnsuite
check "    still blocked" blocked
check "  vpnctl disconnect gets out" vpnctl disconnect
check "    direct access" sees 10.90.9.2
check "    direct DNS" resolves 203.0.113.53
check "    nothing of ours is left" restored
check "connects before a stop" vpnctl connect wg
check "  the service stops" systemctl stop vpnsuite
check "  vpn-daemon --recover gets out without it" /usr/libexec/vpnsuite/vpn-daemon --recover
check "    direct access" sees 10.90.9.2
check "    direct DNS" resolves 203.0.113.53
check "    nothing of ours is left" restored
check "    and starting the service does not block" bash -c \
    'systemctl start vpnsuite && for _ in {1..50}; do vpnctl status 2>/dev/null | grep -q ^Disconnected && exit; sleep 0.1; done; exit 1'
check "graphical program starts" bash -c 'xvfb-run -a env SLINT_BACKEND=winit-software timeout 6 vpn-gui; [[ $? == 124 ]]'

check "WireGuard connects again" vpnctl connect wg
check "remove while connected" dpkg -r vpnsuite
check "  service is gone" bash -c '! systemctl is-active vpnsuite'
check "  programs are gone" bash -c '! command -v vpnctl && [[ ! -e /usr/libexec/vpnsuite/vpn-daemon ]]'
check "  the network is as before" sees 10.90.9.2
check "  and DNS" resolves 203.0.113.53
check "  the interface is gone" bash -c '! ip link show vpnsuite0'
check "  nothing of ours is left" restored
check "  profiles are kept" test -d /var/lib/vpnsuite
check "install again" dpkg -i "$new"
check "  the profiles are still there" bash -c 'for i in {1..50}; do vpnctl profiles 2>/dev/null | grep -q kept && exit; sleep 0.1; done; exit 1'
check "  and it does not block by itself" sees 10.90.9.2
# Removed while a stopped service still holds the traffic.
check "connects once more" bash -c 'for i in {1..50}; do vpnctl connect wg 2>/dev/null && exit; sleep 0.1; done; exit 1'
check "  the service stops, and traffic stays held" bash -c 'systemctl stop vpnsuite && [[ -z $(curl -s -m 2 http://203.0.113.80/) ]]'
check "purge" dpkg --purge vpnsuite
check "  the network is as before" sees 10.90.9.2
check "  and DNS" resolves 203.0.113.53
check "  nothing of ours is left" restored
check "  nothing is left installed" bash -c '[[ -z $(dpkg-query -W -f="\${Status}" vpnsuite 2>/dev/null | grep -v "not-installed") ]]'
check "  service is gone" bash -c '! systemctl is-active vpnsuite'
check "  state is gone" test ! -e /var/lib/vpnsuite
((failed)) && journalctl -u vpnsuite --no-pager | tail -40
echo "RESULT package: $failed failed"
((failed == 0))
