#!/usr/bin/env bash
# Test the installed .rpm on Fedora: the service under systemd, the end-to-end tests
# against its programs, and removing it. Changes the machine it runs on, so it only
# runs in the container that tests/rpm/run.sh starts, which has no network.
set -uo pipefail
[[ -e /.dockerenv || -e /run/.containerenv ]] || { echo "run this through tests/rpm/run.sh"; exit 2; }
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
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
rpms=("$root"/dist/release/vpnsuite-*.rpm)
[[ -f "${rpms[0]}" ]] || { echo "there is no .rpm in dist/release"; exit 1; }
for _ in {1..100}; do
    [[ "$(systemctl is-system-running 2>/dev/null)" =~ ^(running|degraded)$ ]] && break
    sleep 0.2
done

# Docker mounts this file in; a real system can replace it, and so can the VPN.
umount /etc/resolv.conf 2>/dev/null
echo "nameserver 10.90.9.1" >/etc/resolv.conf

# The image leaves out manual pages and documentation; a real system does not.
check "installs, with everything it needs present" dnf install -y --disablerepo='*' --setopt=tsflags= "${rpms[0]}"
check "  the service starts" systemctl is-active vpnsuite
check "  and starts at boot" systemctl is-enabled vpnsuite
check "  the group and the helper account exist" bash -c 'getent group vpnsuite && getent passwd vpnsuite-engine'
check "  the group owns the socket" bash -c '[[ $(stat -c %G:%a /run/vpnsuite/daemon.sock) == vpnsuite:660 ]]'
check "  vpnctl reaches it" bash -c 'vpnctl status | grep -q Disconnected'
check "  a user outside the group is refused" bash -c 'useradd -m alice && ! runuser -u alice -- vpnctl status'
check "  manual pages and completions" bash -c \
    'test -s /usr/share/man/man1/vpnctl.1.gz && test -s /usr/share/bash-completion/completions/vpnctl'
check "  the notices name the libraries" grep -q "OpenVPN 3 Core" /usr/share/doc/vpnsuite/THIRD-PARTY-NOTICES
check "  the example unit is valid" bash -c \
    'systemd-analyze verify "/usr/share/doc/vpnsuite/examples/vpnsuite-connect@.service"'

# The end-to-end tests, with the installed programs.
bin="$(mktemp -d)"
ln -s /usr/bin/vpnctl /usr/libexec/vpnsuite/vpn-daemon /usr/libexec/vpnsuite/wg-userspace "$bin/"
ln -s "$root/dist/rpm-test/examples" "$bin/examples"
check "end-to-end tests" env VPNSUITE_STRICT="${VPNSUITE_STRICT:-1}" BIN_DIR="$bin" \
    ENGINE=/usr/libexec/vpnsuite/ovpn3-engine "$root/tests/integration.sh"
grep -E "^(RESULT|FAIL)" /tmp/out

# The sandboxed service itself, with a server on the other side of a virtual cable.
"$root/tests/lab/lab.sh" up >/dev/null 2>&1
ip link add up0 type veth peer name to-host netns ovl-inet
ip addr add 10.90.9.2/24 dev up0 && ip link set up0 up && ip route add default via 10.90.9.1
ip -n ovl-inet addr add 10.90.9.1/24 dev to-host && ip -n ovl-inet link set to-host up
web() { curl -s -m 2 --noproxy '*' http://203.0.113.80/; }
# shellcheck disable=SC2053 # the pattern is meant to match as a glob
sees() { for _ in {1..30}; do [[ "$(web)" == $1 ]] && return; sleep 0.2; done; web; return 1; }
check "the service imports a profile" vpnctl import /run/ovpn-lab/profiles/full.ovpn
check "  and connects" bash -c 'echo test | vpnctl connect full -u test --password-stdin'
check "  traffic uses the tunnel" sees '10.8.0.*'
check "  its packet filter is in place" nft list table inet vpnsuite
pid="$(systemctl show -p MainPID --value vpnsuite)"
check "installing again while connected" rpm -U --replacepkgs "${rpms[0]}"
check "  does not restart the service" bash -c "[[ \$(systemctl show -p MainPID --value vpnsuite) == $pid ]]"
check "  and the tunnel stays" sees '10.8.0.*'
check "remove while connected" dnf remove -y --disablerepo='*' vpnsuite
check "  service and programs are gone" bash -c '! systemctl is-active vpnsuite && [[ ! -e /usr/bin/vpnctl ]]'
check "  the network is as before" sees 10.90.9.2
check "  none of our routes are left" bash -c '[[ -z $(ip route show proto 157; ip -6 route show proto 157) ]]'
check "  nor the packet filter" bash -c '! nft list table inet vpnsuite'
check "  profiles are kept" bash -c 'ls /var/lib/vpnsuite/*/*.json /var/lib/vpnsuite/*.json 2>/dev/null | grep -q .'
"$root/tests/lab/lab.sh" down >/dev/null 2>&1
((failed)) && journalctl -u vpnsuite --no-pager | tail -40
echo "RESULT rpm: $failed failed"
((failed == 0))
