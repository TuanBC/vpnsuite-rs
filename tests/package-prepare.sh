#!/usr/bin/env bash
# Runs in the virtual machine before systemd starts; see tests/package.sh.
# dist/extra may hold packages that the host lacks, such as systemd-resolved.
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
dpkg -i "$root"/dist/extra/*.deb "$root"/dist/ovpn-pause_*.deb 2>&1 | grep -iE "error|cannot|depend"
rm -f /etc/resolv.conf && ln -s ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
systemctl enable systemd-resolved 2>/dev/null
true
