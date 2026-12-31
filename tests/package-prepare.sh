#!/usr/bin/env bash
# Runs in the virtual machine before systemd starts; see tests/package.sh. It
# installs the version to upgrade from: the .deb in dist/previous, as
# scripts/previous-release.sh leaves it, or else the new one with a lower number.
# dist/extra may hold packages that the host lacks, such as systemd-resolved.
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
first() { local file; for file in "$@"; do [[ -f "$file" ]] && echo "$file" && return; done; }
new="$(first "$root"/dist/release/vpnsuite_*.deb "$root"/dist/vpnsuite_*.deb)"
[[ -n "$new" ]] || { echo "there is no .deb in dist: error"; exit 1; }
previous="$(first "$root"/dist/previous/*.deb)"
if [[ -z "$previous" ]]; then
    previous=/root/vpnsuite-previous.deb
    dpkg-deb -R "$new" /root/previous
    sed -i 's/^Version: .*/Version: 0.0.1~previous/' /root/previous/DEBIAN/control
    dpkg-deb --root-owner-group --build /root/previous "$previous" >/dev/null
fi
# tests/package.sh upgrades to this one.
printf '%s\n' "$new" >/root/vpnsuite-new
for package in "$root"/dist/extra/*.deb "$previous"; do
    [[ -f "$package" ]] && dpkg -i "$package" | grep -iE "error|cannot|depend"
done
rm -f /etc/resolv.conf && ln -s ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
systemctl enable systemd-resolved 2>/dev/null
true
