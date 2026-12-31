#!/usr/bin/env bash
# Runs ovpn3-engine.exe under Wine against the lab's real OpenVPN server, with a
# stand-in for wintun.dll. This covers the protocol, the connection and our tun
# client. It covers neither the Wintun driver nor how Windows treats privileges.
#
# Needs root, wine64, g++-mingw-w64-x86-64-posix and scripts/build-engine-windows.sh.
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
root="$here/../.."
engine="${ENGINE:-$root/engine/build/windows/ovpn3-engine.exe}"
if [[ "${1:-}" != inside ]]; then
    # Private mounts, processes and network, as in tests/integration.sh.
    exec unshare --mount --pid --net --fork --mount-proc bash -c '
        mkdir -p /etc/netns && mount -t tmpfs tmpfs /etc/netns && mount -t tmpfs tmpfs /run &&
        mkdir /run/netns && ip link set lo up && exec "$0" inside' "${BASH_SOURCE[0]}"
fi

work="$(mktemp -d)"
trap '"$root/tests/lab/lab.sh" down >/dev/null 2>&1; rm -rf "$work"' EXIT
cp "$engine" "$work/"
x86_64-w64-mingw32-gcc -shared -O2 -o "$work/wintun.dll" "$here/fake-wintun.c" -lws2_32
"$root/tests/lab/lab.sh" up >/dev/null 2>&1 || { echo "cannot start the lab"; exit 1; }
sed 's/^auth-user-pass .*/auth-user-pass/; s/^dev .*//' /run/ovpn-lab/profiles/full.ovpn >"$work/full.ovpn"

wine=(env -i HOME="$work" PATH=/usr/bin:/bin WINEPREFIX="$work/wine" WINEDEBUG=-all)
# Also prepares Wine's directory. In the same namespace as the test, because Wine's
# server process, which opens the sockets, lives on.
ip netns exec ovl-client "${wine[@]}" wine "$work/ovpn3-engine.exe" --version 2>/dev/null
# The port of the stand-in has to survive "env -i".
cat >"$work/engine" <<RUN
#!/bin/sh
exec ${wine[*]@Q} FAKE_WINTUN_PORT="\$FAKE_WINTUN_PORT" wine "$work/ovpn3-engine.exe" vpnsuite0 --keep-administrator 2>>"$work/errors"
RUN
chmod +x "$work/engine"
ip netns exec ovl-client python3 -I "$here/drive.py" "$work/full.ovpn" "$work/engine"
