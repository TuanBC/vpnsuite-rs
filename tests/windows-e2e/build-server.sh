#!/usr/bin/env bash
# Builds the VPN server that tests/windows-e2e.ps1 connects to: a small Linux machine
# for QEMU with the OpenVPN community server, WireGuard, a name server and a web
# server. Writes into DIR the kernel (vmlinuz), its file system (initrd) and the two
# client profiles (ovpn.ovpn, wg.conf). The keys in them are new every time and
# protect nothing.
#
#   KERNEL_DIR=DIR-of-scripts/fetch-test-kernel.sh tests/windows-e2e/build-server.sh DIR
#
# Needs Ubuntu with openvpn, wireguard-tools, dnsmasq-base, iproute2, busybox-static,
# openssl, cpio and zstd.
#
# The machine has the address 10.77.0.2/24 on its network card, and behind the
# tunnels 10.99.0.1, which nothing else leads to. Every name below vpn.test is
# 10.99.0.1. GET /cgi-bin/ip on port 80 answers with the address of who asks. What
# it does goes to its serial console.
set -euo pipefail
(($# == 1)) || { echo "usage: tests/windows-e2e/build-server.sh DIR" >&2; exit 2; }
: "${KERNEL_DIR:?the directory of scripts/fetch-test-kernel.sh}"
mkdir -p "$1"
out="$(cd -- "$1" && pwd)"
kernel="$(find "$KERNEL_DIR/boot" -name 'vmlinuz-*' | sort -V | tail -1)"
[[ -n "$kernel" ]] || { echo "error: no kernel in $KERNEL_DIR" >&2; exit 1; }
release="$(basename "$kernel" | sed 's/^vmlinuz-//')"
modules="$KERNEL_DIR/lib/modules/$release"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fs="$work/fs"
pki="$work/pki"
mkdir -p "$fs"/{bin,etc/e2e,modules,proc,sys,dev,run,tmp,var/log,www/cgi-bin} "$pki"

# --- Keys ---------------------------------------------------------------------
cd "$pki"
ec=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)
openssl req -x509 "${ec[@]}" -days 3 -subj /CN=e2e-ca -keyout ca.key -out ca.crt \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
for who in server client; do
    openssl req "${ec[@]}" -subj "/CN=e2e-$who" -keyout "$who.key" -out "$who.csr" 2>/dev/null
    printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%sAuth\n' "$who" >"$who.ext"
    openssl x509 -req -in "$who.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 3 \
        -extfile "$who.ext" -out "$who.crt" 2>/dev/null
done
openvpn --genkey secret tc.key
for who in server client; do
    wg genkey >"wg-$who.key"
    wg pubkey <"wg-$who.key" >"wg-$who.pub"
done
cp ca.crt server.crt server.key tc.key wg-server.key "$fs/etc/e2e/"

# --- Client profiles ------------------------------------------------------------
{
    printf '%s\n' client 'dev tun' 'proto udp' 'remote 10.77.0.2 1194' nobind 'remote-cert-tls server'
    printf '<ca>\n%s\n</ca>\n' "$(cat ca.crt)"
    printf '<cert>\n%s\n</cert>\n' "$(cat client.crt)"
    printf '<key>\n%s\n</key>\n' "$(cat client.key)"
    printf '<tls-crypt>\n%s\n</tls-crypt>\n' "$(cat tc.key)"
} >"$out/ovpn.ovpn"
cat >"$out/wg.conf" <<CONF
[Interface]
PrivateKey = $(cat wg-client.key)
Address = 10.9.0.2/32
DNS = 10.9.0.1, vpn.test

[Peer]
PublicKey = $(cat wg-server.pub)
Endpoint = 10.77.0.2:51820
AllowedIPs = 10.9.0.0/24, 10.99.0.0/24
PersistentKeepalive = 15
CONF

# --- The server's configuration ---------------------------------------------------
cat >"$fs/etc/e2e/openvpn.conf" <<'CONF'
port 1194
proto udp
dev tun0
dev-type tun
topology subnet
server 10.8.0.0 255.255.255.0
ca /etc/e2e/ca.crt
cert /etc/e2e/server.crt
key /etc/e2e/server.key
dh none
tls-crypt /etc/e2e/tc.key
keepalive 5 30
# A split tunnel: one test network, and one domain whose names the VPN answers.
push "route 10.99.0.0 255.255.255.0"
push "dhcp-option DNS 10.8.0.1"
push "dhcp-option DOMAIN vpn.test"
verb 3
CONF
cat >"$fs/etc/e2e/wg.conf" <<CONF
[Interface]
PrivateKey = $(cat wg-server.key)
ListenPort = 51820

[Peer]
PublicKey = $(cat wg-client.pub)
AllowedIPs = 10.9.0.2/32
CONF
cat >"$fs/www/cgi-bin/ip" <<'CGI'
#!/bin/busybox sh
printf 'Content-Type: text/plain\r\n\r\n%s\n' "$REMOTE_ADDR"
CGI
chmod +x "$fs/www/cgi-bin/ip"
# "off": the server is lost to its VPN clients, as nothing it sends from its VPN
# ports leaves any more. "on" undoes that. The web server stays, to be told so.
cat >"$fs/www/cgi-bin/link" <<'CGI'
#!/bin/busybox sh
rules() {
    for port in 1194 51820; do
        /bin/ip rule "$1" pref 100 ipproto 17 sport "$port" prohibit || return 1
    done
}
while /bin/ip rule del pref 100 2>/dev/null; do :; done
case "$QUERY_STRING" in
off) rules add && answer=off || answer=failed ;;
on) answer=on ;;
*) answer=unknown ;;
esac
printf 'Content-Type: text/plain\r\n\r\n%s\n' "$answer"
CGI
chmod +x "$fs/www/cgi-bin/link"
echo 'root:x:0:0:root:/:/bin/sh' >"$fs/etc/passwd"
echo 'root:x:0:' >"$fs/etc/group"

# --- Programs, with the libraries they load ---------------------------------------
cp "$(command -v busybox)" "$fs/bin/busybox"
ln -s busybox "$fs/bin/sh"
for program in openvpn dnsmasq wg ip; do
    path="$(command -v "$program")"
    cp -L "$path" "$fs/bin/$program"
    while read -r library; do
        mkdir -p "$fs$(dirname "$library")"
        cp -L "$library" "$fs$library"
    done < <(ldd "$path" | grep -oE '/[^ ]+' )
done

# --- Kernel modules, dependencies first --------------------------------------------
[[ -f "$modules/modules.dep" ]] || depmod -b "$KERNEL_DIR" "$release"
order=()
add() {
    local name="$1" dep line file
    line="$(grep -E "/$name\.ko(\.zst)?:" "$modules/modules.dep" || true)"
    [[ -n "$line" ]] || return 0 # built in
    for dep in ${line#*:}; do
        dep="$(basename "$dep")"
        add "${dep%%.ko*}"
    done
    [[ " ${order[*]} " == *" $name "* ]] && return 0
    order+=("$name")
    file="$modules/${line%%:*}"
    if [[ "$file" == *.zst ]]; then zstd -dqc "$file"; else cat "$file"; fi >"$fs/modules/$name.ko"
}
for m in virtio_net tun wireguard; do add "$m"; done

{
    cat <<'INIT'
#!/bin/busybox sh
b=/bin/busybox
export PATH=/bin
$b mount -t proc proc /proc
$b mount -t sysfs sys /sys
$b mount -t devtmpfs dev /dev
INIT
    for m in "${order[@]}"; do echo "\$b insmod /modules/$m.ko || echo \"E2E-SERVER-FAILED: module $m\""; done
    cat <<'INIT'
fail() {
    echo "E2E-SERVER-FAILED: $*"
    $b cat /var/log/*.log 2>/dev/null
    $b sleep 3600
}
ip link set lo up
ip addr add 10.99.0.1/32 dev lo || fail "test address"
for i in 1 2 3 4 5 6 7 8 9 10; do [ -e /sys/class/net/eth0 ] && break; $b sleep 1; done
ip addr add 10.77.0.2/24 dev eth0 && ip link set eth0 up || fail "network card"
$b mkdir -p /dev/net
[ -e /dev/net/tun ] || $b mknod /dev/net/tun c 10 200
ip link add wg0 type wireguard && wg setconf wg0 /etc/e2e/wg.conf &&
    ip addr add 10.9.0.1/24 dev wg0 && ip link set wg0 up || fail "WireGuard"
openvpn --config /etc/e2e/openvpn.conf --log /var/log/openvpn.log --daemon || fail "OpenVPN did not start"
i=0
until $b grep -q "Initialization Sequence Completed" /var/log/openvpn.log 2>/dev/null; do
    i=$((i + 1))
    [ "$i" -lt 120 ] || fail "OpenVPN did not finish starting"
    $b sleep 1
done
dnsmasq --user=root --group=root --pid-file=/tmp/dnsmasq.pid --no-resolv --no-hosts --log-queries --log-facility=/var/log/dnsmasq.log \
    --bind-dynamic --listen-address=10.8.0.1,10.9.0.1 --address=/vpn.test/10.99.0.1 || fail "name server"
$b httpd -p 0.0.0.0:80 -h /www -vv 2>/var/log/httpd.log || fail "web server"
: >>/var/log/httpd.log
echo "E2E-SERVER-READY"
exec $b tail -n +1 -F /var/log/openvpn.log /var/log/dnsmasq.log /var/log/httpd.log
INIT
} >"$fs/init"
chmod +x "$fs/init"

cp "$kernel" "$out/vmlinuz"
chmod 644 "$out/vmlinuz"
(cd "$fs" && find . | cpio -o -H newc --quiet -R 0:0 | gzip -6) >"$out/initrd"
ls -l "$out"
