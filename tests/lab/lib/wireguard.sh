#!/usr/bin/env bash
# WireGuard server "wg" on 198.51.100.10:51820, tunnel 10.8.4.0/24. Uses the
# kernel if it supports WireGuard, else the project's wg-userspace program.
# Sourced by lab.sh.

WG_DEV=ovs-wg
WG_USERSPACE="${WG_USERSPACE:-$LAB_ROOT/../../target/release/wg-userspace}"

wg_write_config() {
  local dir=$LAB_DIR/wg name
  mkdir -p "$dir"
  chmod 700 "$dir"
  for name in server client; do
    wg genkey >"$dir/$name.key"
    wg pubkey <"$dir/$name.key" >"$dir/$name.pub"
  done
  wg genpsk >"$dir/psk"
  cat >"$dir/server.conf" <<EOF
[Interface]
PrivateKey = $(<"$dir/server.key")
ListenPort = 51820
[Peer]
PublicKey = $(<"$dir/client.pub")
PresharedKey = $(<"$dir/psk")
AllowedIPs = 10.8.4.2/32, fd08:4::2/128
EOF
  cat >"$LAB_DIR/profiles/wg.conf" <<EOF
[Interface]
PrivateKey = $(<"$dir/client.key")
Address = 10.8.4.2/24, fd08:4::2/64
DNS = 10.8.0.1
PostUp = touch /tmp/ovl-hook-ran

[Peer]
PublicKey = $(<"$dir/server.pub")
PresharedKey = $(<"$dir/psk")
Endpoint = 198.51.100.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
EOF
}

wg_start() {
  local pid
  wg_stop
  if ip -n "$NS_INET" link add "$WG_DEV" type wireguard 2>/dev/null; then
    log "server wg uses the kernel"
  else
    # boringtun insists on an IPv6 socket.
    ((LAB_IPV6)) || { log "no WireGuard server: this kernel has neither WireGuard nor IPv6"; return 1; }
    [[ -x $WG_USERSPACE ]] || { log "no WireGuard in the kernel and $WG_USERSPACE is not built"; return 1; }
    # setsid: keep it when the shell that started it ends. It dies with its
    # parent, so a small shell stays as the parent.
    setsid ip netns exec "$NS_INET" bash -c 'echo $$ >"$1"; "$2" "$3" 0 0; :' _ \
      "$(pidfile server-wg)" "$WG_USERSPACE" "$WG_DEV" >"$LAB_DIR/logs/server-wg.log" 2>&1 &
    wait_until 5 ip netns exec "$NS_INET" wg show "$WG_DEV" >/dev/null 2>&1 || die "user-space WireGuard did not start"
    pid=$(<"$(pidfile server-wg)")
    log "server wg runs in user space (pid $pid)"
  fi
  ip netns exec "$NS_INET" wg setconf "$WG_DEV" "$LAB_DIR/wg/server.conf"
  ip -n "$NS_INET" addr add 10.8.4.1/24 dev "$WG_DEV"
  if ((LAB_IPV6)); then ip -n "$NS_INET" addr add fd08:4::1/64 dev "$WG_DEV" nodad; fi
  ip -n "$NS_INET" link set "$WG_DEV" up
}

wg_stop() {
  local pf
  pf=$(pidfile server-wg)
  if [[ -s $pf ]]; then
    pkill -KILL -P "$(<"$pf")" 2>/dev/null || true
    rm -f "$pf"
  fi
  ip -n "$NS_INET" link del "$WG_DEV" 2>/dev/null || true
}
