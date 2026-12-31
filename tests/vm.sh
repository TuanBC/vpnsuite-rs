#!/usr/bin/env bash
# Run a command (default: the integration tests) as root in a throwaway virtual
# machine that sees this machine's files read-only. For hosts whose kernel lacks
# IPv6 or WireGuard. Works without KVM, only slower.
#
#   KERNEL_DIR=DIR tests/vm.sh [--systemd] [COMMAND...]
#
# --systemd boots systemd first and runs the command as a unit. PREPARE names a
# script to run before that, for example to install packages. Only the services
# that VPN Suite needs are started, not all that the host would start: a CI runner
# has services that wait for a network, which the machine does not have.
#
# Set WG_DRIVER=userspace to test WireGuard without the kernel module.
# VPNSUITE_STRICT, as for tests/integration.sh, is passed on.
#
# KERNEL_DIR holds boot/vmlinuz-* and lib/modules/*, for example Ubuntu's
# linux-image and linux-modules packages unpacked with `dpkg-deb -x`.
# Needs qemu-system-x86_64, a static busybox, cpio and zstd.
set -euo pipefail

systemd=0
[[ "${1:-}" == --systemd ]] && systemd=1 && shift

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
kernel_dir="${KERNEL_DIR:-/}"
kernel="$(find "$kernel_dir/boot" -name 'vmlinuz-*' | sort -V | tail -1)"
modules="$kernel_dir/lib/modules/$(basename "$kernel" | sed 's/^vmlinuz-//')"
(($#)) || set -- "$root/tests/integration.sh"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/fs/"{bin,modules,host,rw,new,proc,sys,dev}
cp "$(command -v busybox)" "$work/fs/bin/busybox"

# Modules in load order, dependencies first.
order=()
add() {
    local name="$1" dep line
    line="$(grep -E "/$name\.ko(\.zst)?:" "$modules/modules.dep" || true)"
    [[ -n "$line" ]] || return 0 # built in
    for dep in ${line#*:}; do
        dep="$(basename "$dep")"
        add "${dep%%.ko*}"
    done
    [[ " ${order[*]} " == *" $name "* ]] && return 0
    order+=("$name")
    local file="$modules/${line%%:*}"
    if [[ "$file" == *.zst ]]; then zstd -dqc "$file"; else cat "$file"; fi >"$work/fs/modules/$name.ko"
}
[[ -f "$modules/modules.dep" ]] || depmod -b "$kernel_dir" "$(basename "$modules")"
for m in 9pnet_virtio 9p overlay veth bridge tun wireguard nf_tables nft_reject_inet br_netfilter; do add "$m"; done

{
    # shellcheck disable=SC2016 # expands inside the machine
    echo '#!/bin/busybox sh'
    # shellcheck disable=SC2016
    echo 'b=/bin/busybox; $b mount -t proc proc /proc; $b mount -t sysfs sys /sys; $b mount -t devtmpfs dev /dev'
    for m in "${order[@]}"; do echo "\$b insmod /modules/$m.ko || echo \"cannot load $m\""; done
    cat <<'INIT'
$b mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=262144,cache=loose host /host
$b mount -t tmpfs tmpfs /rw; $b mkdir /rw/up /rw/work
$b mount -t overlay -o lowerdir=/host,upperdir=/rw/up,workdir=/rw/work overlay /new
$b mount -t proc proc /new/proc; $b mount -t sysfs sys /new/sys; $b mount --move /dev /new/dev
$b mkdir -p /new/dev/pts; $b mount -t devpts devpts /new/dev/pts
$b ln -s /proc/self/fd /new/dev/fd # for <(...) in the tests
$b mount -t tmpfs tmpfs /new/run; $b mount -t tmpfs tmpfs /new/tmp; $b cp /vm-* /new/tmp/
$b ip link set lo up
[ -e /systemd ] && $b chroot /new /bin/bash /tmp/vm-boot && exec $b chroot /new /sbin/init
$b chroot /new /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root IN_VM=1 /bin/bash /tmp/vm-command
echo "VM-EXIT $?"
$b poweroff -f
INIT
} >"$work/fs/init"
# The command travels in the initramfs because the host's files are read-only.
printf 'export WG_DRIVER=%q VPNSUITE_STRICT=%q; cd %q && exec %s\n' "${WG_DRIVER:-auto}" "${VPNSUITE_STRICT:-}" \
    "$root" "$(printf '%q ' "$@")" >"$work/fs/vm-command"
if ((systemd)); then
    touch "$work/fs/systemd"
    cat >"$work/fs/vm-boot" <<BOOT
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cp /tmp/vm-command /root/vm-command # systemd mounts a new /tmp
: >/etc/fstab # the disks of the host are not here
cd $(printf '%q' "$root")
${PREPARE:+bash $PREPARE}
cat >/etc/systemd/system/vm-test.target <<UNIT
[Unit]
Requires=basic.target
Wants=dbus.service systemd-resolved.service vpnsuite.service vm-command.service
After=basic.target
UNIT
cat >/etc/systemd/system/vm-command.service <<UNIT
[Unit]
After=basic.target dbus.service systemd-resolved.service vpnsuite.service
[Service]
Type=oneshot
Environment=IN_VM=1 HOME=/root
ExecStart=/bin/bash -c 'bash /root/vm-command; echo "VM-EXIT \\\$?"; systemctl poweroff -ff'
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
UNIT
systemctl mask serial-getty@ttyS0.service getty@tty1.service >/dev/null 2>&1
true
BOOT
fi
chmod +x "$work/fs/init"
(cd "$work/fs" && find . | cpio -o -H newc --quiet | gzip -1) >"$work/initrd"

# shellcheck disable=SC2054 # commas belong to the option
accel=(-accel tcg,thread=multi -cpu max)
[[ -w /dev/kvm ]] && accel=(-accel kvm -cpu host)
cmdline="console=ttyS0 quiet panic=-1 loglevel=3"
((systemd)) && cmdline+=" systemd.unit=vm-test.target"
qemu-system-x86_64 "${accel[@]}" -smp "$(nproc)" -m 3G -nographic -no-reboot -nic none \
    -kernel "$kernel" -initrd "$work/initrd" -append "$cmdline" \
    -virtfs local,path=/,mount_tag=host,security_model=none,readonly=on,multidevs=remap |
    stdbuf -o0 tr -d '\r' | tee "$work/console"
grep -q '^VM-EXIT 0$' "$work/console"
