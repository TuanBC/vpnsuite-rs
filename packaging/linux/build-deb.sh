#!/bin/sh
# Build vpnsuite_<version>_<arch>.deb from already-built release binaries.
#
# Usage: packaging/linux/build-deb.sh
# Environment overrides:
#   ENGINE_BIN  path to the ovpn3-engine binary (default: engine/build/engine/ovpn3-engine)
#   TARGET_DIR  cargo target directory        (default: target)
#   OUT_DIR     output directory              (default: dist)
#
# Prerequisites: cargo build --release --workspace; dpkg-deb.

set -eu
umask 022 # the modes of the directories in the package must not depend on the builder

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)

ENGINE_BIN=${ENGINE_BIN:-$REPO_DIR/engine/build/engine/ovpn3-engine}
TARGET_DIR=${TARGET_DIR:-$REPO_DIR/target}
OUT_DIR=${OUT_DIR:-$REPO_DIR/dist}
mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)
REL_DIR=$TARGET_DIR/release

VERSION=${VERSION:-$("$REPO_DIR/scripts/version.sh")}
ARCH=$(dpkg --print-architecture)
PKG=vpnsuite
STAGE=$OUT_DIR/stage-$PKG
DEB=$OUT_DIR/${PKG}_${VERSION}_${ARCH}.deb

die() {
    printf '%s\n' "build-deb.sh: error: $*" >&2
    exit 1
}

require_file() {
    [ -f "$1" ] || die "missing $1 (build it first; see the header of this script)"
}

require_file "$REL_DIR/vpn-daemon"
require_file "$REL_DIR/vpn-gui"
require_file "$REL_DIR/vpnctl"
require_file "$REL_DIR/wg-userspace"
require_file "$ENGINE_BIN"
[ -n "$VERSION" ] || die "could not read version from Cargo.toml"

rm -rf "$STAGE"
mkdir -p "$STAGE/DEBIAN" \
    "$STAGE/usr/libexec/$PKG" \
    "$STAGE/usr/bin" \
    "$STAGE/lib/systemd/system" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps"

install -m 0755 "$REL_DIR/vpn-daemon" "$STAGE/usr/libexec/$PKG/vpn-daemon"
install -m 0755 "$REL_DIR/wg-userspace" "$STAGE/usr/libexec/$PKG/wg-userspace"
install -m 0755 "$ENGINE_BIN" "$STAGE/usr/libexec/$PKG/ovpn3-engine"
strip --strip-unneeded "$STAGE/usr/libexec/$PKG/ovpn3-engine" # cargo strips the others
install -m 0755 "$REL_DIR/vpn-gui" "$STAGE/usr/bin/vpn-gui"
install -m 0755 "$REL_DIR/vpnctl" "$STAGE/usr/bin/vpnctl"
install -m 0644 "$SCRIPT_DIR/$PKG.service" "$STAGE/lib/systemd/system/$PKG.service"
# For the same reason as in postinst: no unattended restarts after library updates.
mkdir -p "$STAGE/etc/needrestart/conf.d"
printf '%s\n' '$nrconf{override_rc}{qr(^vpnsuite\.service$)} = 0;' >"$STAGE/etc/needrestart/conf.d/$PKG.conf"
printf '/etc/needrestart/conf.d/%s.conf\n' "$PKG" >"$STAGE/DEBIAN/conffiles"
install -m 0644 "$SCRIPT_DIR/$PKG.desktop" "$STAGE/usr/share/applications/$PKG.desktop"
install -m 0644 "$SCRIPT_DIR/$PKG.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/$PKG.svg"

mkdir -p "$STAGE/usr/share/doc/$PKG" "$STAGE/usr/share/lintian/overrides"
# Manual pages and shell completions, from the program itself.
mkdir -p "$STAGE/usr/share/man/man1" "$STAGE/usr/share/bash-completion/completions" \
    "$STAGE/usr/share/zsh/vendor-completions" "$STAGE/usr/share/fish/vendor_completions.d"
"$REL_DIR/vpnctl" man-pages "$STAGE/usr/share/man/man1"
gzip -9n "$STAGE"/usr/share/man/man1/*.1
"$REL_DIR/vpnctl" completions bash >"$STAGE/usr/share/bash-completion/completions/vpnctl"
"$REL_DIR/vpnctl" completions zsh >"$STAGE/usr/share/zsh/vendor-completions/_vpnctl"
"$REL_DIR/vpnctl" completions fish >"$STAGE/usr/share/fish/vendor_completions.d/vpnctl.fish"
chmod 0644 "$STAGE"/usr/share/man/man1/* "$STAGE/usr/share/bash-completion/completions/vpnctl" \
    "$STAGE/usr/share/zsh/vendor-completions/_vpnctl" "$STAGE/usr/share/fish/vendor_completions.d/vpnctl.fish"
# Not installed as a unit: connecting by itself is for the administrator to turn on.
install -D -m 0644 "$SCRIPT_DIR/examples/$PKG-connect@.service" "$STAGE/usr/share/doc/$PKG/examples/$PKG-connect@.service"
# Debian systems have the text of the GPL; packages refer to it.
{
    printf 'VPN Suite is licensed under GPL-3.0-only, with the additional permission below.\n'
    printf 'The text of the GPL is in /usr/share/common-licenses/GPL-3.\n\n'
    cat "$REPO_DIR/LICENSE-EXCEPTION.md"
} >"$STAGE/usr/share/doc/$PKG/copyright"
chmod 0644 "$STAGE/usr/share/doc/$PKG/copyright"
# Debian wants a changelog of its own form; ours comes with it.
printf '%s (%s) stable; urgency=medium\n\n  * See CHANGELOG.md.gz.\n\n -- The vpnsuite authors <root@localhost>  %s\n' \
    "$PKG" "$VERSION" "$(date -u -R ${SOURCE_DATE_EPOCH:+-d "@$SOURCE_DATE_EPOCH"})" | gzip -9n >"$STAGE/usr/share/doc/$PKG/changelog.gz"
gzip -9nc "$REPO_DIR/CHANGELOG.md" >"$STAGE/usr/share/doc/$PKG/CHANGELOG.md.gz"
chmod 0644 "$STAGE/usr/share/doc/$PKG/changelog.gz" "$STAGE/usr/share/doc/$PKG/CHANGELOG.md.gz"
install -m 0644 "$SCRIPT_DIR/$PKG.lintian-overrides" "$STAGE/usr/share/lintian/overrides/$PKG"
install -m 0644 "$REPO_DIR/engine/LICENSE" "$STAGE/usr/share/doc/$PKG/ovpn3-engine-LICENSE"
# The licences of the libraries inside the programs.
"$REPO_DIR/scripts/notices.sh" "$STAGE/usr/share/doc/$PKG/THIRD-PARTY-NOTICES" linux
gzip -9n "$STAGE/usr/share/doc/$PKG/THIRD-PARTY-NOTICES"
chmod 0644 "$STAGE/usr/share/doc/$PKG/THIRD-PARTY-NOTICES.gz"

# Linked libraries, found by dpkg-shlibdeps. It insists on a debian/control file.
SHLIBS=$(mktemp -d)
mkdir "$SHLIBS/debian"
printf 'Source: %s\n\nPackage: %s\nArchitecture: any\n' "$PKG" "$PKG" >"$SHLIBS/debian/control"
LINKED=$(cd "$SHLIBS" && dpkg-shlibdeps -O "$REL_DIR/vpn-daemon" "$REL_DIR/vpn-gui" "$REL_DIR/vpnctl" "$REL_DIR/wg-userspace" "$ENGINE_BIN" |
    sed -n 's/^shlibs:Depends=//p')
rm -rf "$SHLIBS"
[ -n "$LINKED" ] || die "could not determine library dependencies"

cat > "$STAGE/DEBIAN/control" <<CONTROL
Package: $PKG
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: The vpnsuite authors <root@localhost>
Depends: $LINKED, ca-certificates, iproute2, nftables, systemd, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0
Recommends: xdg-desktop-portal, gnome-keyring | kwalletmanager
Description: desktop VPN client for OpenVPN and WireGuard with pause and resume
 Privileged daemon (vpn-daemon) run by systemd, the ovpn3-engine tunnel
 engine, the Slint GUI (vpn-gui) and the vpnctl command-line client.
CONTROL

cat > "$STAGE/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e

if ! getent group vpnsuite >/dev/null; then
    groupadd --system vpnsuite
fi

# The protocol helpers run as this account. It owns nothing.
if ! getent passwd vpnsuite-engine >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vpnsuite-engine
fi

# The account behind "sudo apt install" or pkexec, if there is one besides root.
installing_user() {
    user=${SUDO_USER:-}
    if [ -z "$user" ] && [ -n "${PKEXEC_UID:-}" ]; then
        user=$(getent passwd "$PKEXEC_UID" | cut -d: -f1)
    fi
    [ -n "$user" ] && [ "$user" != root ] && getent passwd "$user" >/dev/null && printf '%s' "$user"
}

# Who may control the VPN. As on Windows, whoever installs it may, and is told.
# Only at the first installation, so that taking somebody out again lasts.
if [ "$1" = "configure" ] && [ -z "${2:-}" ]; then
    if name=$(installing_user) && usermod -aG vpnsuite "$name"; then
        echo "vpnsuite: $name may now control the VPN. Sign out and in again first."
        echo "vpnsuite: to take that back: sudo gpasswd -d $name vpnsuite"
    else
        echo "vpnsuite: nobody but root may control the VPN yet. To let someone:"
        echo "vpnsuite:     sudo usermod -aG vpnsuite NAME"
        echo "vpnsuite: then they sign out and in again."
    fi
fi

# The packet filter is there while traffic is protected. Versions before it show
# that only in their status, which also names a pause that ends by itself.
protecting() {
    nft list table inet vpnsuite >/dev/null 2>&1 ||
        vpnctl status 2>/dev/null | grep -qE '^(Connecting|Connected|Reconnecting|Blocked)( |$)|Resumes *in '
}

if [ "$1" = "configure" ]; then
    systemctl enable vpnsuite.service || true
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        # Also on upgrades. But the daemon opens the network when it stops, which
        # only Disconnect and Pause may do while the VPN protects it.
        if systemctl is-active --quiet vpnsuite.service && protecting; then
            echo "vpnsuite: not restarted, because the VPN is protecting your traffic."
            echo "vpnsuite: to use the new version, disconnect and run: systemctl restart vpnsuite"
        else
            systemctl restart vpnsuite.service || true
        fi
    fi
fi

exit 0
POSTINST

cat > "$STAGE/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
    if [ -d /run/systemd/system ]; then
        systemctl stop vpnsuite.service || true
        systemctl disable vpnsuite.service || true
    fi
    # A service that stopped cleanly left nothing. After a crash, this puts back
    # routes, DNS and the filter from its journal, while the program is there.
    /usr/libexec/vpnsuite/vpn-daemon --recover || true
    # Should that fail, the network must not stay blocked.
    nft delete table inet vpnsuite 2>/dev/null || true
    ip route flush proto 157 2>/dev/null || true
    ip -6 route flush proto 157 2>/dev/null || true
fi

exit 0
PRERM

cat > "$STAGE/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
set -e

if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
if [ "$1" = "purge" ]; then
    # If DNS could not be restored, the journal has the only copies of the original.
    if head -n 1 /etc/resolv.conf 2>/dev/null | grep -q '^# Generated by vpnsuite '; then
        echo "vpnsuite: /etc/resolv.conf is still the VPN's. The original is kept in /var/lib/vpnsuite/journal.json"
        find /var/lib/vpnsuite -mindepth 1 -maxdepth 1 ! -name 'journal.json*' -exec rm -rf {} + 2>/dev/null || true
    else
        rm -rf /var/lib/vpnsuite
    fi
fi

exit 0
POSTRM

chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
dpkg-deb --build --root-owner-group "$STAGE" "$DEB"
printf '%s\n' "built $DEB"
