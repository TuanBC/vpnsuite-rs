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
install -m 0644 "$SCRIPT_DIR/$PKG.desktop" "$STAGE/usr/share/applications/$PKG.desktop"
install -m 0644 "$SCRIPT_DIR/$PKG.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/$PKG.svg"

mkdir -p "$STAGE/usr/share/doc/$PKG" "$STAGE/usr/share/lintian/overrides"
# Debian systems have the text of the GPL; packages refer to it.
{
    printf 'VPN Suite is licensed under GPL-3.0-only, with the additional permission below.\n'
    printf 'The text of the GPL is in /usr/share/common-licenses/GPL-3.\n\n'
    cat "$REPO_DIR/LICENSE-EXCEPTION.md"
} >"$STAGE/usr/share/doc/$PKG/copyright"
chmod 0644 "$STAGE/usr/share/doc/$PKG/copyright"
# Debian wants a changelog of its own form; ours comes with it.
printf '%s (%s) stable; urgency=medium\n\n  * See CHANGELOG.md.gz.\n\n -- The vpnsuite authors <root@localhost>  %s\n' \
    "$PKG" "$VERSION" "$(date -R)" | gzip -9n >"$STAGE/usr/share/doc/$PKG/changelog.gz"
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
Depends: $LINKED, iproute2, systemd, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxkbcommon0, libxkbcommon-x11-0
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

if [ "$1" = "configure" ]; then
    systemctl enable vpnsuite.service || true
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        # Also on upgrades. The daemon restores the network when it stops.
        systemctl restart vpnsuite.service || true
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
    rm -rf /var/lib/vpnsuite
fi

exit 0
POSTRM

chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
dpkg-deb --build --root-owner-group "$STAGE" "$DEB"
printf '%s\n' "built $DEB"
