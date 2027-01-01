#!/bin/sh
# Build vpnsuite-<version>.<dist>.<arch>.rpm from already-built release binaries, on
# Fedora. The same files as build-deb.sh puts into the .deb.
#
# Usage: packaging/linux/build-rpm.sh
# Environment overrides:
#   ENGINE_BIN  path to the ovpn3-engine binary (default: engine/build/engine/ovpn3-engine)
#   TARGET_DIR  cargo target directory        (default: target)
#   OUT_DIR     output directory              (default: dist)
#
# Prerequisites: cargo build --release --workspace; rpmbuild (rpm-build).

set -eu
umask 022

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH='' cd -- "$SCRIPT_DIR/../.." && pwd)

ENGINE_BIN=${ENGINE_BIN:-$REPO_DIR/engine/build/engine/ovpn3-engine}
TARGET_DIR=${TARGET_DIR:-$REPO_DIR/target}
OUT_DIR=${OUT_DIR:-$REPO_DIR/dist}
mkdir -p "$OUT_DIR"
OUT_DIR=$(cd "$OUT_DIR" && pwd)
REL_DIR=$TARGET_DIR/release

VERSION=${VERSION:-$("$REPO_DIR/scripts/version.sh")}
PKG=vpnsuite

die() {
    printf '%s\n' "build-rpm.sh: error: $*" >&2
    exit 1
}

for file in "$REL_DIR/vpn-daemon" "$REL_DIR/vpn-gui" "$REL_DIR/vpnctl" "$REL_DIR/wg-userspace" "$ENGINE_BIN"; do
    [ -f "$file" ] || die "missing $file (build it first; see the header of this script)"
done

TOP=$(mktemp -d)
trap 'rm -rf "$TOP"' EXIT
STAGE=$TOP/stage

# DESTINATION SOURCE [MODE]
put() {
    install -D -m "${3:-0644}" "$2" "$STAGE$1"
}
put /usr/libexec/$PKG/vpn-daemon "$REL_DIR/vpn-daemon" 0755
put /usr/libexec/$PKG/wg-userspace "$REL_DIR/wg-userspace" 0755
put /usr/libexec/$PKG/ovpn3-engine "$ENGINE_BIN" 0755
strip --strip-unneeded "$STAGE/usr/libexec/$PKG/ovpn3-engine" # cargo strips the others
put /usr/bin/vpn-gui "$REL_DIR/vpn-gui" 0755
put /usr/bin/vpnctl "$REL_DIR/vpnctl" 0755
put /usr/lib/systemd/system/$PKG.service "$SCRIPT_DIR/$PKG.service"
put /usr/share/applications/$PKG.desktop "$SCRIPT_DIR/$PKG.desktop"
put /usr/share/icons/hicolor/scalable/apps/$PKG.svg "$SCRIPT_DIR/$PKG.svg"

mkdir -p "$STAGE/usr/share/man/man1" "$STAGE/usr/share/bash-completion/completions" \
    "$STAGE/usr/share/zsh/site-functions" "$STAGE/usr/share/fish/vendor_completions.d"
"$REL_DIR/vpnctl" man-pages "$STAGE/usr/share/man/man1" # rpmbuild compresses them
"$REL_DIR/vpnctl" completions bash >"$STAGE/usr/share/bash-completion/completions/vpnctl"
"$REL_DIR/vpnctl" completions zsh >"$STAGE/usr/share/zsh/site-functions/_vpnctl"
"$REL_DIR/vpnctl" completions fish >"$STAGE/usr/share/fish/vendor_completions.d/vpnctl.fish"

DOC=/usr/share/doc/$PKG
put "$DOC/examples/$PKG-connect@.service" "$SCRIPT_DIR/examples/$PKG-connect@.service"
put "$DOC/CHANGELOG.md" "$REPO_DIR/CHANGELOG.md"
put "$DOC/LICENSE-EXCEPTION.md" "$REPO_DIR/LICENSE-EXCEPTION.md"
put "$DOC/LICENSE" "$REPO_DIR/LICENSE"
put "$DOC/ovpn3-engine-LICENSE" "$REPO_DIR/engine/LICENSE"
# The licences of the libraries inside the programs.
"$REPO_DIR/scripts/notices.sh" "$STAGE$DOC/THIRD-PARTY-NOTICES" linux
chmod -R u=rwX,go=rX "$STAGE/usr"

rpmbuild -bb "$SCRIPT_DIR/$PKG.spec" \
    --define "_topdir $TOP/rpmbuild" \
    --define "stage $STAGE" \
    --define "version_string $VERSION" \
    --define "_rpmdir $OUT_DIR" \
    --define "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
    --define "_buildhost reproducible" \
    --define "use_source_date_epoch_as_buildtime 1" \
    --define "clamp_mtime_to_source_date_epoch 1"
