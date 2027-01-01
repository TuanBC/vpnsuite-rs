# Used by build-rpm.sh, which stages the files of an earlier build.
%global debug_package %{nil}
# The programs are stripped already, and must reach the package as they were tested.
%global __os_install_post %{_rpmconfigdir}/brp-compress

Name:           vpnsuite
Version:        %{version_string}
Release:        1%{?dist}
Summary:        Desktop VPN client for OpenVPN and WireGuard with pause and resume
License:        GPL-3.0-only WITH additional-permission AND MPL-2.0
# Libraries the programs link to are found by rpmbuild; these are loaded or run.
Requires:       ca-certificates
Requires:       iproute
Requires:       nftables
Requires:       systemd
Requires:       libX11
Requires:       libX11-xcb
Requires:       libXcursor
Requires:       libXi
Requires:       libxkbcommon
Requires:       libxkbcommon-x11
Requires(pre):  shadow-utils
Recommends:     xdg-desktop-portal
Recommends:     (gnome-keyring or kwalletmanager5)

%description
Privileged daemon (vpn-daemon) run by systemd, the ovpn3-engine tunnel engine,
the Slint GUI (vpn-gui) and the vpnctl command-line client.

%install
cp -a %{stage}/. %{buildroot}/

%files
%{_libexecdir}/vpnsuite
%{_bindir}/vpn-gui
%{_bindir}/vpnctl
%{_prefix}/lib/systemd/system/vpnsuite.service
%{_datadir}/applications/vpnsuite.desktop
%{_datadir}/icons/hicolor/scalable/apps/vpnsuite.svg
%{_mandir}/man1/vpnctl*
%{_datadir}/bash-completion/completions/vpnctl
%{_datadir}/zsh/site-functions/_vpnctl
%{_datadir}/fish/vendor_completions.d/vpnctl.fish
%{_docdir}/vpnsuite

%pre
getent group vpnsuite >/dev/null || groupadd --system vpnsuite
# The protocol helpers run as this account. It owns nothing.
getent passwd vpnsuite-engine >/dev/null ||
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vpnsuite-engine
exit 0

%post
# The packet filter is there while traffic is protected; the status also names a
# pause that ends by itself.
protecting() {
    nft list table inet vpnsuite >/dev/null 2>&1 ||
        vpnctl status 2>/dev/null | grep -qE '^(Connecting|Connected|Reconnecting|Blocked)( |$)|Resumes *in '
}
if [ "$1" -eq 1 ]; then
    systemctl enable vpnsuite.service >/dev/null 2>&1 || :
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    # The daemon opens the network when it stops, which only Disconnect and Pause
    # may do while the VPN protects it.
    if systemctl is-active --quiet vpnsuite.service && protecting; then
        echo "vpnsuite: not restarted, because the VPN is protecting your traffic."
        echo "vpnsuite: to use the new version, disconnect and run: systemctl restart vpnsuite"
    else
        systemctl restart vpnsuite.service || :
    fi
fi
exit 0

%preun
# 0: removed for good, not replaced by another version.
if [ "$1" -eq 0 ]; then
    if [ -d /run/systemd/system ]; then
        systemctl stop vpnsuite.service || :
        systemctl disable vpnsuite.service || :
    fi
    # A service that stopped cleanly left nothing. After a crash, this puts back
    # routes, DNS and the filter from its journal, while the program is there.
    /usr/libexec/vpnsuite/vpn-daemon --recover || :
    # Should that fail, the network must not stay blocked.
    nft delete table inet vpnsuite 2>/dev/null || :
    ip route flush proto 157 2>/dev/null || :
    ip -6 route flush proto 157 2>/dev/null || :
fi
exit 0

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
fi
exit 0
