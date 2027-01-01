# Fedora, to build the .rpm on and to test it: tests/rpm/run.sh.
# A throwaway machine for that, never a server: systemd and the network tests need
# root, and there is no service whose health could be checked (.trivyignore.yaml).
FROM docker.io/library/fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5
RUN dnf install -y --setopt=install_weak_deps=False \
    gcc gcc-c++ cmake ninja-build asio-devel openssl-devel lz4-devel xxhash-devel jsoncpp-devel \
    fontconfig-devel libxkbcommon-devel pkgconf-pkg-config git jq rpm-build rustup which xz \
    systemd systemd-resolved dbus-daemon openvpn wireguard-tools iproute nftables iperf3 bind-utils curl openssl procps-ng util-linux \
    python3 iputils shadow-utils findutils libX11 libX11-xcb libXcursor libXi libxkbcommon libxkbcommon-x11 \
    && dnf clean all
