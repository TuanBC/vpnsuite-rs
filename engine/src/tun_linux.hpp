// The tun device, privileges and process settings on Linux. tun_windows.hpp offers
// the same names; main.cpp uses nothing else of either.
//
// OpenVPN 3 Core works with the file descriptor itself, through its TunBuilder
// interface (USE_TUN_BUILDER).
#pragma once

#include "protocol.hpp"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <system_error>

#include <fcntl.h>
#include <grp.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <unistd.h>

namespace platform {

constexpr char USAGE[] = "DEV UID GID";

inline bool valid_arguments(int argc, char *[])
{
    return argc == 4;
}

// Must be called with errno still intact.
[[noreturn]] inline void fail(const std::string &what)
{
    throw std::system_error(errno, std::generic_category(), what);
}

inline void set_up_process()
{
    if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        fail("cannot ignore SIGPIPE");
}

// No further commands besides running a session.
inline bool other_command(int, char *[], int &)
{
    return false;
}

struct Device
{
    std::string name;
    int fd;

    // Needs root.
    explicit Device(char *argv[])
        : name(argv[1]), fd(::open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK))
    {
        if (fd < 0)
            fail("cannot open /dev/net/tun");
        struct ifreq ifr = {};
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
        std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
        if (::ioctl(fd, TUNSETIFF, &ifr) < 0)
            fail("cannot create " + name);
    }
};

// Become an ordinary user for good. Everything after this point handles data
// from the network, so a flaw there must not lead to root.
inline void drop_privileges(int, char *argv[])
{
    const long uid = std::strtol(argv[2], nullptr, 10);
    const long gid = std::strtol(argv[3], nullptr, 10);
    if (uid <= 0 || gid <= 0)
        throw std::runtime_error("not an ordinary account");
    if (::setgroups(0, nullptr) != 0)
        fail("setgroups");
    if (::setresgid(gid, gid, gid) != 0)
        fail("setresgid");
    if (::setresuid(uid, uid, uid) != 0) // also clears all capabilities
        fail("setresuid");
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        fail("no_new_privs");
    if (::setuid(0) == 0)
        throw std::runtime_error("still able to become root");
    // Changing the user resets both of these. Die with the daemon, even if it is
    // killed; if it is already gone, standard input is closed and run() ends.
    ::prctl(PR_SET_PDEATHSIG, SIGKILL);
    ::prctl(PR_SET_DUMPABLE, 0); // holds credentials: no core dumps or ptrace
}

// Connects the core with the device.
class Client : public openvpn::ClientAPI::OpenVPNClient
{
  public:
    Client(Acks &acks, Device &device)
        : acks_(acks), device_(device)
    {
    }

    bool tun_builder_new() override
    {
        capture_.reset(new openvpn::TunBuilderCapture());
        return true;
    }

    int tun_builder_establish() override
    {
        if (!request_tunnel(acks_, device_.name, *capture_))
            return -1;

        // The core closes the descriptor it is given on every reconnect. Handing
        // out duplicates keeps the interface, and so the daemon's routes, alive
        // until this process exits.
        return ::fcntl(device_.fd, F_DUPFD_CLOEXEC, 0);
    }

    bool tun_builder_set_layer(int layer) override
    {
        return capture_->tun_builder_set_layer(layer);
    }
    bool tun_builder_set_remote_address(const std::string &address, bool ipv6) override
    {
        return capture_->tun_builder_set_remote_address(address, ipv6);
    }
    bool tun_builder_add_address(const std::string &address, int prefix, const std::string &gateway, bool ipv6, bool net30) override
    {
        return capture_->tun_builder_add_address(address, prefix, gateway, ipv6, net30);
    }
    bool tun_builder_set_route_metric_default(int metric) override
    {
        return capture_->tun_builder_set_route_metric_default(metric);
    }
    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int flags) override
    {
        return capture_->tun_builder_reroute_gw(ipv4, ipv6, flags);
    }
    bool tun_builder_add_route(const std::string &address, int prefix, int metric, bool ipv6) override
    {
        return capture_->tun_builder_add_route(address, prefix, metric, ipv6);
    }
    bool tun_builder_exclude_route(const std::string &address, int prefix, int metric, bool ipv6) override
    {
        return capture_->tun_builder_exclude_route(address, prefix, metric, ipv6);
    }
    bool tun_builder_set_dns_options(const openvpn::DnsOptions &dns) override
    {
        return capture_->tun_builder_set_dns_options(dns);
    }
    bool tun_builder_set_mtu(int mtu) override
    {
        return capture_->tun_builder_set_mtu(mtu);
    }
    bool tun_builder_set_session_name(const std::string &name) override
    {
        return capture_->tun_builder_set_session_name(name);
    }
    bool tun_builder_set_allow_family(int af, bool allow) override
    {
        return capture_->tun_builder_set_allow_family(af, allow);
    }
    // Accepted but unused on Linux.
    bool tun_builder_add_proxy_bypass(const std::string &) override
    {
        return true;
    }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override
    {
        return true;
    }
    bool tun_builder_set_proxy_http(const std::string &, int) override
    {
        return true;
    }
    bool tun_builder_set_proxy_https(const std::string &, int) override
    {
        return true;
    }
    bool tun_builder_add_wins_server(const std::string &) override
    {
        return true;
    }

  protected:
    Acks &acks_;

  private:
    Device &device_;
    openvpn::TunBuilderCapture::Ptr capture_;
};

} // namespace platform
