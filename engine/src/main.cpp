// ovpn3-engine: runs one OpenVPN 3 Core session for vpn-daemon.
//
// The engine owns the protocol and the tun file descriptor. It never touches
// addresses, routes or DNS: it hands the pushed configuration to the daemon and
// waits for an acknowledgement, so the daemon's journal covers every change
// made to the system.
//
// Protocol: one JSON object per line.
//   stdin   {"cmd":"start","config":..,"username":..,"password":..,
//            "key_passphrase":..,"dev":..,"allow_legacy_ciphers":bool}
//           {"cmd":"ack","id":N,"ok":bool}
//           {"cmd":"reconnect"}   {"cmd":"stop"}   end of file also stops
//   stdout  {"t":"log","text":..}
//           {"t":"event","name":..,"info":..,"error":bool,"fatal":bool}
//           {"t":"protect","id":N,"ip":..}      wants ack before connecting
//           {"t":"tun","id":N,"dev":..,"config":{..}}  wants ack before use
//           {"t":"connected","endpoint":..,"proto":..}
//           {"t":"stats","rx":N,"tx":N}
//           {"t":"exit","error":bool,"message":..}

// Must come before any other openvpn/ include, as in the core's own client.
#include <client/ovpncli.cpp>

#include <openvpn/common/jsonlib.hpp>
#include <openvpn/tun/builder/capture.hpp>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <csignal>
#include <unistd.h>

#ifndef HAVE_JSON
#error "ovpn3-engine needs jsoncpp"
#endif

namespace {

using namespace std::chrono_literals;
namespace api = openvpn::ClientAPI;

constexpr auto ACK_TIMEOUT = 30s;
constexpr auto STATS_INTERVAL = 250ms;

void emit(const Json::Value &message)
{
    static std::mutex mutex;
    static const Json::StreamWriterBuilder builder = []
    {
        Json::StreamWriterBuilder b;
        b["indentation"] = "";
        return b;
    }();
    const std::string line = Json::writeString(builder, message) + "\n";
    std::lock_guard<std::mutex> lock(mutex);
    std::cout << line << std::flush;
    if (!std::cout)
        _exit(1); // the daemon is gone
}

void emit_log(const std::string &text)
{
    Json::Value m;
    m["t"] = "log";
    m["text"] = text;
    emit(m);
}

void emit_exit(bool error, const std::string &message)
{
    Json::Value m;
    m["t"] = "exit";
    m["error"] = error;
    m["message"] = message;
    emit(m);
}

// Requests that block a core callback until the daemon answers.
class Acks
{
  public:
    bool request(Json::Value message)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        const int id = next_id_++;
        message["id"] = id;
        emit(message);
        const bool answered = cv_.wait_for(lock, ACK_TIMEOUT, [&]
                                           { return closed_ || results_.count(id) != 0; });
        if (!answered || closed_)
            return false;
        const bool ok = results_[id];
        results_.erase(id);
        return ok;
    }

    void resolve(int id, bool ok)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        results_[id] = ok;
        cv_.notify_all();
    }

    // Release every waiter; called when stopping.
    void close()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
        cv_.notify_all();
    }

  private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::map<int, bool> results_;
    int next_id_ = 1;
    bool closed_ = false;
};

class EngineClient : public api::OpenVPNClient
{
  public:
    EngineClient(Acks &acks, std::string dev)
        : acks_(acks), dev_(std::move(dev))
    {
    }

    ~EngineClient() override
    {
        if (tun_fd_ >= 0)
            ::close(tun_fd_);
    }

    void event(const api::Event &ev) override
    {
        if (ev.name == "CONNECTED")
        {
            const api::ConnectionInfo info = connection_info();
            Json::Value m;
            m["t"] = "connected";
            const bool v6 = info.serverIp.find(':') != std::string::npos;
            m["endpoint"] = (v6 ? "[" + info.serverIp + "]" : info.serverIp) + ":" + info.serverPort;
            m["proto"] = info.serverProto;
            emit(m);
            return;
        }
        Json::Value m;
        m["t"] = "event";
        m["name"] = ev.name;
        m["info"] = ev.info;
        m["error"] = ev.error;
        m["fatal"] = ev.fatal;
        emit(m);
    }

    void log(const api::LogInfo &info) override
    {
        emit_log(info.text);
    }

    void acc_event(const api::AppCustomControlMessageEvent &) override
    {
    }

    // The daemon enforces its own connect timeout.
    bool pause_on_connection_timeout() override
    {
        return false;
    }

    void external_pki_cert_request(api::ExternalPKICertRequest &req) override
    {
        req.error = true;
        req.errorText = "external PKI is not supported";
    }

    void external_pki_sign_request(api::ExternalPKISignRequest &req) override
    {
        req.error = true;
        req.errorText = "external PKI is not supported";
    }

    // Called with the resolved server address before every connection attempt.
    bool socket_protect(openvpn_io::detail::socket_type, std::string remote, bool) override
    {
        Json::Value m;
        m["t"] = "protect";
        m["ip"] = remote;
        return acks_.request(m);
    }

    bool tun_builder_new() override
    {
        capture_.reset(new openvpn::TunBuilderCapture());
        return true;
    }

    int tun_builder_establish() override
    {
        if (tun_fd_ < 0 && !open_tun())
            return -1;

        Json::Value m;
        m["t"] = "tun";
        m["dev"] = dev_;
        m["config"] = capture_->to_json();
        if (!acks_.request(m))
            return -1;

        // The core closes the descriptor it is given on every reconnect. Handing
        // out duplicates keeps the interface, and so the daemon's routes, alive
        // until this process exits.
        return ::fcntl(tun_fd_, F_DUPFD_CLOEXEC, 0);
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

  private:
    bool open_tun()
    {
        const int fd = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0)
        {
            emit_log(std::string("cannot open /dev/net/tun: ") + std::strerror(errno));
            return false;
        }
        struct ifreq ifr = {};
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
        std::strncpy(ifr.ifr_name, dev_.c_str(), IFNAMSIZ - 1);
        if (::ioctl(fd, TUNSETIFF, &ifr) < 0)
        {
            emit_log("cannot create " + dev_ + ": " + std::strerror(errno));
            ::close(fd);
            return false;
        }
        dev_ = ifr.ifr_name;
        tun_fd_ = fd;
        return true;
    }

    Acks &acks_;
    std::string dev_;
    int tun_fd_ = -1;
    openvpn::TunBuilderCapture::Ptr capture_;
};

bool read_command(Json::Value &out)
{
    std::string line;
    if (!std::getline(std::cin, line))
        return false;
    Json::CharReaderBuilder builder;
    const std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
    std::string errors;
    if (!reader->parse(line.data(), line.data() + line.size(), &out, &errors) || !out.isObject())
        out = Json::Value(Json::objectValue);
    OPENSSL_cleanse(line.data(), line.size());
    return true;
}

int run()
{
    Json::Value start;
    if (!read_command(start) || start["cmd"].asString() != "start")
    {
        emit_exit(true, "expected a start command");
        return 2;
    }

    api::Config config;
    config.content = start["config"].asString();
    config.guiVersion = "vpnsuite " OVPN3_ENGINE_VERSION;
    config.tunPersist = true; // also caches resolved server addresses
    config.info = true;
    config.dhcpSearchDomainsAsSplitDomains = false;
    config.privateKeyPassword = start["key_passphrase"].asString();
    if (start["allow_legacy_ciphers"].asBool())
    {
        // Only for profiles that name such a cipher themselves.
        config.enableNonPreferredDCAlgorithms = true;
        config.tlsCertProfileOverride = "legacy-default";
    }

    Acks acks;
    EngineClient client(acks, start["dev"].asString());

    const api::EvalConfig eval = client.eval_config(config);
    if (eval.error)
    {
        emit_exit(true, eval.message);
        return 1;
    }
    if (!eval.autologin)
    {
        api::ProvideCreds creds;
        creds.username = start["username"].asString();
        creds.password = start["password"].asString();
        const api::Status status = client.provide_creds(creds);
        if (status.error)
        {
            emit_exit(true, status.message);
            return 1;
        }
    }
    start.clear();

    std::atomic<bool> stopping{false};
    std::thread([&]
                {
        Json::Value m;
        while (read_command(m))
        {
            const std::string cmd = m["cmd"].asString();
            if (cmd == "ack")
                acks.resolve(m["id"].asInt(), m["ok"].asBool());
            else if (cmd == "reconnect")
                client.reconnect(0);
            else if (cmd == "stop")
                break;
        }
        stopping = true;
        acks.close();
        client.stop(); })
        .detach();

    std::thread([&]
                {
        long long rx = -1, tx = -1;
        for (;;)
        {
            const api::TransportStats s = client.transport_stats();
            if (s.bytesIn != rx || s.bytesOut != tx)
            {
                rx = s.bytesIn;
                tx = s.bytesOut;
                Json::Value m;
                m["t"] = "stats";
                m["rx"] = Json::Int64(rx);
                m["tx"] = Json::Int64(tx);
                emit(m);
            }
            std::this_thread::sleep_for(STATS_INTERVAL);
        } })
        .detach();

    const api::Status status = client.connect(); // blocks for the whole session
    const bool failed = status.error && !stopping;
    emit_exit(failed, status.message.empty() ? status.status : status.message);
    std::cout.flush();
    // The helper threads still reference this frame.
    _exit(failed ? 1 : 0);
}

} // namespace

int main(int argc, char *argv[])
{
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0)
    {
        std::cout << "ovpn3-engine " << OVPN3_ENGINE_VERSION
                  << " (OpenVPN 3 Core " << OPENVPN_VERSION << ")\n"
                  << api::OpenVPNClientHelper::copyright() << '\n';
        return 0;
    }
    if (argc != 1)
    {
        std::cerr << "usage: " << argv[0] << " [--version]\n"
                  << "Started by vpn-daemon; speaks JSON lines on stdin and stdout.\n";
        return 2;
    }
    // Die with the daemon, even if it is killed. If it is already gone, standard
    // input is closed and run() ends by itself.
    ::prctl(PR_SET_PDEATHSIG, SIGKILL);
    ::prctl(PR_SET_DUMPABLE, 0); // holds credentials: no core dumps or ptrace
    std::signal(SIGPIPE, SIG_IGN);
    return run();
}
