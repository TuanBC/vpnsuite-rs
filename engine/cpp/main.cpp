// ovpn3-engine: runs one OpenVPN 3 Core session for another program.
//
// The engine owns the protocol and the tun device. It never touches
// addresses, routes or DNS: it hands the pushed configuration to the daemon and
// waits for an acknowledgement, so the daemon's journal covers every change
// made to the system.
//
// It starts with full rights only to open the tun device, and gives them up before
// it reads any input. How is up to tun_linux.hpp and tun_windows.hpp:
//   Linux    ovpn3-engine DEV UID GID
//   Windows  ovpn3-engine DEV
//
// Protocol: one JSON object per line.
//   stdin   {"cmd":"start","config":..,"username":..,"password":..,"response":..,
//            "password_has_code":bool,"cookie":..,"key_passphrase":..,
//            "allow_legacy_ciphers":bool}
//           {"cmd":"respond","text":..}         answers a CR_TEXT event
//           {"cmd":"ack","id":N,"ok":bool}
//           {"cmd":"reconnect"}   {"cmd":"stop"}   end of file also stops
//   stdout  {"t":"log","text":..}
//           {"t":"event","name":..,"info":..,"error":bool,"fatal":bool}
//           {"t":"protect","id":N,"ip":..}      wants ack before connecting
//           {"t":"tun","id":N,"dev":..,"config":{..}}  wants ack before use
//           {"t":"connected","endpoint":..,"proto":..,"proxy":..}  proxy: its address
//           {"t":"stats","rx":N,"tx":N}
//           {"t":"exit","error":bool,"message":..}

// Must come before any other openvpn/ include, as in the core's own client.
#include <client/ovpncli.cpp> // NOLINT(bugprone-suspicious-include): the core is built this way

#include "pkcs12.hpp"
#include "protocol.hpp"
#ifdef _WIN32
#include "tun_windows.hpp"
#else
#include "tun_linux.hpp"
#endif

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <optional>
#include <string>
#include <thread>

namespace {

using namespace std::chrono_literals;
namespace api = openvpn::ClientAPI;

constexpr auto STATS_INTERVAL = 250ms;

class EngineClient : public platform::Client
{
  public:
    using platform::Client::Client;

    // Set before connect(). The password holds a one-time code.
    bool password_has_code = false;

    void event(const api::Event &ev) override
    {
        if (password_has_code && would_send_code_again(ev.name))
        {
            Json::Value m;
            m["t"] = "event";
            m["name"] = "SESSION_EXPIRED";
            m["info"] = "";
            m["error"] = true;
            m["fatal"] = true;
            emit(m);
            stop(); // takes effect before the next sign-in
            return;
        }
        if (ev.name == "CONNECTED")
        {
            const api::ConnectionInfo info = connection_info();
            Json::Value m;
            m["t"] = "connected";
            const auto with_port = [&info](const std::string &host) {
                const bool v6 = host.find(':') != std::string::npos;
                return (v6 ? "[" + host + "]" : host) + ":" + info.serverPort;
            };
            // Through an HTTP proxy, the address is the proxy's. The server is
            // only known by what the proxy was asked to connect to.
            if (info.serverProto.find("-via-HTTP") != std::string::npos)
            {
                m["endpoint"] = with_port(info.serverHost);
                m["proxy"] = info.serverIp;
            }
            else
            {
                m["endpoint"] = with_port(info.serverIp);
            }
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
        emit_log(without_proxy_sign_in(info.text));
    }

    // The core logs its request to an HTTP proxy, with the header that holds the
    // name and password.
    static std::string without_proxy_sign_in(std::string text)
    {
        const std::string header = "Proxy-Authorization:";
        for (std::size_t at = text.find(header); at != std::string::npos; at = text.find(header, at))
        {
            at += header.size();
            const std::size_t end = std::min(text.find_first_of("\r\n", at), text.size());
            text.replace(at, end - at, " (left out)");
        }
        return text;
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

  private:
    // When the server no longer accepts its session token, the core drops it and
    // signs in again with the password, here with the used code in it.
    bool would_send_code_again(const std::string &event)
    {
        api::SessionToken token;
        const bool has_token = session_token(token);
        if (has_token)
            OPENSSL_cleanse(token.session_id.data(), token.session_id.size());
        had_token_ = had_token_ || has_token;
        return had_token_ && !has_token && event == "RECONNECTING";
    }

    bool had_token_ = false;
};

// Overwrite text that holds a secret. The memory is the string's own.
void wipe(std::string &text)
{
    OPENSSL_cleanse(text.data(), text.size());
}

// The same for the strings of a parsed message. jsoncpp only hands them out as
// read-only, but they are its own copies, which nothing else reads afterwards.
void wipe(Json::Value &message)
{
    for (Json::Value &value : message)
    {
        const char *begin = nullptr, *end = nullptr;
        if (value.isString() && value.getString(&begin, &end))
            OPENSSL_cleanse(const_cast<char *>(begin), static_cast<size_t>(end - begin));
    }
    message.clear();
}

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
    wipe(line);
    return true;
}

int run(platform::Device &device)
{
    Json::Value start;
    if (!read_command(start) || start["cmd"] != "start")
    {
        emit_exit(true, "expected a start command");
        return 2;
    }

    api::Config config;
    config.content = start["config"].asString();
    config.guiVersion = start["client"].asString();
    config.tunPersist = true; // also caches resolved server addresses
    config.info = true;
    // Let the server ask for a one-time code while it signs us in (CR_TEXT), or
    // send the address of a sign-in page (OPEN_URL, WEB_AUTH).
    config.ssoMethods = "openurl,webauth,crtext";
    // Old servers compress, and then nothing would get through. Accept what they
    // send, but never compress our own data: its size would reveal its content.
    config.compressionMode = "asym";
    config.dhcpSearchDomainsAsSplitDomains = false;
    config.privateKeyPassword = start["key_passphrase"].asString();
    if (start["allow_legacy_ciphers"].asBool())
    {
        // Only for profiles that name such a cipher themselves.
        config.enableNonPreferredDCAlgorithms = true;
        config.tlsCertProfileOverride = "legacy-default";
    }

    const Pkcs12 bundle = expand_pkcs12(config.content, config.privateKeyPassword);
    if (bundle == Pkcs12::wrong_passphrase)
    {
        // As an event too, so that the daemon asks for the passphrase again.
        Json::Value m;
        m["t"] = "event";
        m["name"] = "PKCS12_PASSPHRASE";
        m["info"] = "";
        m["fatal"] = true;
        emit(m);
        emit_exit(true, "The passphrase of the PKCS#12 bundle is wrong");
        return 1;
    }
    if (bundle != Pkcs12::ok)
    {
        emit_exit(true, "The PKCS#12 bundle cannot be read; it is damaged or uses encryption that is not supported");
        return 1;
    }

    Acks acks;
    EngineClient client(acks, device);
    client.password_has_code = start["password_has_code"].asBool();

    const api::EvalConfig eval = client.eval_config(config);
    if (eval.error)
    {
        emit_exit(true, eval.message);
        return 1;
    }
    const std::string proxy_user = start["proxy_username"].asString();
    if (!eval.autologin || !proxy_user.empty())
    {
        api::ProvideCreds creds;
        creds.username = start["username"].asString();
        creds.password = start["password"].asString();
        // Answers of static and dynamic challenges; both may be empty.
        creds.response = start["response"].asString();
        creds.dynamicChallengeCookie = start["cookie"].asString();
        creds.http_proxy_user = proxy_user;
        creds.http_proxy_pass = start["proxy_password"].asString();
        const api::Status status = client.provide_creds(creds);
        // The core has taken its own copies.
        wipe(creds.password);
        wipe(creds.response);
        wipe(creds.dynamicChallengeCookie);
        wipe(creds.http_proxy_pass);
        if (status.error)
        {
            emit_exit(true, status.message);
            return 1;
        }
    }
    wipe(config.privateKeyPassword);
    wipe(config.content);
    wipe(start);

    std::atomic<bool> stopping{false};
    std::thread([&]
                {
        Json::Value m;
        while (read_command(m))
        {
            const std::string cmd = m["cmd"].isString() ? m["cmd"].asString() : "";
            if (cmd == "ack" && m["id"].isInt() && m["ok"].isBool())
                acks.resolve(m["id"].asInt(), m["ok"].asBool());
            else if (cmd == "respond" && m["text"].isString())
            {
                std::string answer = m["text"].asString();
                std::string encoded = openvpn::base64->encode(answer);
                client.post_cc_msg("CR_RESPONSE," + encoded);
                wipe(answer);
                wipe(encoded);
                wipe(m);
            }
            else if (cmd == "reconnect")
                client.reconnect(0);
            else if (cmd == "stop")
                break;
        }
        stopping = true;
        acks.close();
        // The core forgets a stop that comes before the session has begun, so
        // repeat it until the process ends.
        for (;;)
        {
            client.stop();
            std::this_thread::sleep_for(100ms);
        } })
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

int start(int argc, char *argv[])
{
    platform::set_up_process();
    if (argc == 2 && std::strcmp(argv[1], "--version") == 0)
    {
        std::cout << "ovpn3-engine " << OVPN3_ENGINE_VERSION
                  << " (OpenVPN 3 Core " << OPENVPN_VERSION << ")\n"
                  << api::OpenVPNClientHelper::copyright() << '\n';
        return 0;
    }
    int result = 0;
    if (platform::other_command(argc, argv, result))
        return result;
    if (!platform::valid_arguments(argc, argv) || argv[1][0] == '-')
    {
        std::cerr << "usage: " << argv[0] << " --version | " << platform::USAGE << '\n'
                  << "Started by another program; speaks JSON lines on stdin and stdout.\n";
        return 2;
    }
    // Lives until the process ends: routes depend on the interface.
    static std::optional<platform::Device> device;
    try
    {
        device.emplace(argv);
    }
    catch (const std::exception &e)
    {
        emit_exit(true, e.what());
        return 1;
    }
    try
    {
        platform::drop_privileges(argc, argv);
    }
    catch (const std::exception &e)
    {
        emit_exit(true, std::string("cannot give up privileges: ") + e.what());
        return 1;
    }
    return run(*device);
}

} // namespace

int main(int argc, char *argv[])
{
    try
    {
        return start(argc, argv);
    }
    catch (const std::exception &e)
    {
        // The daemon expects a last message; without one it can only guess.
        (void)std::fputs("{\"t\":\"exit\",\"error\":true,\"message\":\"internal error\"}\n", stdout);
        (void)std::fputs(e.what(), stderr);
    }
    catch (...)
    {
        (void)std::fputs("unknown exception\n", stderr);
    }
    (void)std::fflush(nullptr);
    _exit(1); // other threads may still use what a normal exit would destroy
}
